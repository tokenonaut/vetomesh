package kubeinventory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

const nodeObject = `{"metadata":{"name":"node","uid":"node-uid"},"status":{"nodeInfo":{"bootID":"boot-uid"}}}`

func slotPod(name, uid, containerID string) string {
	return `{"metadata":{"namespace":"lab","name":"` + name + `","uid":"` + uid +
		`"},"spec":{"nodeName":"node","containers":[{"name":"worker"}]},` +
		`"status":{"containerStatuses":[{"name":"worker","containerID":"` + containerID + `"}]}}`
}

// listedCollector keeps the WATCH open while the test uses the completed LIST.
func listedCollector(t *testing.T, kind string, items ...string) *Collector {
	t.Helper()
	path := podsPath
	if kind == "Node" {
		path = nodesPath
	}
	server := scripted(t,
		step{path: path, status: 200, body: list(kind+"List", "rv-1", "", items...)},
		step{path: path, status: 200, resourceVersion: "rv-1", wait: true},
	)
	var c *Collector
	if kind == "Pod" {
		c = newPods(t, server)
	} else {
		var err error
		c, err = NewNodes(server.Client(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
	}
	runLiveCollector(t, c)
	return c
}

func runLiveCollector(t *testing.T, c *Collector) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.RunOnce(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if s, ok := c.Latest(); ok && s.Live {
			return
		}
		select {
		case <-done:
			t.Fatal("collector exited before publishing the LIST")
		case <-time.After(time.Millisecond):
		}
	}
	t.Fatal("timed out waiting for live LIST")
}

func TestWithCurrentOriginalLists(t *testing.T) {
	pods := listedCollector(t, "Pod", slotPod("p", "uid", "cri://123"))
	nodes := listedCollector(t, "Node", nodeObject)
	pl, nodeName, id, ok := pods.OriginalPodSlot("uid", "worker")
	if !ok || nodeName != "node" || id != "cri://123" {
		t.Fatal("declared slot did not resolve")
	}
	nl, row, ok := nodes.OriginalNode(nodeName)
	if !ok || row.UID != "node-uid" {
		t.Fatal("node did not resolve")
	}
	canceled := errors.New("publication superseded")
	if err := WithCurrentOriginalLists(pods, nodes, pl, nl, func() error {
		// A pending update to either collector must wait for this call.
		for _, c := range []*Collector{pods, nodes} {
			if c.mu.TryLock() {
				c.mu.Unlock()
				t.Fatal("writer could replace the sample during publication")
			}
		}
		return canceled
	}); err != canceled {
		t.Fatalf("commit error = %v, want %v", err, canceled)
	}

	foreign := listedCollector(t, "Pod", slotPod("p", "uid", "cri://123"))
	fp, _, _, _ := foreign.OriginalPodSlot("uid", "worker")
	// Reproduce all public metadata, retaining only the foreign sample identity.
	fp.StartedAt, fp.CompletedAt, fp.WatchDeadline = pl.StartedAt, pl.CompletedAt, pl.WatchDeadline
	for _, test := range []struct {
		name          string
		first, second *Collector
		pl, nl        ListLineage
	}{
		{"missing collector", nil, nodes, pl, nl},
		{"same collector", pods, pods, pl, pl},
		{"inverted kinds", nodes, pods, nl, pl},
		{"foreign sample", pods, nodes, fp, nl},
		{"missing sample", pods, nodes, pl, ListLineage{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := WithCurrentOriginalLists(test.first, test.second, test.pl, test.nl, func() error {
				t.Fatal("commit invoked")
				return nil
			})
			if err == nil {
				t.Fatal("accepted unusable sample")
			}
		})
	}
	replace := strings.Replace(nodeObject, "node-uid", "second-uid", 1)
	if err := nodes.apply(nodes.published, event{Type: "MODIFIED", Object: []byte(replace)}); err != nil {
		t.Fatal(err)
	}
	if err := WithCurrentOriginalLists(pods, nodes, pl, nl, func() error {
		t.Fatal("published after Node replacement")
		return nil
	}); err == nil {
		t.Fatal("superseded LIST accepted")
	}
}

func TestOriginalPodSlotRejectsAmbiguousContainerPlacement(t *testing.T) {
	pods := listedCollector(t, "Pod", slotPod("a", "uid-a", "cri://shared"), slotPod("b", "uid-b", "cri://shared"))
	for _, uid := range []string{"uid-a", "uid-b"} {
		if _, _, _, ok := pods.OriginalPodSlot(uid, "worker"); ok {
			t.Fatalf("ambiguous instance assigned to %q", uid)
		}
	}
	snapshot, _ := pods.Latest()
	if len(snapshot.Rows) != 2 {
		t.Fatal("ambiguous source removed expected Pods")
	}
}

func TestOriginalListDigest(t *testing.T) {
	a := slotPod("a", "uid-a", "cri://1")
	b := slotPod("b", "uid-b", "cri://2")
	digestOf := func(items ...string) [32]byte {
		source := listedCollector(t, "Pod", items...)
		pl, _, _, ok := source.OriginalPodSlot("uid-a", "worker")
		if !ok {
			t.Fatal("original slot unavailable")
		}
		return pl.ContentDigest
	}
	baseline := digestOf(a, b)
	if baseline == ([32]byte{}) || digestOf(b, a) != baseline {
		t.Fatal("content digest must be stable across LIST order")
	}
	if digestOf(a, strings.Replace(b, "cri://2", "cri://3", 1)) == baseline {
		t.Fatal("other workload's changed status did not change digest")
	}
	withSlots := strings.Replace(a, `"containers":[{"name":"worker"}]`, `"containers":[{"name":"worker"},{"name":"helper"}]`, 1)
	if digestOf(withSlots, b) == baseline {
		t.Fatal("missing status masked a change to declared slots")
	}
	if digestOf(withSlots, b) != digestOf(strings.Replace(withSlots,
		`"containers":[{"name":"worker"},{"name":"helper"}]`, `"containers":[{"name":"helper"},{"name":"worker"}]`, 1), b) {
		t.Fatal("declaration order changed digest")
	}
}

type testRoundTrip func(*http.Request) (*http.Response, error)

func (fn testRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestTLSValidityAcrossLISTPagesAndWatch(t *testing.T) {
	now := time.Now().UTC()
	short, long := now.Add(time.Second*30), now.Add(time.Hour)
	for _, tc := range []struct {
		name          string
		pagesAndWatch [3]time.Time
		want          time.Time
		commits       bool
	}{
		{"first page", [3]time.Time{short, long, long}, short, true},
		{"second page", [3]time.Time{long, short, long}, short, true},
		{"watch", [3]time.Time{long, long, short}, short, true},
		{"unverified first page", [3]time.Time{{}, long, long}, time.Time{}, false},
		{"unverified second page", [3]time.Time{long, {}, long}, time.Time{}, false},
		{"expired second page", [3]time.Time{long, now, long}, now, false},
		{"unverified watch", [3]time.Time{long, long, {}}, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := scripted(t,
				step{path: podsPath, status: 200, body: list("PodList", "rv-1", "next", slotPod("p", "uid", "cri://1"))},
				step{path: podsPath, token: "next", status: 200, body: list("PodList", "rv-1", "")},
				step{path: podsPath, resourceVersion: "rv-1", status: 200, wait: true},
			)
			client := server.Client()
			original := client.Transport
			// Supply deterministic TLS verification results at the transport
			// boundary. The intermediate can expire before the leaf.
			client.Transport = testRoundTrip(func(req *http.Request) (*http.Response, error) {
				resp, err := original.RoundTrip(req)
				if err != nil {
					return nil, err
				}
				idx := 0
				if req.URL.Query().Get("watch") == "true" {
					idx = 2
				} else if req.URL.Query().Get("continue") != "" {
					idx = 1
				}
				expiry := tc.pagesAndWatch[idx]
				if expiry.IsZero() {
					resp.TLS = nil
				} else {
					leaf := resp.TLS.PeerCertificates[0]
					resp.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
						VerifiedChains: [][]*x509.Certificate{{leaf, {NotAfter: expiry}}}}
				}
				return resp, nil
			})
			pods, err := NewPods(client, server.URL, "lab")
			if err != nil {
				t.Fatal(err)
			}
			runLiveCollector(t, pods)
			nodes := listedCollector(t, "Node", nodeObject)
			pl, _, _, found := pods.OriginalPodSlot("uid", "worker")
			if !found || !pl.TLSValidUntil.Equal(tc.want) {
				t.Fatalf("diagnostic lineage TLS bound = %v, found = %t, want %v", pl.TLSValidUntil, found, tc.want)
			}
			nl, _, _ := nodes.OriginalNode("node")
			called := false
			err = WithCurrentOriginalLists(pods, nodes, pl, nl, func() error { called = true; return nil })
			if called != tc.commits || (err == nil) != tc.commits {
				t.Fatalf("commit called = %t, error = %v", called, err)
			}
		})
	}
}
