package observation

import (
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

// Each synthetic LIST keeps the resource name across replacements. The Pod
// and Node versions are deliberately equal and opaque across the two sources.
func bindingAPI(t *testing.T, replacePod, replaceNode *atomic.Bool, extraPods ...string) kubeAPIEnrollment {
	t.Helper()
	return bindingAPIWithWatch(t, replacePod, replaceNode, nil, extraPods...)
}

func bindingAPIWithWatch(t *testing.T, replacePod, replaceNode *atomic.Bool, watch func(http.ResponseWriter, *http.Request), extraPods ...string) kubeAPIEnrollment {
	t.Helper()
	api := kubeAPIEnrollment{namespace: "lab"}
	api.pod.token, api.node.token = "pod-token", "node-token"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var kind, row, reader string
		switch r.URL.Path {
		case "/api/v1/namespaces/lab/pods":
			kind, reader = "PodList", "pod-token"
			podRows := extraPods
			if replacePod != nil {
				uid := "pod-uid"
				if replacePod.Load() {
					uid = "next-pod-uid"
				}
				podRows = append([]string{fmt.Sprintf(`{"metadata":{"namespace":"lab","name":"work","uid":%q},"spec":{"nodeName":"host","containers":[{"name":"worker"}]},"status":{"containerStatuses":[{"name":"worker","containerID":"containerd://abc"}]}}`, uid)}, extraPods...)
			}
			row = strings.Join(podRows, ",")
		case "/api/v1/nodes":
			kind, reader = "NodeList", "node-token"
			uid := "node-uid"
			if replaceNode.Load() {
				uid = "next-node-uid"
			}
			row = fmt.Sprintf(`{"metadata":{"name":"host","uid":%q},"status":{"nodeInfo":{"bootID":"boot-uid"}}}`, uid)
		default:
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+reader {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") == "true" {
			w.WriteHeader(http.StatusOK)
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			if watch != nil {
				watch(w, r)
				return
			}
			<-r.Context().Done()
			return
		}
		fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":"shared-rv"},"items":[%s]}`, kind, row)
	}))
	t.Cleanup(server.Close)
	api.origin = server.URL
	api.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	api.pod.source = binding{kind: pods, source: "pods", tenant: "tenant", cluster: "cluster", principal: "pod-reader",
		enrollment: "api-enrollment", endpoint: api.origin, namespace: "lab", epoch: 1}
	api.node.source = binding{kind: nodes, source: "nodes", tenant: "tenant", cluster: "cluster", principal: "node-reader",
		enrollment: "api-enrollment", endpoint: api.origin, epoch: 1}
	api.pod.intent = intent{revision: 1, digest: hash(1)}
	api.node.intent = api.pod.intent
	api.pod.trustRevision, api.node.trustRevision = 1, 1
	return api
}

// Wait for an accepted WATCH before returning. Stopping waits until RunOnce
// releases its ownership, so a replacement cycle can be started immediately.
func runBindingList(t *testing.T, c *kubeinventory.Collector, uid string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = c.RunOnce(ctx)
	}()
	stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if s, ok := c.Latest(); ok && s.Live {
			for _, row := range s.Rows {
				if row.UID == uid {
					return stop
				}
			}
		}
		select {
		case <-done:
			t.Fatalf("LIST for %q stopped: %v", uid, runErr)
		case <-timeout.C:
			t.Fatalf("timed out waiting for live LIST with UID %q", uid)
		case <-ticker.C:
		}
	}
}

func TestBindingPublicationPreservesHistoryAfterSourceChange(t *testing.T) {
	for _, changed := range []string{"Pod replacement", "Node replacement", "runtime revocation", "runtime replacement", "runtime equivocation", "generation-only replay"} {
		t.Run(changed, func(t *testing.T) {
			var replacePod, replaceNode atomic.Bool
			api := bindingAPI(t, &replacePod, &replaceNode)
			_, _, cfg, _ := fixture(t)
			cfg.dependencyUntil = time.Now().Add(time.Minute)
			cfg.sources[pods].selector = ""
			cfg.sources[pods].endpoint = api.origin
			cfg.sources[nodes].endpoint = api.origin
			cfg.sources[pods].principal = "pod-reader"
			cfg.sources[nodes].principal = "node-reader"
			claim := runtimeFrameClaim{
				scope: runtimePeerScope{
					source: "runtime", tenant: "tenant", clusterUID: "cluster", nodeUID: "node-uid",
					bootID: "boot-uid", sourceEpoch: 1, kind: runtimeBindingEvidence,
				},
				intent: cfg.intent, workload: runtimeWorkload{"pod-uid", "worker", "containerd://abc"},
			}
			peer := newRuntimeFixture(t, claim.scope, cfg.trustRevision)
			cfg.sources[runtime].principal = peer.owner.enrolled.peerURI
			pub, err := newBindingPublisher(cfg, api, peer.owner, claim, time.Minute, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			stopPod := runBindingList(t, pub.pods, "pod-uid")
			stopNode := runBindingList(t, pub.nodes, "node-uid")
			now := time.Now().UTC().Truncate(time.Millisecond)
			original := window{now.Add(-time.Second), now, now.Add(15 * time.Second)}
			frame := peer.readFrame(t, claim, 1, original)
			first, err := pub.prepare(frame)
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := pub.store.publish(first)
			if err != nil || accepted.target != claim || accepted.vectors[runtime].digest != digest(sha256.Sum256([]byte(frame.original))) ||
				accepted.vectors[runtime].window != original {
				t.Fatalf("unexpected publication for target %v and runtime window %v: %v", accepted.target, accepted.vectors[runtime].window, err)
			}
			refresh, err := pub.prepare(frame)
			if err != nil {
				t.Fatal(err)
			}
			switch changed {
			case "generation-only replay":
				if err := pub.store.fail(begin(t, pub.store)); err != nil {
					t.Fatal(err)
				}
				if _, err := peer.receive(t, claim, frameBody(claim, 2, original, "VMR2")); !errors.Is(err, errStale) {
					t.Fatalf("generation bump without acquisition: %v", err)
				}
				refresh, err = pub.prepare(frame)
				if err != nil {
					t.Fatal(err)
				}
			case "runtime replacement", "runtime equivocation":
				other := claim
				other.workload.containerID = "containerd://other"
				generation := uint64(2)
				if changed == "runtime equivocation" {
					generation = 1
				}
				if _, err := peer.receive(t, claim, frameBody(other, generation, original, "VMR2")); err == nil {
					t.Fatal("replacement satisfied original expected identity")
				}
				if _, ok := pub.store.current(); ok {
					t.Fatal("old result survived replacement evidence")
				}
				if _, err := peer.receive(t, claim, frameBody(claim, 3, original, "VMR2")); err == nil {
					t.Fatal("original identity reacquired from a superseded window")
				}
			case "Pod replacement":
				stopPod()
				replacePod.Store(true)
				runBindingList(t, pub.pods, "next-pod-uid")
			case "Node replacement":
				stopNode()
				replaceNode.Store(true)
				runBindingList(t, pub.nodes, "next-node-uid")
			case "runtime revocation":
				peer.owner.revoke()
			}
			if _, err := pub.store.publish(refresh); err == nil {
				t.Fatal("published a pending candidate after its source changed")
			}
			if _, current := pub.store.current(); current {
				t.Fatal("superseded observation still current")
			}
			if history := pub.store.history(); history != accepted {
				t.Fatalf("failed refresh changed history: got %v, want %v", history, accepted)
			}
		})
	}
}
