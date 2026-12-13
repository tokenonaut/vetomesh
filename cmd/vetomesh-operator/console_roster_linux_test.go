package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func approvedRosterCut(now time.Time) model.Snapshot {
	return model.Snapshot{
		APIVersion: "v1alpha1", TenantID: "tenant-a", SourceID: "approved", SnapshotID: "cut-1", Revision: 1,
		AsOf: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Completeness: "COMPLETE",
		Systems: []model.System{},
		Hosts: []model.Host{{
			ID: "host", Name: "worker", Kind: "KUBERNETES", ClusterUID: "cluster-a", NodeUID: "node-a", BootID: "boot-a",
			Status: "UNENROLLED", EntitiesState: "COMPLETE", SoftwareState: "UNKNOWN", UsagesState: "UNKNOWN", Gaps: []string{"agent missing"},
		}},
		Entities: []model.Entity{
			{ID: "pod", HostID: "host", Kind: "POD", Name: "marker", Namespace: "workloads", UID: "pod-a"},
			{ID: "container", HostID: "host", Kind: "CONTAINER", Name: "target", PlacementID: "pod",
				Role: "REGULAR", ContainerID: "containerd://abc", ImageDigest: testfixture.Digest([]byte("image")), Root: "root"},
		},
	}
}

func consoleRosterArgs(t *testing.T, cut model.Snapshot, until time.Time, allowNodeWatch func(string) bool) []string {
	t.Helper()
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"marker","namespace":"workloads","uid":"pod-a","resourceVersion":"pod-7"},
		"spec":{"nodeName":"worker","containers":[{"name":"target"}]},
		"status":{"containerStatuses":[{"name":"target","containerID":"containerd://abc"}]}}`
	const node = `{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","uid":"node-a","resourceVersion":"node-9"},"status":{"nodeInfo":{"bootID":"boot-a"}}}`
	dir := t.TempDir()
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var kind, rv, item, token string
		switch r.URL.Path {
		case "/api/v1/namespaces/workloads/pods":
			kind, rv, item, token = "PodList", "pod-7", pod, "pod-reader"
		case "/api/v1/nodes":
			kind, rv, item, token = "NodeList", "node-9", node, "node-reader"
		default:
			t.Errorf("unexpected resource %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("unexpected roster method or reader")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") != "true" {
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":%q},"items":[%s]}`, kind, rv, item)
			return
		}
		if r.URL.Query().Get("resourceVersion") != rv {
			t.Errorf("watch did not use original %s resource version", kind)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if kind == "NodeList" && allowNodeWatch != nil && !allowNodeWatch(dir) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(kube.Close)
	enrollment := expectedRosterEnrollment{
		Origin: kube.URL, Namespace: "workloads", TenantID: "tenant-a", ClusterUID: "cluster-a",
		IntentRevision: 7, IntentDigest: testfixture.Digest([]byte("intent")), TrustRevision: 3, ValidUntil: until,
	}
	args := []string{"expected-roster", "--console-source", "approved"}
	for option, contents := range map[string][]byte{
		"enrollment":     channelTestJSON(t, enrollment),
		"kube-ca":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}),
		"pod-list-token": []byte("pod-reader"), "node-list-token": []byte("node-reader"),
		"console-snapshot": append(channelTestJSON(t, cut), '\n'),
	} {
		path := filepath.Join(dir, option)
		testfixture.WriteFile(t, path, contents)
		args = append(args, "--"+option, path)
	}
	return args
}

func TestExpectedRosterConsoleSignedReplay(t *testing.T) {
	now := time.Now().UTC()
	cut := approvedRosterCut(now)
	until := now.Add(5 * time.Second)
	var out bytes.Buffer
	if err := runContext(t.Context(), consoleRosterArgs(t, cut, until, nil), &out); err != nil {
		t.Fatal(err)
	}
	body := out.Bytes()
	var got model.Snapshot
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.After(now) || got.ExpiresAt.After(until) {
		t.Fatalf("unexpected joined expiry %v", got.ExpiresAt)
	}
	cut.ExpiresAt = got.ExpiresAt
	if !bytes.Equal(body, channelTestJSON(t, cut)) {
		t.Fatal("expected the original cut with only its expiry shortened")
	}

	key := testfixture.NewKey(t)
	sign := func(b []byte) []byte {
		return ed25519.Sign(key, append([]byte("vetomesh.console.snapshot.v1\x00"), b...))
	}
	sig := sign(body)
	dir := filepath.Join(t.TempDir(), "ledger")
	open := func() *ledger.Store {
		db, err := ledger.OpenSigned(dir, "tenant-a", "approved", key.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		return db
	}
	db := open()
	if err := db.ImportSigned(body, sig, now); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	if err := db.ImportSigned(body, sig, got.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	changed := append(bytes.Clone(body), '\n')
	if err := db.ImportSigned(changed, sign(changed), got.ExpiresAt); !errors.Is(err, ledger.ErrRejected) {
		t.Fatalf("expected rejection of different signed bytes under the same ID, got %v", err)
	}
	state, err := db.State("", got.ExpiresAt)
	if err != nil || len(state.History) != 1 || state.Freshness != "STALE" || !bytes.Equal(channelTestJSON(t, state.Snapshot), body) {
		t.Fatalf("replay changed history or freshness: %v, %v", state.History, err)
	}
}

func TestExpectedRosterConsoleWindow(t *testing.T) {
	for _, tc := range []struct {
		name               string
		sourceTTL, wantTTL time.Duration
	}{
		{"producer expires first", 4 * time.Second, 4 * time.Second},
		{"ten seconds from original observation", time.Minute, 9 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			cut := approvedRosterCut(now)
			cut.ExpiresAt = now.Add(tc.sourceTTL)
			args := consoleRosterArgs(t, cut, now.Add(time.Minute), nil)
			var out bytes.Buffer
			if err := runContext(t.Context(), args, &out); err != nil {
				t.Fatal(err)
			}
			cut.ExpiresAt = now.Add(tc.wantTTL)
			if !bytes.Equal(out.Bytes(), channelTestJSON(t, cut)) {
				t.Fatalf("expected original inventory expiring at %v", cut.ExpiresAt)
			}
		})
	}
}

func TestExpectedRosterConsoleRejectsConflictingCut(t *testing.T) {
	for name, change := range map[string]func(*model.Snapshot){
		"wrong source":      func(s *model.Snapshot) { s.SourceID = "other" },
		"wrong tenant":      func(s *model.Snapshot) { s.TenantID = "other" },
		"expired":           func(s *model.Snapshot) { s.ExpiresAt = s.AsOf.Add(time.Millisecond) },
		"too old":           func(s *model.Snapshot) { s.AsOf = s.AsOf.Add(-time.Minute) },
		"partial":           func(s *model.Snapshot) { s.Completeness, s.Gaps = "PARTIAL", []string{"missing hosts"} },
		"node reboot":       func(s *model.Snapshot) { s.Hosts[0].BootID = "boot-b" },
		"replacement Pod":   func(s *model.Snapshot) { s.Entities[0].UID = "pod-b" },
		"container restart": func(s *model.Snapshot) { s.Entities[1].ContainerID = "containerd://def" },
		"missing slot":      func(s *model.Snapshot) { s.Entities = s.Entities[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().UTC()
			cut := approvedRosterCut(now)
			change(&cut)
			args := consoleRosterArgs(t, cut, now.Add(time.Minute), nil)
			var out bytes.Buffer
			if err := runContext(t.Context(), args, &out); err == nil || out.Len() != 0 {
				t.Fatalf("expected refusal without output, got %v and %d bytes", err, out.Len())
			}
		})
	}
}

func TestExpectedRosterConsoleInvalidatedDuringWatch(t *testing.T) {
	for _, mode := range []string{"cancel", "watch denied", "console-snapshot", "node-list-token"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now().UTC()
			cut := approvedRosterCut(now)
			// Remove only the final newline. The new input is still valid and
			// describes exactly the same membership.
			replacement := channelTestJSON(t, cut)
			if mode == "node-list-token" {
				replacement = []byte("rotated")
			}
			var reached atomic.Bool
			args := consoleRosterArgs(t, cut, now.Add(time.Minute), func(dir string) bool {
				reached.Store(true)
				switch mode {
				case "watch denied":
					return false
				case "cancel":
					cancel()
				default:
					if err := os.WriteFile(filepath.Join(dir, mode), replacement, 0600); err != nil {
						t.Errorf("replace fixture input: %v", err)
					}
				}
				return true
			})
			var out bytes.Buffer
			err := runContext(ctx, args, &out)
			if err == nil || out.Len() != 0 {
				t.Fatalf("expected refusal without output, got %v and %d bytes", err, out.Len())
			}
			if !reached.Load() {
				t.Fatal("did not reach Node WATCH")
			}
			if mode != "cancel" && mode != "watch denied" && !strings.Contains(err.Error(), "administrator inputs changed") {
				t.Fatalf("expected changed input refusal, got %v", err)
			}
		})
	}
}

func TestExpectedRosterConsoleShortWrite(t *testing.T) {
	now := time.Now().UTC()
	args := consoleRosterArgs(t, approvedRosterCut(now), now.Add(time.Minute), nil)
	short := evidenceWriter(func(p []byte) (int, error) { return len(p) - 1, nil })
	if err := runContext(t.Context(), args, short); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected short write, got %v", err)
	}
}
