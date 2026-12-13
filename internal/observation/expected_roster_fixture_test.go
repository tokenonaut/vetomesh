package observation

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func ExpectedRosterFixture(t *testing.T, extraPods ...string) ExpectedRosterReadConfig {
	t.Helper()
	api := bindingAPI(t, new(atomic.Bool), new(atomic.Bool), extraPods...)
	return expectedRosterConfig(api)
}

func ExpectedEmptyRosterFixture(t *testing.T) ExpectedRosterReadConfig {
	t.Helper()
	return expectedRosterConfig(bindingAPI(t, nil, new(atomic.Bool)))
}

func ExpectedRosterWatchFixture(t *testing.T, replace bool) (ExpectedRosterReadConfig, func()) {
	t.Helper()
	trigger := make(chan struct{})
	api := bindingAPIWithWatch(t, new(atomic.Bool), new(atomic.Bool), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/lab/pods" {
			<-r.Context().Done()
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-trigger:
		}
		if replace {
			fmt.Fprintln(w, `{"type":"DELETED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"lab","name":"work","uid":"pod-uid","resourceVersion":"delete"}}}`)
			fmt.Fprintln(w, `{"type":"ADDED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"lab","name":"work","uid":"new-pod-uid","resourceVersion":"replace"}}}`)
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			<-r.Context().Done()
		}
	})
	return expectedRosterConfig(api), func() { close(trigger) }
}

func expectedRosterConfig(api kubeAPIEnrollment) ExpectedRosterReadConfig {
	return ExpectedRosterReadConfig{
		TenantID: "tenant", ClusterUID: "cluster", Origin: api.origin, Namespace: api.namespace,
		PodToken: api.pod.token, NodeToken: api.node.token, KubernetesCA: api.caPEM,
		IntentRevision: api.pod.intent.revision, IntentDigest: api.pod.intent.digest,
		TrustRevision: api.pod.trustRevision, ValidUntil: time.Now().Add(5 * time.Second),
	}
}

func TestExpectedRosterAtElapsedCutoff(t *testing.T) {
	view, err := ReadExpectedRoster(t.Context(), ExpectedRosterFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	g := view.guard
	s := g.store
	s.clock = func() (time.Time, time.Time) { return g.evaluatedAt, g.elapsedUntil }
	if _, err := view.Read(); err != errTime {
		t.Fatalf("elapsed expiry with constant wall clock: %v", err)
	}
}

func TestExpectedRosterRejectsForeignListLineage(t *testing.T) {
	first, err := ReadExpectedRoster(t.Context(), ExpectedRosterFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	second, err := ReadExpectedRoster(ctx, ExpectedRosterFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	mixed := *first.guard
	mixed.nl = second.guard.nl
	if err := (ExpectedRosterView{&mixed}).WithCurrentUntil(func(time.Time, time.Time) error {
		t.Fatal("foreign enrollment supplied the Node LIST")
		return nil
	}); err == nil {
		t.Fatal("foreign LIST lineage accepted")
	}
}
