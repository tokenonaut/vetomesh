package kubeinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const podsPath = "/api/v1/namespaces/lab/pods"
const nodesPath = "/api/v1/nodes"

type step struct {
	path, token, resourceVersion string
	status                       int
	body                         string
	wait                         bool
}

func scripted(t *testing.T, steps ...step) *httptest.Server {
	t.Helper()
	var seen atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(seen.Add(1)) - 1
		if i >= len(steps) {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(500)
			return
		}
		s := steps[i]
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != s.path || r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected method, accept, or path: %s %s", r.Method, r.URL.Path)
		}
		if s.resourceVersion != "" {
			if len(q) != 4 || q.Get("watch") != "true" || q.Get("allowWatchBookmarks") != "true" ||
				q.Get("resourceVersion") != s.resourceVersion || q.Get("timeoutSeconds") != "15" {
				t.Errorf("unexpected WATCH query %s", r.URL.RawQuery)
			}
		} else if q.Get("limit") != "128" || q.Get("continue") != s.token ||
			len(q) != 1 && (len(q) != 2 || s.token == "") {
			t.Errorf("unexpected LIST query %s", r.URL.RawQuery)
		}
		w.WriteHeader(s.status)
		_, _ = fmt.Fprint(w, s.body)
		if s.wait {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush: %v", err)
			}
			<-r.Context().Done()
		}
	}))
	t.Cleanup(func() {
		server.Close()
		if got := int(seen.Load()); got != len(steps) {
			t.Errorf("only %d of %d expected requests", got, len(steps))
		}
	})
	return server
}

func list(kind, rv, cursor string, items ...string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`,
		kind, rv, cursor, strings.Join(items, ","))
}

func pod(namespace, name, uid string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":%q,"name":%q,"uid":%q}}`, namespace, name, uid)
}

func newPods(t *testing.T, server *httptest.Server) *Collector {
	t.Helper()
	collector, err := NewPods(server.Client(), server.URL, "lab")
	if err != nil {
		t.Fatal(err)
	}
	return collector
}

func expectErr(t *testing.T, c *Collector, want error) {
	t.Helper()
	if got := c.RunOnce(context.Background()); !errors.Is(got, want) {
		t.Fatalf("error %v; want %v", got, want)
	}
}

func TestContinuationGoneStartsNewList(t *testing.T) {
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "old", "cursor", pod("lab", "partial", "partial-uid"))},
		step{path: podsPath, token: "cursor", status: 410, body: `{"metadata":{"continue":"must-ignore"}}`},
		step{path: podsPath, status: 200, body: list("PodList", "current", "", pod("lab", "full", "full-uid"))},
		step{path: podsPath, status: 200, resourceVersion: "current"},
	)
	c := newPods(t, s)
	expectErr(t, c, ErrWatchClosed)
	snapshot, ok := c.Latest()
	if !ok || snapshot.Live || snapshot.Generation != 2 || snapshot.ListResourceVersion != "current" ||
		len(snapshot.Rows) != 1 || snapshot.Rows[0].UID != "full-uid" {
		t.Fatalf("unexpected publication %+v", snapshot)
	}
}

func TestWatchHTTPGonePreservesPublicationAndNextCycleRelists(t *testing.T) {
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "first", "", pod("lab", "earlier", "uid-a"))},
		step{path: podsPath, status: 200, resourceVersion: "first"},
		step{path: podsPath, status: 200, body: list("PodList", "second", "", pod("lab", "unaccepted", "uid-b"))},
		step{path: podsPath, status: 410, resourceVersion: "second"},
		step{path: podsPath, status: 200, body: list("PodList", "third", "", pod("lab", "later", "uid-c"))},
		step{path: podsPath, status: 200, resourceVersion: "third"},
	)
	c := newPods(t, s)
	expectErr(t, c, ErrWatchClosed)
	first, _ := c.Latest()
	expectErr(t, c, ErrExpired)
	stale, _ := c.Latest()
	if stale.Live || stale.Generation != first.Generation || stale.Rows[0].UID != "uid-a" ||
		!stale.ListStartedAt.Equal(first.ListStartedAt) {
		t.Fatalf("old publication was altered %+v", stale)
	}
	expectErr(t, c, ErrWatchClosed)
	last, _ := c.Latest()
	if last.Rows[0].UID != "uid-c" {
		t.Fatalf("wrong replacement %+v", last)
	}
}

func TestStreamExpiredRequiresRelist(t *testing.T) {
	node := `{"apiVersion":"v1","kind":"Node","metadata":{"name":"node","uid":"node-uid"},"status":{"nodeInfo":{"bootID":"boot-uid"}}}`
	s := scripted(t,
		step{path: nodesPath, status: 200, body: list("NodeList", "rv-1", "", node)},
		step{path: nodesPath, resourceVersion: "rv-1", status: 200, body: "{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n"},
		step{path: nodesPath, status: 200, body: list("NodeList", "rv-2", "")},
		step{path: nodesPath, resourceVersion: "rv-2", status: 200},
	)
	c, err := NewNodes(s.Client(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	expectErr(t, c, ErrExpired)
	stale, _ := c.Latest()
	if stale.Live || len(stale.Rows) != 1 || stale.Rows[0].BootID != "boot-uid" {
		t.Fatalf("wrong stale node view %+v", stale)
	}
	expectErr(t, c, ErrWatchClosed)
	fresh, _ := c.Latest()
	if len(fresh.Rows) != 0 {
		t.Fatal("complete relist did not remove missing node")
	}
}

func TestUIDReplacementCancellationAndIndependentReaderDeadline(t *testing.T) {
	frames := `{"type":"ADDED","object":` + pod("lab", "same", "uid-b") + "}\n" +
		`{"type":"DELETED","object":` + pod("lab", "same", "uid-a") + "}\n"
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "rv", "", pod("lab", "same", "uid-a"))},
		step{path: podsPath, resourceVersion: "rv", status: 200, body: frames, wait: true},
	)
	c := newPods(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- c.RunOnce(ctx) }()
	var live Snapshot
	for {
		snapshot, ok := c.Latest()
		if ok && snapshot.Live && len(snapshot.Rows) == 1 && snapshot.Rows[0].UID == "uid-b" {
			live = snapshot
			break
		}
		select {
		case err := <-result:
			t.Fatalf("WATCH closed before replacement: %v", err)
		case <-ctx.Done():
			t.Fatal("WATCH did not publish replacement")
		case <-time.After(time.Millisecond):
		}
	}
	if err := c.RunOnce(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatalf("second writer error: %v", err)
	}
	// Exercise the monotonic read gate without waiting for a worker's timer.
	// Use a separate diagnostic cache so the running stream is untouched.
	reader := &Collector{published: &publication{deadline: time.Now().Add(-time.Millisecond), live: true}}
	sampled, _ := reader.Latest()
	if sampled.Live {
		t.Fatal("reader exposed expired stream")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel returned %v", err)
	}
	stale, _ := c.Latest()
	if stale.Live || stale.Rows[0].UID != "uid-b" || !stale.ListStartedAt.Equal(live.ListStartedAt) {
		t.Fatalf("cancel changed publication %+v", stale)
	}
}

func TestBadPagesNeverPublish(t *testing.T) {
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "a", "m", pod("lab", "ok", "uid"))},
		step{path: podsPath, status: 200, body: list("PodList", "b", ""), token: "m"},
		step{path: podsPath, status: 200, body: list("PodList", "a", "", pod("other", "outside", "uid"))},
		step{path: podsPath, status: 200, body: list("NodeList", "a", "")},
		step{path: podsPath, status: 200, body: strings.Repeat(" ", listBytes+1)},
	)
	c := newPods(t, s)
	for _, want := range []error{ErrProtocol, ErrProtocol, ErrProtocol, ErrLimit} {
		expectErr(t, c, want)
	}
	if _, exists := c.Latest(); exists {
		t.Fatal("bad or partial LIST was published")
	}
}

func TestNestedObjectsMayOmitTypeMetaButCannotConflict(t *testing.T) {
	initial := `{"metadata":{"namespace":"lab","name":"pod","uid":"uid-1"}}`
	replacement := `{"metadata":{"namespace":"lab","name":"pod","uid":"uid-2"}}`
	wrongKind := `{"kind":"Node","metadata":{"namespace":"lab","name":"pod","uid":"uid-3"}}`
	wrongVersion := `{"apiVersion":"apps/v1","metadata":{"namespace":"lab","name":"pod","uid":"uid-4"}}`
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "one", "", initial)},
		step{path: podsPath, status: 200, resourceVersion: "one", body: `{"type":"ADDED","object":` + replacement + "}\n"},
		step{path: podsPath, status: 200, body: list("PodList", "two", "", wrongKind)},
		step{path: podsPath, status: 200, body: list("PodList", "three", "", initial)},
		step{path: podsPath, status: 200, resourceVersion: "three", body: `{"type":"MODIFIED","object":` + wrongVersion + "}\n"},
	)
	c := newPods(t, s)
	expectErr(t, c, ErrWatchClosed)
	before, ok := c.Latest()
	if !ok || len(before.Rows) != 1 || before.Rows[0].UID != "uid-2" {
		t.Fatalf("valid nested object without TypeMeta was lost: %+v", before)
	}
	expectErr(t, c, ErrProtocol)
	after, _ := c.Latest()
	if after.Generation != before.Generation || after.Rows[0].UID != "uid-2" {
		t.Fatalf("conflicting LIST kind published: %+v", after)
	}
	expectErr(t, c, ErrProtocol)
	after, _ = c.Latest()
	if after.Live || len(after.Rows) != 1 || after.Rows[0].UID != "uid-1" {
		t.Fatalf("conflicting WATCH version affected publication: %+v", after)
	}
}

func TestServerCannotExceedPageRowLimit(t *testing.T) {
	rows := make([]string, pageSize+1)
	for i := range rows {
		rows[i] = pod("lab", fmt.Sprintf("pod-%d", i), fmt.Sprintf("uid-%d", i))
	}
	s := scripted(t, step{path: podsPath, status: 200, body: list("PodList", "a", "", rows...)})
	c := newPods(t, s)
	expectErr(t, c, ErrLimit)
	if _, ok := c.Latest(); ok {
		t.Fatal("too many rows published")
	}
}

func TestCancellationBeforeWatchHandshakeNeverPublishes(t *testing.T) {
	arrived := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			close(arrived)
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, list("PodList", "one", "", pod("lab", "pod", "uid")))
	}))
	defer server.Close()
	c := newPods(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- c.RunOnce(ctx) }()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("WATCH request not received")
	}
	if _, ok := c.Latest(); ok {
		t.Fatal("pending handshake published a view")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel returned %v", err)
	}
	if _, ok := c.Latest(); ok {
		t.Fatal("canceled handshake published a view")
	}
}

func TestWatchRejectsOversizeAndTruncatedFrame(t *testing.T) {
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "a", "")},
		step{path: podsPath, status: 200, resourceVersion: "a", body: strings.Repeat("x", eventBytes+1) + "\n"},
		step{path: podsPath, status: 200, body: list("PodList", "a", "")},
		step{path: podsPath, status: 200, resourceVersion: "a", body: `{"type":"ADDED"`},
	)
	c := newPods(t, s)
	expectErr(t, c, ErrLimit)
	expectErr(t, c, ErrProtocol)
	stale, _ := c.Latest()
	if stale.Live {
		t.Fatal("invalid WATCH left publication live")
	}
}

func TestOnlyHTTPSAndNoRedirect(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("collector followed a redirect")
	}))
	defer other.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	for _, origin := range []string{"http://test", "https://user:test@localhost", "https://test/extra", "https://test?a=b"} {
		if _, err := NewPods(s.Client(), origin, "lab"); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("accepted %q", origin)
		}
	}
	if _, err := NewPods(s.Client(), s.URL, "../lab"); !errors.Is(err, ErrConfiguration) {
		t.Fatal("accepted invalid namespace")
	}
	c := newPods(t, s)
	var status *StatusError
	if err := c.RunOnce(context.Background()); !errors.As(err, &status) || status.Code != 307 {
		t.Fatalf("redirect returned %v", err)
	}
}

func TestDeletedObjectIdentityRemovesOnlyExactUID(t *testing.T) {
	s := scripted(t,
		step{path: podsPath, status: 200, body: list("PodList", "first", "", pod("lab", "one", "uid-one"), pod("lab", "two", "uid-two"))},
		step{path: podsPath, status: 200, resourceVersion: "first", body: `{"type":"DELETED","object":` + pod("lab", "one", "uid-one") + "}\n"},
	)
	c := newPods(t, s)
	expectErr(t, c, ErrWatchClosed)
	stale, _ := c.Latest()
	if len(stale.Rows) != 1 || stale.Rows[0].Name != "two" {
		t.Fatalf("delete removed unexpected rows: %+v", stale)
	}
	// Public copy is not mutable collector state.
	stale.Rows[0].UID = "caller-change"
	again, _ := c.Latest()
	if again.Rows[0].UID != "uid-two" {
		t.Fatal("caller mutated collector view")
	}
}

func TestSplitFrameReaderAndBookmark(t *testing.T) {
	c := &Collector{namespace: "lab", objectKind: "Pod"}
	p := &publication{deadline: time.Now().Add(time.Second), rows: make(map[string]Row)}
	a, _ := json.Marshal(event{Type: "ADDED", Object: json.RawMessage(pod("lab", "a", "a-uid"))})
	input := strings.NewReader(string(a[:5]))
	later := strings.NewReader(string(a[5:]) + "\n{\"type\":\"BOOKMARK\",\"object\":{}}\n")
	if err := c.consume(context.Background(), p, io.MultiReader(input, later)); !errors.Is(err, ErrWatchClosed) {
		t.Fatal(err)
	}
	if p.rows["a"].UID != "a-uid" {
		t.Fatal("split event not assembled")
	}
}
