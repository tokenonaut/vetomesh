package qualification_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

type syntheticResponse struct {
	watch, cursor, revision string
	status                  int
	body                    string
}

type syntheticTransport struct {
	responses []syntheticResponse
	requests  int
}

// RoundTrip is in-process; no socket, real cluster, or credentials are used.
func (s *syntheticTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if s.requests >= len(s.responses) {
		return nil, errors.New("unexpected synthetic request")
	}
	x := s.responses[s.requests]
	s.requests++
	query := req.URL.Query()
	if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/qualification/pods" ||
		query.Get("watch") != x.watch || query.Get("continue") != x.cursor ||
		query.Get("resourceVersion") != x.revision ||
		(x.watch == "" && query.Get("limit") != "128") {
		return nil, errors.New("synthetic request differs from the fixture contract")
	}
	return &http.Response{StatusCode: x.status, Body: io.NopCloser(strings.NewReader(x.body))}, nil
}

func pod(name, uid string) string {
	return fmt.Sprintf(`{"metadata":{"namespace":"qualification","name":%q,"uid":%q},"spec":{"nodeName":"inert-node"}}`, name, uid)
}

func podList(rv, next string, rows ...string) string {
	return fmt.Sprintf(`{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`,
		rv, next, strings.Join(rows, ","))
}

func watchEvent(kind, row string) string {
	return fmt.Sprintf("{\"type\":%q,\"object\":%s}\n", kind, row)
}

func TestQualificationCollectionKeepsOnlyCompleteAttemptAndCurrentIdentity(t *testing.T) {
	transport := &syntheticTransport{responses: []syntheticResponse{
		{status: http.StatusOK, body: podList("rv-old", "expired-cursor", pod("abandoned", "abandoned-uid"))},
		{cursor: "expired-cursor", status: http.StatusGone, body: `{"metadata":{"continue":"ignore-replacement"}}`},
		{status: http.StatusOK, body: podList("rv-new", "next-page", pod("alpha", "alpha-old"))},
		{cursor: "next-page", status: http.StatusOK, body: podList("rv-new", "", pod("beta", "beta-uid"))},
		{watch: "true", revision: "rv-new", status: http.StatusOK,
			body: watchEvent("ADDED", pod("alpha", "alpha-new")) +
				watchEvent("DELETED", pod("alpha", "alpha-old"))},
	}}
	c, err := kubeinventory.NewPods(&http.Client{Transport: transport}, "https://qualification.invalid", "qualification")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.RunOnce(context.Background()); !errors.Is(err, kubeinventory.ErrWatchClosed) {
		t.Fatalf("unexpected collector outcome: %v", err)
	}
	got, ok := c.Latest()
	if !ok || got.Live || got.ListResourceVersion != "rv-new" || transport.requests != len(transport.responses) {
		t.Fatalf("expected a complete diagnostic publication, got %+v (%d requests)", got, transport.requests)
	}
	if len(got.Rows) != 2 || got.Rows[0].Name != "alpha" || got.Rows[0].UID != "alpha-new" ||
		got.Rows[1].Name != "beta" || got.Rows[1].UID != "beta-uid" {
		t.Fatalf("partial attempt or replaced identity leaked into diagnostics: %+v", got.Rows)
	}
}

func BenchmarkOfflinePodList(b *testing.B) {
	rows := make([]string, 100)
	for i := range rows {
		rows[i] = pod(fmt.Sprintf("pod-%03d", i), fmt.Sprintf("uid-%03d", i))
	}
	payload := podList("rv-inert", "", rows...)
	responses := []syntheticResponse{
		{status: http.StatusOK, body: payload},
		{watch: "true", revision: "rv-inert", status: http.StatusOK},
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		transport := &syntheticTransport{responses: responses}
		c, err := kubeinventory.NewPods(&http.Client{Transport: transport}, "https://qualification.invalid", "qualification")
		if err != nil {
			b.Fatal(err)
		}
		if err := c.RunOnce(context.Background()); !errors.Is(err, kubeinventory.ErrWatchClosed) {
			b.Fatal(err)
		}
		got, ok := c.Latest()
		if !ok || len(got.Rows) != 100 || got.Live {
			b.Fatalf("unexpected diagnostic publication: %+v", got)
		}
	}
}
