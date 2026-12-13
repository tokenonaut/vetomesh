package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/observation"
)

func TestConsoleRosterRequiresBothOptions(t *testing.T) {
	var help bytes.Buffer
	if err := runContext(t.Context(), []string{"expected-roster", "--help"}, &help); err != nil || !strings.Contains(help.String(), "--console-snapshot FILE --console-source ID") {
		t.Fatal("missing explicit console reconciliation options", err)
	}
	base := []string{"expected-roster", "--enrollment", "unused", "--kube-ca", "unused", "--pod-list-token", "unused", "--node-list-token", "unused"}
	for _, extra := range [][]string{
		{"--console-source", "test"},
		{"--console-snapshot", "test"},
		{"--console-source=", "--console-snapshot="},
		{"--console-source", "test", "--console-snapshot", "cut", "--presence", "file"},
	} {
		if err := runContext(t.Context(), append(base, extra...), io.Discard); err == nil || !strings.Contains(err.Error(), "console") {
			t.Fatalf("expected invalid console mode for %v, got %v", extra, err)
		}
	}
}

func TestConsoleRosterRejectsUnissuedView(t *testing.T) {
	now := time.Now().UTC()
	raw := []byte(`{"apiVersion":"v1alpha1","tenantId":"team","sourceId":"trusted","snapshotId":"s","revision":1,"asOf":"` + now.Add(-time.Second).Format(time.RFC3339Nano) + `","expiresAt":"` + now.Add(time.Minute).Format(time.RFC3339Nano) + `","completeness":"COMPLETE","hosts":[],"systems":[],"entities":[]}`)
	prepare, err := prepareConsoleRoster(raw, "team", "trusted", now)
	if err != nil {
		t.Fatal(err)
	}
	if body, _, err := prepare(observation.ExpectedRosterView{}, now.Add(time.Second)); err == nil || len(body) != 0 {
		t.Fatal("unissued roster accepted")
	}
}
