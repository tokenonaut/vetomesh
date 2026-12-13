package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"testing"
)

func TestHostFactsRejectsArguments(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"host-facts", "--root", "/tmp"}, &out); code != 2 {
		t.Fatalf("exit %d, want usage error", code)
	}
	var result struct{ Scope, Reason string }
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Scope != "LOCAL_HOST_FACTS" || result.Reason != "INVALID_ARGUMENT" {
		t.Fatalf("missing diagnostic usage error")
	}
}

func TestHostFactsReportsLocalScope(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{"host-facts"}, &out)
	var h struct {
		Scope, Status, Reason string
		BootID                struct{ State, Reason string }
	}
	if err := json.Unmarshal(out.Bytes(), &h); err != nil || h.Scope != "LOCAL_HOST_FACTS" {
		t.Fatal("expected a local host JSON report")
	}
	switch h.Status {
	case "COMPLETE", "PARTIAL":
		if code != 0 || h.BootID.State != "OBSERVED" {
			t.Fatal("missing observed boot or incorrect exit")
		}
	case "REJECTED":
		if code != 1 || h.BootID.State != "UNKNOWN" || h.BootID.Reason == "" {
			t.Fatal("missing rejection reason or incorrect exit")
		}
	default:
		t.Fatalf("unexpected status %q", h.Status)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "android" && h.Reason != "PLATFORM_UNAVAILABLE" {
		t.Fatal("unsupported platform returned local Linux readings")
	}
}
