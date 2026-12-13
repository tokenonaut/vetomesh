package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/planner"
)

func TestNodePlanRejectsRequestSelectedSources(t *testing.T) {
	var out bytes.Buffer
	if code := runNodePlan([]string{"--capabilities", "fixture.json"}, &out); code != 2 || !strings.Contains(out.String(), "INVALID_ARGUMENT") {
		t.Fatalf("caller-selected evidence accepted: %d %s", code, &out)
	}
}

func TestNodePlanEmitsCompatibilityRejection(t *testing.T) {
	for _, d := range []capabilities.CompatibilityResult{
		{State: capabilities.Unknown, Reason: capabilities.FactNotObserved},
		{State: capabilities.Unsupported, Reason: capabilities.FactUnsupported},
	} {
		d.Fact = capabilities.FactID{Kind: capabilities.Hook, Name: "sys-enter-getpid"}
		var out bytes.Buffer
		if code := writeNodeRejection(json.NewEncoder(&out), planner.CapabilitiesNotConfirmed, &d, nil); code != 1 {
			t.Fatal(code)
		}
		var wire struct {
			Compatibility        capabilities.CompatibilityResult
			Rejection            planner.Rejection
			ActivationAuthorized bool
		}
		if err := json.Unmarshal(out.Bytes(), &wire); err != nil || wire.Rejection != planner.CapabilitiesNotConfirmed || wire.Compatibility != d || wire.ActivationAuthorized {
			t.Fatalf("rejection: %s", out.Bytes())
		}
	}
}
