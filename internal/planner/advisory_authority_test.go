package planner

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

func TestAdvisoryClassificationDoesNotProvidePolicyAuthority(t *testing.T) {
	for _, status := range []string{"UNKNOWN", "NOT_AFFECTED", "FIXED", "AFFECTED"} {
		t.Run(status, func(t *testing.T) {
			spec, req, report := syntheticManifest()
			spec.Applicability.Status = status
			required, rejected := requirements(spec, req, report)
			if status != "AFFECTED" {
				if required != nil || rejected != UnsupportedSemantics {
					t.Fatalf("non-affected classification admitted observation requirements: %v, %s", required, rejected)
				}
				return
			}
			if required == nil || rejected != "" {
				t.Fatalf("known inert OBSERVE fixture did not reach proof gate: %v, %s", required, rejected)
			}
			compatibility, rejected := checkCapabilityProof(req, required)
			if rejected != CapabilitiesUntrusted || compatibility.State == capabilities.Supported {
				t.Fatalf("classification alone crossed the independent proof gate: %+v, %s", compatibility, rejected)
			}
		})
	}
}
