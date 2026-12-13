package inventory

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func effect(value string) bool {
	return oneOf(value, "OBSERVE", "DENY_OPERATION", "DENY_PREREQUISITE", "CONTAIN", "REPLACE_CODE")
}

func decimal(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && strconv.FormatUint(n, 10) == value
}

func (idx index) policies(s model.Snapshot) error {
	policies := make(set[string])
	for i, p := range s.Policies {
		if !ids(p.ID, p.Version, p.Scenario) || !policies.add(p.ID) || !text(p.Name, p.Operation) ||
			!oneOf(p.Owner, "API", "GITOPS") || !digest.MatchString(p.Digest) || !effect(p.Effect) ||
			!oneOf(p.Maturity, "DOCUMENTED_MECHANISM", "PUBLIC_POC", "VENDOR_DEMO", "DESIGN_ONLY", "UNKNOWN", "UNTESTED", "PASSED", "FAILED", "NOT_APPLICABLE") {
			return fmt.Errorf("policies[%d]: invalid or duplicate policy", i)
		}
	}

	targets := make(set[[3]string])
	for i, a := range s.Assignments {
		if !policies[a.PolicyID] || !ids(a.Desired) || a.Observed != "" && !ids(a.Observed) || a.Confirmed != "" && !ids(a.Confirmed) ||
			!targets.add([3]string{a.PolicyID, a.TargetKind, a.TargetID}) {
			return fmt.Errorf("assignments[%d]: invalid or duplicate assignment", i)
		}
		switch a.TargetKind {
		case "HOST":
			h, ok := idx.hosts[a.TargetID]
			if !ok || a.BootID != "" && a.BootID != h.BootID || a.Confirmed != "" && a.BootID == "" {
				return fmt.Errorf("assignments[%d]: invalid host or boot", i)
			}
		case "SYSTEM":
			if !idx.systems[a.TargetID] || a.BootID != "" {
				return fmt.Errorf("assignments[%d]: invalid system scope", i)
			}
		default:
			return fmt.Errorf("assignments[%d]: unknown target kind", i)
		}
		if a.ExpiresAt != "" {
			if _, ok := parseTime(a.ExpiresAt); !ok {
				return fmt.Errorf("assignments[%d]: invalid expiry", i)
			}
		}
	}

	r := s.Recovery
	if r.Epoch != "" || len(r.RevokedDigests) > 0 || r.Outcome != "" {
		if !decimal(r.Epoch) {
			return errors.New("invalid recovery epoch")
		}
	}
	revoked := make(set[string])
	for _, d := range r.RevokedDigests {
		if !digest.MatchString(d) || !revoked.add(d) {
			return errors.New("invalid or duplicate revoked digest")
		}
	}
	return nil
}
