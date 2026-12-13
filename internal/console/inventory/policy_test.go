package inventory_test

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func assigned() model.Snapshot {
	s := running()
	s.Policies = []model.Policy{
		{ID: "p", Name: "policy", Owner: "API", Version: "v3", Scenario: "scenario", Digest: hash, Effect: "OBSERVE", Operation: "read", Maturity: "UNTESTED"},
	}
	s.Assignments = []model.Assignment{
		{PolicyID: "p", TargetKind: "HOST", TargetID: "host", Desired: "v3", Observed: "v2", Confirmed: "v1", BootID: "boot", ExpiresAt: "2026-12-01T10:15:00Z"},
		{PolicyID: "p", TargetKind: "SYSTEM", TargetID: "system", Desired: "v3"},
	}
	return s
}

func TestPolicyAssignments(t *testing.T) {
	check(t, assigned, map[string]func(*model.Snapshot){
		"two owners":       func(s *model.Snapshot) { p := s.Policies[0]; p.Owner = "GITOPS"; s.Policies = append(s.Policies, p) },
		"unknown owner":    func(s *model.Snapshot) { s.Policies[0].Owner = "both" },
		"unknown effect":   func(s *model.Snapshot) { s.Policies[0].Effect = "KILL" },
		"unknown maturity": func(s *model.Snapshot) { s.Policies[0].Maturity = "READY" },
		"mutable digest":   func(s *model.Snapshot) { s.Policies[0].Digest = "latest" },
		"unknown system":   func(s *model.Snapshot) { s.Assignments[1].TargetID = "host" },
		"unknown host":     func(s *model.Snapshot) { s.Assignments[0].TargetID = "system" },
		"unknown policy":   func(s *model.Snapshot) { s.Policies = nil },
		"conflicting assignment": func(s *model.Snapshot) {
			a := s.Assignments[0]
			a.Desired = "v4"
			s.Assignments = append(s.Assignments, a)
		},
		"stale boot":           func(s *model.Snapshot) { s.Assignments[0].BootID = "other" },
		"no boot":              func(s *model.Snapshot) { s.Assignments[0].BootID = "" },
		"invalid expiry":       func(s *model.Snapshot) { s.Assignments[0].ExpiresAt = "2026-12-01T10:15:00+25:00" },
		"malformed revocation": func(s *model.Snapshot) { s.Recovery = model.Recovery{Epoch: "2", RevokedDigests: []string{"invalid"}} },
	})
}
