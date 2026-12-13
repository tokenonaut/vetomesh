// Package plan computes non-executable review proposals from a single inventory cut.
package plan

import (
	"maps"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// Calculate never authorizes activation. Permissions cover writing local drafts only.
// A system selects its listed entities, not every entity sharing the same host.
func Calculate(state model.State, req model.Request, now time.Time) model.Preview {
	p := model.Preview{Request: req, CreatedAt: now.UTC(), Overlaps: []string{}, Blockers: []string{}}
	block := func(reason string) { p.Blockers = append(p.Blockers, reason) }
	s := state.Snapshot
	if s == nil {
		block("No complete inventory")
		return p
	}
	if state.Freshness != "FRESH" || s.Completeness != "COMPLETE" || now.Before(s.AsOf) || !now.Before(s.ExpiresAt) || req.SnapshotDigest != state.SnapshotDigest {
		block("Refresh inventory and recalculate scope")
	}
	policies := make(map[string]model.Policy)
	for _, policy := range s.Policies {
		policies[policy.ID] = policy
	}
	policy, ok := policies[req.PolicyID]
	if !ok {
		block("Unknown policy")
		return p
	}
	p.Owner, p.Effect, p.Version = policy.Owner, policy.Effect, policy.Version
	if state.RecoveryGap {
		block("Recovery epoch or revocations inconsistent")
	}
	if policy.Suppressed || slices.Contains(s.Recovery.RevokedDigests, policy.Digest) {
		block("Policy suppressed or revoked")
	}
	if policy.Effect != "OBSERVE" {
		block("Enforcement is unavailable in this profile")
	}
	if policy.Maturity == "DESIGN_ONLY" || policy.Maturity == "UNKNOWN" {
		block("Policy maturity does not permit a proposal")
	}
	if !(req.TargetKind == "SYSTEM" && state.CanProposeSystem || req.TargetKind == "HOST" && state.CanProposeHost) {
		block("Missing proposal permission")
	}
	systems := map[string]bool{}
	entities := map[string]bool{}
	hosts := map[string]bool{}
	if req.TargetKind == "SYSTEM" {
		for _, sys := range s.Systems {
			if sys.ID == req.TargetID {
				systems[sys.ID] = true
				for _, id := range sys.EntityIDs {
					entities[id] = true
				}
			}
		}
	}
	for _, e := range s.Entities {
		if req.TargetKind == "HOST" && e.HostID == req.TargetID {
			entities[e.ID] = true
		}
		if entities[e.ID] {
			hosts[e.HostID] = true
		}
	}
	for _, h := range s.Hosts {
		if req.TargetKind == "HOST" && h.ID == req.TargetID {
			hosts[h.ID] = true
		}
		if hosts[h.ID] && (h.BootID == "" || h.Status != "ONLINE" || h.EntitiesState != "COMPLETE") {
			block("Incomplete target identity or presence: " + h.ID)
		}
	}
	if len(hosts) == 0 {
		block("No resolved targets")
	}
	for _, sys := range s.Systems {
		for _, id := range sys.EntityIDs {
			if entities[id] {
				systems[sys.ID] = true
				break
			}
		}
	}
	if s.Assignments == nil {
		block("Assignment inventory unavailable")
	}
	for _, a := range s.Assignments {
		if a.TargetKind == "SYSTEM" && !systems[a.TargetID] || a.TargetKind == "HOST" && !hosts[a.TargetID] {
			continue
		}
		p.Overlaps = append(p.Overlaps, a.TargetKind+" "+a.TargetID+" / "+a.PolicyID)
		other := policies[a.PolicyID]
		if other.Version != a.Desired {
			var found bool
			other, found = state.PolicyVersions[a.PolicyID][a.Desired]
			if !found {
				block("Unknown assigned version: " + a.PolicyID + " " + a.Desired)
				continue
			}
		}
		if other.Operation == policy.Operation && other.Effect != policy.Effect {
			block("Resolve conflicting effect with " + a.PolicyID)
		}
	}
	p.HostIDs = slices.Sorted(maps.Keys(hosts))
	p.EntityIDs = slices.Sorted(maps.Keys(entities))
	p.SystemIDs = slices.Sorted(maps.Keys(systems))
	slices.Sort(p.Overlaps)
	slices.Sort(p.Blockers)
	p.Allowed = len(p.Blockers) == 0
	return p
}
