package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/encoding/protojson"
)

// ObservationProposal retains the current enrolled node plan and signed lease bound.
type ObservationProposal struct {
	plan   planner.NodePlan
	max    time.Duration
	budget string
}

func (p ObservationProposal) WithCurrent(use func(planner.NodePlanData) error) error {
	return p.plan.WithCurrent(use)
}
func (p ObservationProposal) BudgetDigest() string    { return p.budget }
func (p ObservationProposal) MaxLease() time.Duration { return p.max }

func prepareInstalledPlan(ctx context.Context, emit func(observation.NodeChallenge) error) (observationPlan, error) {
	i, err := observation.ReadInstalledNode(ctx, emit)
	if err != nil {
		return nil, err
	}
	return CompileInstalled(i)
}

// CompileInstalled consumes the opaque installed receipt and the selected
// signed lease profile. Its result has no attachment authority.
func CompileInstalled(i observation.InstalledNode) (ObservationProposal, error) {
	p, rejected := planner.CompileNode(i)
	if rejected != "" {
		return ObservationProposal{}, errors.New(string(rejected))
	}
	var release struct {
		Spec struct {
			Variants []struct {
				ID      string
				Budgets json.RawMessage
			}
			ActiveLease struct {
				DurationMS, RenewalGraceMS        uint32
				Clock, RenewalAuthority, OnExpiry string
			}
			OfflineAction struct{ OnControllerLoss, OnHookAbsent, OnHandleLost string }
		}
	}
	if err := json.Unmarshal(i.Release().ScenarioJSON(), &release); err != nil {
		return ObservationProposal{}, errors.New(string(planner.InvalidRelease))
	}
	l, a := release.Spec.ActiveLease, release.Spec.OfflineAction
	if l.DurationMS == 0 || l.RenewalGraceMS != 0 || l.Clock != "NODE_LOCAL_MONOTONIC" || l.RenewalAuthority != "NEW_AUTHORIZED_INTENT" ||
		l.OnExpiry != "KEEP_LAST_VERIFIED_WITH_EXPIRED_STATUS" || a.OnControllerLoss != "KEEP_LAST_VERIFIED_UNTIL_LEASE" ||
		a.OnHookAbsent != "REPORT_UNSUPPORTED" || a.OnHandleLost != "REPORT_COVERAGE_MISMATCH" {
		return ObservationProposal{}, errors.New(string(planner.UnsupportedSemantics))
	}
	var variant string
	if err := p.WithCurrent(func(d planner.NodePlanData) error { variant = d.Candidate.VariantID; return nil }); err != nil {
		return ObservationProposal{}, err
	}
	for _, v := range release.Spec.Variants {
		if v.ID != variant {
			continue
		}
		budget, err := variantBudgetDigest(v.Budgets)
		if err != nil {
			return ObservationProposal{}, err
		}
		return ObservationProposal{p, min(30*time.Minute, time.Duration(l.DurationMS)*time.Millisecond), budget}, nil
	}
	return ObservationProposal{}, errors.New(string(planner.InvalidRelease))
}

// Scenario JSON uses native manifest integers. Canonical ABI JSON uses decimal
// strings for 64-bit values. Compare their complete typed Budgets representation.
func variantBudgetDigest(raw json.RawMessage) (string, error) {
	var b pb.Budgets
	if err := protojson.Unmarshal(raw, &b); err != nil {
		return "", err
	}
	body, err := plugin.MarshalJSON(&b)
	if err != nil {
		return "", err
	}
	return sum(body), nil
}
