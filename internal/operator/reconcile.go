// Package operator classifies one prepared target's desired and observed
// binding. It has no side effects and cannot authorize any backend operation.
package operator

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
)

type OwnerMode string

const (
	GitOps       OwnerMode = "GITOPS"
	API          OwnerMode = "API"
	DirectPolicy OwnerMode = "DIRECT_POLICY"
)

// Owner identifies a claim by authority mode and stable UID, not by name.
type Owner struct {
	Mode OwnerMode
	UID  string
}

type Ownership struct {
	Policy   string
	Complete bool
	Claims   []Owner
}

type Readiness string

const (
	Ready    Readiness = "READY"
	NotReady Readiness = "NOT_READY"
)

// TargetObservation is prepared from an independently trusted target view.
type TargetObservation struct {
	ID         string
	Generation uint64
	Readiness  Readiness
	ObservedAt time.Time
	ExpiresAt  time.Time
}

type BindingState = bindingauthority.BindingState

const (
	Absent  = bindingauthority.Absent
	Present = bindingauthority.Present
)

// Intent uses immutable, scope-qualified policy and target identifiers.
type Intent struct {
	Policy, Target               string
	Owner                        Owner
	Generation, TargetGeneration uint64
	Digest                       string
}

// BindingObservation distinguishes confirmed absence from missing observation.
type BindingObservation struct {
	State                        BindingState
	Policy, Target               string
	Owner                        Owner
	Generation, TargetGeneration uint64
	Digest                       string
	ScenarioDigest               string
}

// Input is one prepared read of policy ownership, target, and binding state.
// A future caller must provide authenticated identities and current observations.
type Input struct {
	Desired   Intent
	Ownership Ownership
	Target    TargetObservation
	Binding   BindingObservation
	Now       time.Time
}

type Action string

const (
	PlanCreate Action = "PLAN_CREATE"
	PlanUpdate Action = "PLAN_UPDATE"
	Unchanged  Action = "UNCHANGED"
)

// Decision is planning information only. It has no activation authority.
type Decision struct {
	Action             Action
	Intent             Intent
	ObservedGeneration uint64
}

var (
	ErrInvalidIntent      = errors.New("invalid reconcile intent")
	ErrOwnerUnknown       = errors.New("policy ownership is unknown")
	ErrOwnerConflict      = errors.New("policy ownership conflicts")
	ErrStaleTarget        = errors.New("target identity or generation does not match")
	ErrTargetNotReady     = errors.New("target readiness is stale, absent, or negative")
	ErrBindingUnknown     = errors.New("binding observation is unknown or contradictory")
	ErrGenerationConflict = errors.New("binding generation conflicts with desired intent")
)

func present(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

// ReconcileIntent makes a deterministic decision from a prepared observation.
// Conflicts and insufficient evidence return a zero decision. PlanCreate and
// PlanUpdate are proposals; a caller must recheck generation and authority.
func ReconcileIntent(in Input) (Decision, error) {
	want := in.Desired
	if !present(want.Policy) || !present(want.Target) || !present(want.Digest) ||
		!present(want.Owner.UID) || (want.Owner.Mode != GitOps && want.Owner.Mode != API) ||
		want.Generation == 0 || want.TargetGeneration == 0 {
		return Decision{}, ErrInvalidIntent
	}

	ownership := in.Ownership
	if !ownership.Complete || ownership.Policy != want.Policy || len(ownership.Claims) == 0 {
		return Decision{}, ErrOwnerUnknown
	}
	if len(ownership.Claims) != 1 || ownership.Claims[0] != want.Owner {
		return Decision{}, ErrOwnerConflict
	}

	target := in.Target
	if target.ID != want.Target || target.Generation != want.TargetGeneration {
		return Decision{}, ErrStaleTarget
	}
	if target.Readiness != Ready || in.Now.IsZero() || target.ObservedAt.IsZero() ||
		in.Now.Before(target.ObservedAt) || !in.Now.Before(target.ExpiresAt) {
		return Decision{}, ErrTargetNotReady
	}

	binding := in.Binding
	if binding.Policy != want.Policy || binding.Target != want.Target {
		return Decision{}, ErrBindingUnknown
	}
	switch binding.State {
	case Absent:
		if binding.Owner != (Owner{}) || binding.Generation != 0 ||
			binding.TargetGeneration != 0 || binding.Digest != "" || binding.ScenarioDigest != "" {
			return Decision{}, ErrBindingUnknown
		}
		return Decision{Action: PlanCreate, Intent: want}, nil
	case Present:
		if binding.Owner != want.Owner {
			return Decision{}, ErrOwnerConflict
		}
		if binding.Generation == 0 || binding.TargetGeneration == 0 || !present(binding.Digest) {
			return Decision{}, ErrBindingUnknown
		}
		if binding.Generation > want.Generation || binding.TargetGeneration > want.TargetGeneration {
			return Decision{}, ErrGenerationConflict
		}
		action := PlanUpdate
		if binding.Generation == want.Generation {
			if binding.Digest != want.Digest || binding.TargetGeneration != want.TargetGeneration {
				return Decision{}, ErrGenerationConflict
			}
			action = Unchanged
		}
		return Decision{Action: action, Intent: want, ObservedGeneration: binding.Generation}, nil
	default:
		return Decision{}, ErrBindingUnknown
	}
}
