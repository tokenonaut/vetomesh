package inventory

import (
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

var (
	ErrUnverifiedRelease = errors.New("coverage requires a verifier-issued receipt for the exact release")
	ErrExpiredRelease    = errors.New("release trust receipt has expired")
	ErrUntrustedClock    = errors.New("coverage requires a trusted local time")
)

// ComputeVerifiedCoverage binds an accounting request to an in-process T02
// receipt. The caller supplies the trusted local evaluation time and already
// authenticated fleet inputs; release trust is not proof of their provenance.
// The returned accounting result grants no runtime or activation authority.
func ComputeVerifiedCoverage(bundle domain.VerifiedBundle, snapshot *TargetSnapshot, in CoverageInput, now time.Time) (*CoverageSnapshot, error) {
	ref := bundle.Reference()
	if ref == nil || in.ScenarioDigest == "" || ref.GetDigest() != in.ScenarioDigest {
		return nil, ErrUnverifiedRelease
	}
	if now.IsZero() || now.UnixMilli() < 0 || now.Before(bundle.CheckedAt()) {
		return nil, ErrUntrustedClock
	}
	if !bundle.CurrentAt(now) {
		return nil, ErrExpiredRelease
	}
	// A receipt is bound to the policy and revocation snapshot used by T02.
	// Current freshness of independent fleet inputs is evaluated separately.
	in.Now = Timestamp(now.UnixMilli())
	return ComputeCoverage(snapshot, in)
}
