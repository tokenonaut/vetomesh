// Package channel validates signed catalog selections and persists consumer anti-rollback state.
package channel

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

var (
	ErrClock       = errors.New("channel consumer clock is unavailable or regressed")
	ErrSequence    = errors.New("channel envelope conflicts with the consumer high-water mark")
	ErrWithdrawn   = errors.New("signed channel was withdrawn")
	ErrUnavailable = errors.New("catalog did not offer an active signed release")
)

const maxScopes = 1024

// Scope combines the administrator's tenant and release selection with the
// authenticated deployment's channel selection.
type Scope struct {
	Tenant, Channel, Scenario, Repository, ReleasePolicy string
}

func (s Scope) valid() bool {
	for _, field := range []string{s.Tenant, s.Channel, s.Scenario, s.ReleasePolicy} {
		if scenario.ValidateDefinition("Identifier", field) != nil {
			return false
		}
	}
	_, err := location.Parse(s.Repository)
	return err == nil
}

func (s Scope) key() string {
	return strings.Join([]string{s.Tenant, s.Channel, s.Scenario, s.Repository, s.ReleasePolicy}, "\n")
}

type checkpoint struct {
	Sequence    uint64
	Envelope    [sha256.Size]byte
	Unavailable bool
}

type diskState struct {
	Version int
	Clock   time.Time
	Entries map[string]checkpoint
}

// State uses the caller's trusted clock. Its directory must already be initialized.
type State struct {
	Path string
	Now  func() time.Time
}

// Resolution is a signed, active selection accepted by the consumer state.
type Resolution struct {
	scope  Scope
	digest string
	expiry time.Time
	mark   checkpoint
}

func (r Resolution) Digest() string         { return r.digest }
func (r Resolution) Scope() Scope           { return r.scope }
func (r Resolution) Expires() time.Time     { return r.expiry }
func (r Resolution) Sequence() string       { return strconv.FormatUint(r.mark.Sequence, 10) }
func (r Resolution) EnvelopeDigest() string { return fmt.Sprintf("sha256:%x", r.mark.Envelope) }
func (r Resolution) Same(other Resolution) bool {
	return r.scope == other.scope && r.mark == other.mark
}

// Begin persists a trusted observation and returns the sequence known when a lookup starts.
func (s State) Begin(ctx context.Context, expected Scope) (uint64, error) {
	if !expected.valid() {
		return 0, ErrUnavailable
	}
	var before uint64
	err := s.advance(ctx, func(d *diskState, _ time.Time) error {
		before = d.Entries[expected.key()].Sequence
		return nil
	})
	return before, err
}

// MarkUnavailable records authenticated catalog absence for the previously
// observed sequence without invalidating a newer concurrent acceptance.
func (s State) MarkUnavailable(ctx context.Context, expected Scope, observed uint64) error {
	if !expected.valid() {
		return ErrUnavailable
	}
	return s.advance(ctx, func(d *diskState, _ time.Time) error {
		key := expected.key()
		if last, ok := d.Entries[key]; ok && last.Sequence == observed {
			last.Unavailable = true
			d.Entries[key] = last
		}
		return nil
	})
}

// Accept validates exact signed bytes and persists their sequence before
// returning a selection. Signed withdrawals advance the same high-water mark.
func (s State) Accept(ctx context.Context, expected Scope, raw []byte, policy *signatures.ChannelPolicy, activeResponse bool) (Resolution, error) {
	var out Resolution
	if !expected.valid() || policy == nil {
		return out, errors.New("missing or invalid independent channel selection")
	}
	err := s.advance(ctx, func(d *diskState, now time.Time) error {
		claims, err := policy.Verify(raw, now)
		if err != nil {
			return err
		}
		if claims.ChannelID != expected.Channel || claims.ScenarioID != expected.Scenario ||
			claims.Repository != expected.Repository || claims.ReleasePolicyID != expected.ReleasePolicy {
			return errors.New("signed channel does not match the independently expected scope")
		}
		if claims.State == signatures.ChannelRelease && !activeResponse {
			return ErrUnavailable
		}
		seq, err := strconv.ParseUint(claims.Sequence, 10, 64)
		if err != nil {
			return err
		}
		mark := checkpoint{Sequence: seq, Envelope: sha256.Sum256(raw)}
		last, ok := d.Entries[expected.key()]
		if ok && (seq < last.Sequence ||
			(seq == last.Sequence && (mark.Envelope != last.Envelope || (last.Unavailable && claims.State == signatures.ChannelRelease)))) {
			return ErrSequence
		}
		if !ok && len(d.Entries) >= maxScopes {
			return errors.New("channel consumer state has reached its scope limit")
		}
		d.Entries[expected.key()] = mark
		if claims.State == signatures.ChannelWithdrawal {
			return ErrWithdrawn
		}
		out = Resolution{scope: expected, digest: claims.Digest, expiry: claims.Expires, mark: mark}
		return nil
	})
	if err != nil {
		return Resolution{}, err
	}
	return out, nil
}

// Confirm is the final publication admission point. It checks the immutable
// selection under the same lock as acceptance, before any potentially blocking output.
func (s State) Confirm(ctx context.Context, r Resolution) error {
	return s.advance(ctx, func(d *diskState, now time.Time) error {
		if !now.Before(r.expiry) || r.digest == "" {
			return ErrUnavailable
		}
		if d.Entries[r.scope.key()] != r.mark {
			return ErrSequence
		}
		return nil
	})
}
