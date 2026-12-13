package planner

import (
	"bytes"
	"encoding/json"
	"math"
	"sync"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

const PublicationConflict Rejection = "PUBLICATION_CONFLICT"

// Diagnostics is a handle to one process-local publisher. Copies refer to the
// same CAS and history. Only a privately installed source selection can open it.
type Diagnostics struct{ owner *diagnosticStore }

type diagnosticStore struct {
	mu                 sync.Mutex
	sources            observation.DiagnosticSources
	sequence, revision uint64
	live               bool
	lastUTC, lastLocal time.Time
	clockFailed        bool
	last               acceptedDiagnostic
}

type acceptedDiagnostic struct {
	view              observation.DiagnosticView
	candidate         Candidate
	release           domain.VerifiedBundle
	until, localUntil time.Time
}

func NewDiagnostics(sources observation.DiagnosticSources) (Diagnostics, bool) {
	if !sources.Claim() {
		return Diagnostics{}, false
	}
	return Diagnostics{&diagnosticStore{sources: sources}}, true
}

func pinnedRelease(pin observation.ReleasePin, release domain.VerifiedBundle) bool {
	ref, e := release.Reference(), release.Evidence()
	return ref != nil && ref.GetRegistry() == pin.Registry && ref.GetRepository() == pin.Repository &&
		ref.GetDigest() == pin.Manifest && e.PolicyDigest == pin.Policy && e.AttestationDigest == pin.Attestation &&
		e.EvidenceDigest == pin.Report
}

// The v1alpha1 inert TEST_REPORT binds the compiler that produced the tested
// artifact. T02 verifies the layer digest and its independent attestation.
func qualifiedCompiler(release domain.VerifiedBundle, artifacts []artifact, s selection) bool {
	expected, err := json.Marshal(struct {
		Version  string `json:"version"`
		Variant  string `json:"variantId"`
		Record   string `json:"compatibilityId"`
		Suite    string `json:"testSuiteDigest"`
		Compiler string `json:"compilerDigest"`
	}{"v1alpha1", s.variant, s.record, s.suite, s.build.CompilerDigest})
	if err != nil || len(expected) > 2048 {
		return false
	}
	for _, a := range artifacts {
		if a.Role == "TEST_REPORT" && a.Digest == s.report && a.SizeBytes == uint64(len(expected)) {
			raw, found := release.Layer(s.report)
			return found && bytes.Equal(raw, expected)
		}
	}
	return false
}

// EvaluateCurrent publishes a point-in-time OBSERVE diagnostic after the
// exact original sources, installed policy and prior local revision pass CAS.
func (d Diagnostics) EvaluateCurrent(release domain.VerifiedBundle) (out Result) {
	return d.evaluateCurrent(release, "", false)
}

func (d Diagnostics) evaluateCurrent(release domain.VerifiedBundle, nodeOwner string, worker bool) (out Result) {
	s := d.owner
	if s == nil {
		return Result{Rejection: CapabilitiesUntrusted}
	}
	s.mu.Lock()
	if s.sequence == math.MaxUint64 || s.revision == math.MaxUint64 {
		s.live = false
		s.mu.Unlock()
		return Result{Rejection: PublicationConflict}
	}
	s.sequence++
	seq, prior := s.sequence, s.revision
	s.mu.Unlock()
	defer func() {
		if out.Candidate == nil {
			s.mu.Lock()
			if s.sequence == seq {
				s.live = false
			}
			s.mu.Unlock()
		}
	}()
	view, err := s.sources.Snapshot()
	if err != nil {
		return Result{Rejection: RosterNotCurrent}
	}
	r, err := roster.JoinCurrent(view.Roster())
	if err != nil || !r.Matches(view.Roster()) {
		return Result{Rejection: InvalidRoster}
	}
	var m observation.DiagnosticMeasurement
	if err := view.WithCurrent(func(data observation.DiagnosticMeasurement) error { m = data; return nil }); err != nil {
		return Result{Rejection: CapabilitiesUntrusted}
	}
	pin := m.Pin
	if !pinnedRelease(pin, release) {
		return Result{Rejection: InvalidRelease}
	}
	var evaluatedAt time.Time
	if !release.WithCurrent(func(now time.Time) { evaluatedAt = now.UTC() }) {
		return Result{Rejection: ReleaseNotCurrent}
	}
	req := Request{nodeOwner: nodeOwner, worker: worker, Release: release, ReleaseDigest: pin.Manifest, RosterDigest: r.Digest(), Roster: r, Target: m.Target,
		VariantID: pin.Variant, CompatibilityID: pin.Record, Effect: domain.Observe, Scope: domain.NodeRuntime, Build: m.Snapshot.Build, At: evaluatedAt}
	if rejected := checkRosterSlot(req, m.Slot); rejected != "" {
		return Result{Rejection: rejected}
	}
	var spec scenarioProjection
	if err := json.Unmarshal(release.ScenarioJSON(), &spec); err != nil {
		return Result{Rejection: InvalidRelease}
	}
	q, rejected := requirements(spec.Spec, req, pin.Report)
	if rejected != "" {
		return Result{Rejection: rejected}
	}
	if !qualifiedCompiler(release, spec.Spec.Artifacts, q.selection) {
		return Result{Rejection: UnqualifiedVariant}
	}

	req.proof = &capabilityProof{selection: q.selection, measured: m.Dimensions, snapshot: m.Snapshot}
	match, rejected := checkCapabilityProof(req, q)
	if rejected != "" {
		return Result{Rejection: rejected, Compatibility: match}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sequence != seq || s.revision != prior {
		return Result{Rejection: PublicationConflict}
	}
	// No other publisher can acquire the same source selection. Source and
	// policy guards remain held from final validation through assignment.
	out = Result{Rejection: RosterNotCurrent}
	err = view.WithCurrent(func(final observation.DiagnosticMeasurement) error {
		decisionRelease := release
		until := minTime(time.UnixMilli(int64(r.ExpiresAt())), minTime(release.ValidUntil(), minTime(m.UTCUntil, final.UTCUntil)))
		localUntil := minTime(release.ElapsedDeadline(), minTime(m.LocalUntil, final.LocalUntil))
		if s.last.view == view {
			if !s.live {
				out.Rejection = PublicationConflict
				return nil
			}
			until = minTime(until, s.last.until)
			localUntil = minTime(localUntil, s.last.localUntil)
			// Exact replay refers to the original receipt and cannot renew it.
			decisionRelease = s.last.release
		}
		if !decisionRelease.WithCurrent(func(now time.Time) {
			if !s.inWindow(now, final, until, localUntil) {
				return
			}
			if s.last.view != view {
				s.revision++
				s.last = acceptedDiagnostic{view: view, release: release, until: until, localUntil: localUntil,
					candidate: Candidate{ReleaseDigest: pin.Manifest, RosterDigest: r.Digest(), Target: m.Target, VariantID: pin.Variant,
						CompatibilityID: pin.Record, Effect: req.Effect, Scope: req.Scope, Build: req.Build, EvaluatedAt: now.UTC(), PublicationRevision: s.revision,
						PolicyRevision: final.PolicyRevision, RosterRevision: view.Roster().Revision(), CapabilityGeneration: final.CapabilityGeneration, CapabilityDigest: final.CapabilityDigest}}
			}
			s.last.until = until
			s.last.localUntil = localUntil
			s.live = true
			copy := s.last.candidate
			out = Result{Candidate: &copy, Compatibility: match}
		}) {
			out.Rejection = ReleaseNotCurrent
		}
		return nil
	})
	if err != nil {
		return Result{Rejection: RosterNotCurrent}
	}
	return out
}

// Current checks the original views and release again without publishing.
func (d Diagnostics) Current() (Candidate, bool) {
	s := d.owner
	if s == nil {
		return Candidate{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live {
		return Candidate{}, false
	}
	last := s.last
	err := last.view.WithCurrent(func(m observation.DiagnosticMeasurement) error {
		if !last.release.WithCurrent(func(now time.Time) {
			if !s.inWindow(now, m, minTime(last.until, m.UTCUntil), minTime(last.localUntil, m.LocalUntil)) {
				s.live = false
			}
		}) {
			s.live = false
		}
		return nil
	})
	if err != nil || !s.live {
		s.live = false
		return Candidate{}, false
	}
	return last.candidate, true
}

// Samples at the innermost decision point are part of the high-water mark.
// The caller holds the publisher lock and all input guards.
func (s *diagnosticStore) inWindow(now time.Time, m observation.DiagnosticMeasurement, until, localUntil time.Time) bool {
	utc := now.UTC()
	if s.clockFailed || utc.Before(s.lastUTC) || now.Before(s.lastLocal) || utc.Before(m.ObservedAt) || now.Before(m.LocalAt) {
		s.clockFailed = true
		return false
	}
	s.lastUTC, s.lastLocal = utc, now
	return utc.Before(until) && now.Before(localUntil)
}

// History returns the original diagnostic for inspection after invalidation.
func (d Diagnostics) History() (Candidate, bool) {
	if d.owner == nil {
		return Candidate{}, false
	}
	d.owner.mu.Lock()
	defer d.owner.mu.Unlock()
	return d.owner.last.candidate, d.owner.revision != 0
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
