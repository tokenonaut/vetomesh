package observation_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func releasePin(a testfixture.Audit) observation.ReleasePin {
	r, e := a.Release.Reference(), a.Release.Evidence()
	return observation.ReleasePin{Registry: r.GetRegistry(), Repository: r.GetRepository(), Manifest: r.GetDigest(),
		Policy: e.PolicyDigest, Attestation: e.AttestationDigest, Report: e.EvidenceDigest,
		Variant: "safe-fixture", Record: "exact-fixture", TrustRevision: 1}
}

func TestGuardedDiagnosticComposesActualReadersAndVerifiedReport(t *testing.T) {
	a := testfixture.NewAudit(t, nil)
	fixture := observation.NewDiagnosticFixture(t, releasePin(a), a.Build, a.Dimensions)
	d, ok := planner.NewDiagnostics(fixture.Sources)
	if !ok {
		t.Fatal("failed to open installed publisher")
	}
	if _, ok := planner.NewDiagnostics(fixture.Sources); ok {
		t.Fatal("two publishers claimed the same selection")
	}
	got := d.EvaluateCurrent(a.Release)
	want := inventory.WorkloadKey("cluster", "node-uid", "boot-uid", "pod-uid", "containerd://abc")
	if got.Candidate == nil || got.Candidate.Target != want || got.Candidate.Build != a.Build || got.Candidate.Effect != domain.Observe ||
		got.Candidate.Scope != domain.NodeRuntime || got.Candidate.PublicationRevision != 1 || got.Candidate.ReleaseDigest != a.Release.Reference().GetDigest() ||
		got.Candidate.PolicyRevision != 1 || got.Candidate.RosterRevision != 1 || got.Candidate.CapabilityGeneration != 1 || got.Candidate.CapabilityDigest == ([32]byte{}) {
		t.Fatalf("complete authenticated evidence failed: %+v", got)
	}
	first := *got.Candidate
	got.Candidate.RosterDigest = ""
	if c, ok := d.Current(); !ok || c != first {
		t.Fatal("reading or mutating the returned copy changed the publication")
	}
	if again := d.EvaluateCurrent(a.Release); again.Candidate == nil || *again.Candidate != first {
		t.Fatal("replay changed the original diagnostic")
	}
	changed := a.Dimensions
	changed.ApplicationBuildID = "different-workload"
	if err := fixture.Refresh(changed, 2); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Current(); ok {
		t.Fatal("superseded capability remained current")
	}
	if got := d.EvaluateCurrent(a.Release); got.Candidate != nil || got.Rejection != planner.BuildMismatch {
		t.Fatalf("wrong workload build: %+v", got)
	}
	if c, ok := d.History(); !ok || c != first {
		t.Fatal("failed refresh changed historical evidence")
	}
	if err := fixture.Refresh(a.Dimensions, 3); err != nil {
		t.Fatal(err)
	}
	next := d.EvaluateCurrent(a.Release)
	if next.Candidate == nil || next.Candidate.PublicationRevision != 2 || next.Candidate.CapabilityGeneration != 3 || next.Candidate.CapabilityDigest == first.CapabilityDigest {
		t.Fatalf("fresh acquisition failed: %+v", next)
	}
	fixture.RevokePolicy()
	if _, ok := d.Current(); ok {
		t.Fatal("revoked policy remained current")
	}
	if got := d.EvaluateCurrent(a.Release); got.Candidate != nil {
		t.Fatal("revocation permitted another publication")
	}
}

func TestJointDiagnosticRejectsWrongPolicyReportScopeAndTime(t *testing.T) {
	a := testfixture.NewAudit(t, nil)
	wrong := "sha256:" + strings.Repeat("0", 64)
	test := func(t *testing.T, a testfixture.Audit, pin observation.ReleasePin, reject planner.Rejection, setup func(observation.DiagnosticFixture), pods ...string) {
		t.Helper()
		f := observation.NewDiagnosticFixture(t, pin, a.Build, a.Dimensions, pods...)
		d, ok := planner.NewDiagnostics(f.Sources)
		if !ok {
			t.Fatal("publisher creation failed")
		}
		if setup != nil {
			setup(f)
		}
		if out := d.EvaluateCurrent(a.Release); out.Candidate != nil || out.Rejection != reject {
			t.Fatalf("want %s, got %+v", reject, out)
		}
		if _, ok := d.History(); ok {
			t.Fatal("a rejected acquisition wrote history")
		}
	}
	for name, mutate := range map[string]func(*observation.ReleasePin){
		"registry":    func(p *observation.ReleasePin) { p.Registry = "https://other.invalid" },
		"repository":  func(p *observation.ReleasePin) { p.Repository = "other/fixture" },
		"manifest":    func(p *observation.ReleasePin) { p.Manifest = wrong },
		"policy":      func(p *observation.ReleasePin) { p.Policy = wrong },
		"attestation": func(p *observation.ReleasePin) { p.Attestation = wrong },
		"report":      func(p *observation.ReleasePin) { p.Report = wrong },
	} {
		t.Run(name, func(t *testing.T) { pin := releasePin(a); mutate(&pin); test(t, a, pin, planner.InvalidRelease, nil) })
	}
	t.Run("unresolved Pod", func(t *testing.T) {
		test(t, a, releasePin(a), planner.InvalidRoster, nil, `{"metadata":{"namespace":"lab","name":"pending","uid":"pending"},"spec":{"containers":[{"name":"pending"}]}}`)
	})
	t.Run("watch closed", func(t *testing.T) {
		test(t, a, releasePin(a), planner.RosterNotCurrent, func(f observation.DiagnosticFixture) { f.StopWatch() })
	})
	t.Run("peer revoked", func(t *testing.T) {
		test(t, a, releasePin(a), planner.RosterNotCurrent, func(f observation.DiagnosticFixture) { f.RevokeCapability() })
	})
	t.Run("elapsed expiry", func(t *testing.T) {
		test(t, a, releasePin(a), planner.RosterNotCurrent, func(f observation.DiagnosticFixture) { f.ExpireCapabilityElapsed() })
	})
	t.Run("cross-source skew", func(t *testing.T) {
		test(t, a, releasePin(a), planner.RosterNotCurrent, func(f observation.DiagnosticFixture) { f.LimitJointSkew() })
	})
	t.Run("unqualified compiler", func(t *testing.T) {
		raw, _ := a.Release.Layer(a.Release.Evidence().EvidenceDigest)
		w := testfixture.NewAudit(t, []byte(strings.Replace(string(raw), a.Build.CompilerDigest, wrong, 1)))
		test(t, w, releasePin(w), planner.UnqualifiedVariant, nil)
	})
	t.Run("unrecognized report", func(t *testing.T) {
		w := testfixture.NewAudit(t, []byte(`{"fixture":"unqualified"}`))
		test(t, w, releasePin(w), planner.UnqualifiedVariant, nil)
	})
	t.Run("signed pre-boundary side effect", func(t *testing.T) {
		w := testfixture.NewAuditWithBoundarySideEffects(t, nil, []string{"updates the inert counter"})
		test(t, w, releasePin(w), planner.UnsupportedSemantics, nil)
	})
}

func TestLateEvaluationCannotCommitAfterNewerFailedAttempt(t *testing.T) {
	a := testfixture.NewAudit(t, nil)
	fixture := observation.NewDiagnosticFixture(t, releasePin(a), a.Build, a.Dimensions)
	d, ok := planner.NewDiagnostics(fixture.Sources)
	if !ok {
		t.Fatal("missing installed publisher")
	}
	first := d.EvaluateCurrent(a.Release)
	if first.Candidate == nil {
		t.Fatalf("positive control failed: %+v", first)
	}
	if err := fixture.Refresh(a.Dimensions, 2); err != nil {
		t.Fatal(err)
	}
	ready := fixture.NotifyNextSample()
	done := make(chan planner.Result, 1)
	// This test holds the actual shared T02 guard while the earlier request
	// starts. The newer request fails its independent release pin before
	// taking this guard. Production callbacks perform no blocking work.
	if !a.Release.WithCurrent(func(time.Time) {
		go func() { done <- d.EvaluateCurrent(a.Release) }()
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("earlier evaluation did not start")
		}
		got := d.EvaluateCurrent(domain.VerifiedBundle{})
		if got.Rejection != planner.InvalidRelease {
			t.Fatalf("wrong release disposition: %+v", got)
		}
	}) {
		t.Fatal("positive release guard failed")
	}
	select {
	case got := <-done:
		if got.Candidate != nil || got.Rejection != planner.PublicationConflict {
			t.Fatalf("late evaluator escaped CAS: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("publisher did not release all guards")
	}
	if _, ok := d.Current(); ok {
		t.Fatal("failed refresh restored a historical diagnostic")
	}
	if c, ok := d.History(); !ok || c != *first.Candidate {
		t.Fatal("late evaluation replaced history")
	}
}

func TestSharedReceiptReadDuringEvaluationPreservesCurrentAndExactReplay(t *testing.T) {
	a := testfixture.NewAudit(t, nil)
	publish := func() (observation.DiagnosticFixture, planner.Diagnostics, planner.Candidate) {
		t.Helper()
		fixture := observation.NewDiagnosticFixture(t, releasePin(a), a.Build, a.Dimensions)
		d, ok := planner.NewDiagnostics(fixture.Sources)
		if !ok {
			t.Fatal("failed to claim installed sources")
		}
		got := d.EvaluateCurrent(a.Release)
		if got.Candidate == nil {
			t.Fatalf("positive control failed: %+v", got)
		}
		return fixture, d, *got.Candidate
	}
	f, evaluator, original := publish()
	_, reader, other := publish()
	// Each installation has its own observation locks. The valid T02 receipt
	// and its high-water clock are shared. A real Current call completes after
	// the source timestamp was captured and before evaluation can use it.
	reads := 0
	f.AfterSourceSample(func() {
		c, ok := reader.Current()
		if !ok || c != other {
			t.Fatal("independent publication should remain current")
		}
		reads++
	})
	for range 2 {
		got := evaluator.EvaluateCurrent(a.Release)
		if got.Candidate == nil || *got.Candidate != original {
			t.Fatalf("concurrent read invalidated exact replay: %+v", got)
		}
		if c, ok := evaluator.Current(); !ok || c != original {
			t.Fatal("live publication changed")
		}
		if c, ok := evaluator.History(); !ok || c != original {
			t.Fatal("historical revision changed")
		}
	}
	if reads == 0 {
		t.Fatal("expected an interleaved reader")
	}
}
