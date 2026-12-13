package qualification

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func replayInputs(t *testing.T, f operationsFixture) DeliveryEvidence {
	t.Helper()
	b := f.input(t, 20).Operations
	return DeliveryEvidence{Plan: b.Plan, Appends: b.Appends, Sink: b.Sink, SinkSignature: b.SinkSignature}
}

func TestReplayDeliveryMatchesSignedOperationsDelivery(t *testing.T) {
	fixture := newOperationsFixture(t)
	input := fixture.input(t, 20)
	input.Statement = attestOperationsFixture(t, fixture, input)
	full, err := RunCase(input, fixture.profile)
	if err != nil {
		t.Fatal(err)
	}
	b := DeliveryEvidence{Plan: input.Operations.Plan, Appends: input.Operations.Appends,
		Sink: input.Operations.Sink, SinkSignature: input.Operations.SinkSignature}
	got, err := ReplayDelivery(fixture.profile, Implementation, digest(b.Appends), b)
	if err != nil || got.Status != Pass || got.Delivery != full.Result().Operations.Delivery ||
		got.Delivery.Within30 != 9990 || got.Delivery.Late != 10 {
		t.Fatalf("replay changed the exact 30-second boundary or signed-case delivery: %+v %v", got, err)
	}
	if got.Kind != "DELIVERY_REPLAY_ONLY" || got.Signed || got.ActivationAuthorized ||
		got.Digests.Plan != digest(b.Plan) || got.Digests.Appends != digest(b.Appends) ||
		got.Digests.Sink != digest(b.Sink) || got.Digests.SinkSignature != digest(b.SinkSignature) {
		t.Fatalf("unexpected replay report identity or digests: %+v", got)
	}
}

func TestReplayDeliveryRetainsUnobservedAndKnownLoss(t *testing.T) {
	fixture := newOperationsFixture(t)
	fixture.appends = fixture.appends[10:12]
	fixture.readback = []sinkObservation{fixture.readback[10], fixture.readback[11], fixture.readback[len(fixture.readback)-1]}
	fixture.readback[1].Confirmation = nil
	for _, status := range []Status{Blocked, Fail} {
		t.Run(string(status), func(t *testing.T) {
			if status == Fail {
				fixture.readback[0] = sinkObservation{Sequence: fixture.appends[0].Sequence, Outcome: "MISSING"}
			}
			b := replayInputs(t, fixture)
			got, err := ReplayDelivery(fixture.profile, Implementation, digest(b.Appends), b)
			if err != nil || got.Status != status || got.Delivery.Expected != 10_000 ||
				got.Delivery.Appended != 2 || got.Delivery.Unobserved != 9_998 || got.Delivery.Unconfirmed != 1 {
				t.Fatalf("replay changed the enrolled population: %+v %v", got, err)
			}
			wantMissing := 0
			if status == Fail {
				wantMissing = 1
			}
			if got.Delivery.Missing != wantMissing {
				t.Fatalf("replay changed the known loss: %+v", got)
			}
		})
	}
}

func TestReplayDeliveryRejectsSubstitutionAndMissingPins(t *testing.T) {
	fixture := newOperationsFixture(t)
	fixture.appends = fixture.appends[:1]
	fixture.readback = []sinkObservation{fixture.readback[0], fixture.readback[len(fixture.readback)-1]}
	b := replayInputs(t, fixture)
	p := fixture.profile
	pin := digest(b.Appends)
	rogue := testfixture.NewKey(t)
	for _, tc := range []struct {
		name, reason string
		change       func(*QualificationProfile, *Phase, *string, *DeliveryEvidence)
	}{
		{"missing append pin", "independent SHA-256 pin", func(_ *QualificationProfile, _ *Phase, pin *string, _ *DeliveryEvidence) {
			*pin = ""
		}},
		{"append digest substitution", "independent SHA-256 pin", func(_ *QualificationProfile, _ *Phase, _ *string, b *DeliveryEvidence) {
			b.Appends = append(bytes.Clone(b.Appends), ' ')
		}},
		{"plan substitution", "differs from enrollment", func(_ *QualificationProfile, _ *Phase, _ *string, b *DeliveryEvidence) {
			b.Plan = append(bytes.Clone(b.Plan), ' ')
		}},
		{"missing plan pin", "independently pinned plan", func(p *QualificationProfile, _ *Phase, _ *string, _ *DeliveryEvidence) {
			p.operationsPlans = nil
		}},
		{"wrong phase", "eligible qualification phase", func(_ *QualificationProfile, phase *Phase, _ *string, _ *DeliveryEvidence) {
			*phase = Integration
		}},
		{"sink substitution", "independently enrolled signature", func(_ *QualificationProfile, _ *Phase, _ *string, b *DeliveryEvidence) {
			b.Sink = append(bytes.Clone(b.Sink), ' ')
		}},
		{"different signer", "independently enrolled signature", func(_ *QualificationProfile, _ *Phase, _ *string, b *DeliveryEvidence) {
			b.SinkSignature = ed25519.Sign(rogue, pae(operationsSinkMedia, b.Sink))
		}},
		{"append header identity", "trace scope does not match", func(_ *QualificationProfile, _ *Phase, pin *string, b *DeliveryEvidence) {
			b.Appends = bytes.Replace(b.Appends, []byte(fixture.plan.EnvironmentID), []byte("another-environment"), 1)
			*pin = digest(b.Appends)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, phase, pin, b := p, Implementation, pin, b
			tc.change(&p, &phase, &pin, &b)
			replayRejected(t, p, phase, pin, b, tc.reason)
		})
	}
}

func TestReplayDeliveryChecksEnrolledScopeClockAndDistinctSinkKey(t *testing.T) {
	fixture := newOperationsFixture(t)
	fixture.appends = fixture.appends[:1]
	fixture.readback = []sinkObservation{fixture.readback[0], fixture.readback[len(fixture.readback)-1]}
	for _, tc := range []struct {
		name, reason string
		edit         func(*operationsFixture)
	}{
		{"mismatched plan environment", "authorized profile, phase, environment", func(f *operationsFixture) {
			f.plan.EnvironmentID = "another-environment"
		}},
		{"mismatched plan phase", "authorized profile, phase, environment", func(f *operationsFixture) {
			f.plan.Phase = Integration
		}},
		{"mismatched profile", "authorized profile, phase, environment", func(f *operationsFixture) {
			f.plan.ProfileDigest = digest([]byte("other scope"))
		}},
		{"future window", "authorized profile, phase, environment", func(f *operationsFixture) {
			f.plan.WindowEnd = f.claims.ObservedAt.Add(time.Minute)
		}},
		{"QA sink signer", "separate enrolled sink", func(f *operationsFixture) {
			f.sink = f.qa
			f.plan.Delivery.SinkPublicKey = base64.StdEncoding.EncodeToString(f.qa.Public().(ed25519.PublicKey))
		}},
		{"other enrolled producer as sink signer", "separate from all producer", func(f *operationsFixture) {
			key, err := parseCredential(f.plan.Delivery.SinkPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			f.profile.keys = maps.Clone(f.profile.keys)
			f.profile.keys[Integration] = key
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture
			tc.edit(&f)
			b := replayInputs(t, f)
			f.profile.operationsPlans = maps.Clone(f.profile.operationsPlans)
			f.profile.operationsPlans[Implementation] = digest(b.Plan)
			replayRejected(t, f.profile, Implementation, digest(b.Appends), b, tc.reason)
		})
	}
	for _, expireDuringReplay := range []bool{false, true} {
		p := fixture.profile
		now := fixture.claims.ObservedAt
		calls := 0
		p.clock = &profileClock{first: now, last: now, elapsedFrom: time.Now(), now: func() time.Time {
			calls++
			if expireDuringReplay && calls == 1 {
				return now
			}
			return p.notAfter
		}}
		b := replayInputs(t, fixture)
		replayRejected(t, p, Implementation, digest(b.Appends), b, "enrollment expired")
		if expireDuringReplay && calls != 2 {
			t.Fatal("delivery replay returned without resampling enrollment time")
		}
	}
}

func replayRejected(t *testing.T, p QualificationProfile, phase Phase, pin string, b DeliveryEvidence, reason string) {
	t.Helper()
	if got, err := ReplayDelivery(p, phase, pin, b); err == nil || !strings.Contains(err.Error(), reason) || got != (DeliveryReplayResult{}) {
		t.Fatalf("unexpected replay rejection: %+v %v; want %q", got, err, reason)
	}
}
