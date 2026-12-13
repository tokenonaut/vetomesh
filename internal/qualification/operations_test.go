package qualification

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

type operationsFixture struct {
	plan               operationPlan
	profile            QualificationProfile
	claims             Claims
	producer, qa, sink ed25519.PrivateKey
	roster             []byte
	timings            []timingObservation
	appends            []appendObservation
	readback           []sinkObservation
}

func newOperationsFixture(t *testing.T) operationsFixture {
	t.Helper()
	audit := testfixture.NewAudit(t, nil)
	manifest := testfixture.Scenario(t)
	spec := manifest["spec"].(map[string]any)
	ir := spec["logicalIR"].(map[string]any)
	ir["effect"] = "DENY_OPERATION"
	ir["boundary"].(map[string]any)["phase"] = "BEFORE_PROTECTED_EFFECT"
	spec["coverage"].(map[string]any)["claim"] = "DECLARED_ROUTES_ONLY"
	variant := spec["variants"].([]any)[0].(map[string]any)
	hook := variant["hooks"].([]any)[0].(map[string]any)
	hook["kind"], hook["attachType"], hook["hookReturnType"], hook["canDeny"], hook["phase"] = "LSM", "BPF_LSM_MAC", "INT_ERRNO", true, "BEFORE_PROTECTED_EFFECT"
	returns := hook["returnSemantics"].(map[string]any)
	returns["convention"], returns["successValue"], returns["denialValue"] = "MAC_ERRNO", "0", "NEGATIVE_ERRNO"
	now := time.Now().UTC().Truncate(time.Minute)
	layout := testfixture.WriteRelease(t, audit.Layout.Ref.Repository, now, manifest,
		[]testfixture.Artifact{{ID: "ops-fixture", Role: "TEST_REPORT", Content: `{"fixture":"inert"}`}}, "ops-fixture")
	scope := Scope{
		Version: Version, ProfileID: "ops-fixture", Kind: OfflineFixture, Repository: layout.Ref.Repository,
		ReleaseDigest: layout.Ref.Digest, ScenarioID: "design-only-file-observation", VariantID: "tetragon-design",
		Revision: strings.Repeat("a", 40), FixtureDigest: testfixture.Digest([]byte("synthetic operations")),
		Effect: domain.DenyOperation, AdaptationScope: domain.NodeRuntime, Build: audit.Build, Dimensions: audit.Dimensions,
	}
	pub := func(k ed25519.PrivateKey) string {
		return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	f := operationsFixture{producer: testfixture.NewKey(t), qa: testfixture.NewKey(t), sink: testfixture.NewKey(t)}
	f.claims = Claims{CaseID: "G5-OPERATIONS", Phase: Implementation, EnvironmentID: "ops-local-fixture", ObservedAt: now}
	for _, a := range []string{"DRIFT_TARGET", "ACTIVATION_TARGET", "RECOVERY_TARGET", "SEVEN_DAY_TARGET_MINUTES", "DURABLE_DELIVERY_TARGET", "POSITIVE_CONTROL", "ALLOWED_CONTROL"} {
		f.claims.Assertions = append(f.claims.Assertions, Assertion{ID: a, Finding: "MET", Observation: "original signed fixture measurements"})
	}
	start := now.Add(-8 * 24 * time.Hour)
	f.roster = mustOperationJSON(t, pilotRoster{
		ProfileDigest: objectDigest(scope), Effect: scope.Effect, StartUnixSeconds: start.Unix(), Minutes: 10_080,
		Members: []string{testfixture.Digest([]byte("member-a")), testfixture.Digest([]byte("member-b"))},
	})
	f.plan = operationPlan{
		Version: Version, ProfileDigest: objectDigest(scope), Phase: Implementation, EnvironmentID: f.claims.EnvironmentID,
		ClockID: "local-clock", WindowStart: start, WindowEnd: now, RosterDigest: testfixture.Digest(f.roster),
		Delivery: deliveryPlan{
			Stream:        telemetry.Stream{TenantID: "pilot", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1},
			FirstSequence: 11, Count: 10_000, DestinationID: "fixture-sink", SinkPublicKey: pub(f.sink),
			HealthyStart: start.Add(time.Hour), HealthyEnd: start.Add(time.Hour + time.Minute), DrainEnd: start.Add(2 * time.Hour),
		},
	}
	addTiming := func(id, recoveryCase, startFact, finishFact string, duration time.Duration) scheduledTrial {
		subject := testfixture.Digest([]byte(id))
		f.timings = append(f.timings, timingObservation{
			ID: id, SubjectDigest: subject, StartedAt: start, FinishedAt: start.Add(duration), Outcome: "VERIFIED",
			StartFact: startFact, FinishFact: finishFact,
			ReportDigest: testfixture.Digest([]byte("original-" + id)),
		})
		return scheduledTrial{ID: id, SubjectDigest: subject, RecoveryCase: recoveryCase}
	}
	for i := 1; i <= 100; i++ {
		f.plan.Drift = append(f.plan.Drift, addTiming(fmt.Sprintf("drift-%d", i), "", "BENIGN_DRIFT_INJECTED_CONTROL_PLANE_AVAILABLE", "DRIFT_OBSERVED", time.Minute))
		f.plan.Activation = append(f.plan.Activation, addTiming(fmt.Sprintf("activation-%d", i), "", "AUTHORIZED_PREPARED_ONLINE_ELIGIBLE", "FULL_SCOPE_VERIFIED", 2*time.Minute))
	}
	for _, category := range []string{"INDEPENDENT_OFFLINE", "BACKEND_RESTART", "HOST_REBOOT"} {
		f.plan.Recovery = append(f.plan.Recovery, addTiming(strings.ToLower(category), category, "AUTHORIZED_RECOVERY_"+category, "RECOVERY_POSTCONDITION_VERIFIED", 5*time.Minute))
	}
	native := []byte("synthetic native event")
	for i := 0; i < f.plan.Delivery.Count; i++ {
		seq := f.plan.Delivery.FirstSequence + uint64(i)
		event, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: f.plan.Delivery.Stream, Sequence: seq, Fact: telemetry.Matched, Native: native})
		if err != nil {
			t.Fatal(err)
		}
		hash := event.Digest()
		nativeDigest := strings.TrimPrefix(testfixture.Digest(native), "sha256:")
		appended := f.plan.Delivery.HealthyStart
		f.appends = append(f.appends, appendObservation{seq, event.ID(), hex.EncodeToString(hash[:]), nativeDigest, appended})
		committed := appended.Add(30 * time.Second)
		if i < 10 {
			committed = committed.Add(time.Nanosecond)
		}
		f.readback = append(f.readback, sinkObservation{
			Sequence: seq, Outcome: "FOUND", Receipt: &telemetry.DeliveryReceipt{
				EventID: event.ID(), Fact: telemetry.ReceivedDurably, NativeSHA256: nativeDigest, Digest: hex.EncodeToString(hash[:]),
				Boundary: telemetry.FinalDestinationCommit, BoundaryID: f.plan.Delivery.DestinationID,
				AckID: "commit-" + event.ID(), CommittedAt: appended.Add(29 * time.Second),
			},
			Confirmation: &postDurableConfirmation{ObservedAt: committed, ReportDigest: testfixture.Digest([]byte("ack-" + event.ID()))},
		})
	}
	f.readback = append(f.readback, sinkObservation{Readback: &sinkReadback{
		HealthyFrom: f.plan.Delivery.HealthyStart, HealthyThrough: f.plan.Delivery.HealthyEnd.Add(30 * time.Second),
		HealthReportDigest: testfixture.Digest([]byte("original healthy interval")), ReconciledAt: f.plan.Delivery.DrainEnd,
	}})
	policy := Policy{Version: Version, NotBefore: start, NotAfter: now.Add(time.Hour), QAKey: pub(f.qa),
		Sources: []SourcePin{{Phase: f.claims.Phase, EnvironmentID: f.claims.EnvironmentID, Key: pub(f.producer),
			OperationsPlanDigest: testfixture.Digest(mustOperationJSON(t, f.plan))}},
	}
	var err error
	f.profile, err = Open(layout.Ref.Layout, scope, policy, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f operationsFixture) input(t *testing.T, missing int64) TestCase {
	t.Helper()
	var roster pilotRoster
	if err := json.Unmarshal(f.roster, &roster); err != nil {
		t.Fatal(err)
	}
	intervals := operationLines(t, []pilotInterval{
		{f.plan.RosterDigest, roster.Members[0], 0, 10080, "CURRENT", testfixture.Digest([]byte("member-a observations"))},
		{f.plan.RosterDigest, roster.Members[1], 0, 10080 - missing, "CURRENT", testfixture.Digest([]byte("member-b observations"))},
	})
	minutes := pilotMinutes{
		RosterDigest: f.plan.RosterDigest, IntervalsDigest: testfixture.Digest(intervals), Effect: domain.DenyOperation,
		StartUnix: roster.StartUnixSeconds, EndUnix: roster.StartUnixSeconds + 604800, ObservedUntil: roster.StartUnixSeconds + 604800,
		Expected: 20160, Current: 20160 - missing, Missing: missing, ThresholdMet: missing <= 20,
	}
	minutes.ObservedUntil += (f.plan.ClockUncertaintyNS + int64(time.Second) - 1) / int64(time.Second)
	plan := mustOperationJSON(t, f.plan)
	scope := traceScope{Version, f.plan.ProfileDigest, testfixture.Digest(plan), f.plan.Phase, f.plan.EnvironmentID, f.plan.ClockID}
	header := append(mustOperationJSON(t, scope), '\n')
	withHeader := func(rows []byte) []byte { return append(bytes.Clone(header), rows...) }
	sink := withHeader(operationLines(t, f.readback))
	msg := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(operationsSinkMedia), operationsSinkMedia, len(sink))
	return TestCase{Report: mustOperationJSON(t, minutes), Operations: &OperationsEvidence{
		Plan: plan, Timings: withHeader(operationLines(t, f.timings)), Roster: f.roster, Intervals: intervals,
		Appends: withHeader(operationLines(t, f.appends)), Sink: sink, SinkSignature: ed25519.Sign(f.sink, append(msg, sink...)),
	}}
}

func TestOperationsRecomputesSignedOriginals(t *testing.T) {
	f := newOperationsFixture(t)
	for _, row := range []struct {
		name    string
		missing int64
		edit    func(operationsFixture) operationsFixture
		want    Status
	}{
		{"thresholds", 20, nil, Pass},
		{"all-met-but-pilot-failed", 21, nil, Fail},
		{"drift-timeouts-retained", 20, func(f operationsFixture) operationsFixture {
			f.timings[0].Outcome, f.timings[0].FinishFact = "TIMEOUT", "TIMEOUT"
			f.timings[2].Outcome, f.timings[2].FinishFact = "TIMEOUT", "TIMEOUT"
			return f
		}, Fail},
		{"one-recovery-outlier", 20, func(f operationsFixture) operationsFixture {
			last := &f.timings[len(f.timings)-1]
			last.FinishedAt = last.FinishedAt.Add(time.Nanosecond)
			return f
		}, Fail},
		{"missing-timing-observation", 20, func(f operationsFixture) operationsFixture {
			f.timings = f.timings[1:]
			return f
		}, Blocked},
		{"late-delivery", 20, func(f operationsFixture) operationsFixture {
			// The receipt's pre-fsync time is still within the SLO. The
			// independent post-durable observation exceeds the threshold.
			confirmation := &f.readback[10].Confirmation.ObservedAt
			*confirmation = confirmation.Add(time.Nanosecond)
			return f
		}, Fail},
		{"lost-response-verified-after-drain", 20, func(f operationsFixture) operationsFixture {
			f.readback[10].Confirmation = nil
			return f
		}, Blocked},
		{"lost-response-already-inside-budget", 20, func(f operationsFixture) operationsFixture {
			f.readback[0].Confirmation = nil
			return f
		}, Pass},
		{"unobserved-final-readback", 20, func(f operationsFixture) operationsFixture {
			f.readback = f.readback[1:]
			return f
		}, Blocked},
		{"confirmed-lost-after-drain", 20, func(f operationsFixture) operationsFixture {
			f.readback[0].Outcome, f.readback[0].Receipt, f.readback[0].Confirmation = "MISSING", nil, nil
			return f
		}, Fail},
	} {
		t.Run(row.name, func(t *testing.T) {
			copy := f
			copy.timings = append([]timingObservation(nil), f.timings...)
			copy.readback = append([]sinkObservation(nil), f.readback...)
			confirmation := *copy.readback[10].Confirmation
			copy.readback[10].Confirmation = &confirmation
			if row.edit != nil {
				copy = row.edit(copy)
			}
			in := copy.input(t, row.missing)
			in.Statement = attestOperationsFixture(t, copy, in)
			record, err := RunCase(in, copy.profile)
			if err != nil || record.Result().Status != row.want {
				t.Fatalf("verification got %v, %v; want %s", record.Result().Status, err, row.want)
			}
			if row.want == Pass {
				result := record.Result().Operations
				if result.Drift.P99UpperNS != 60_000_000_000 || result.Activation.P99UpperNS != 120_000_000_000 ||
					result.Delivery.Within30 != 9990 || result.Minutes.Current != 20140 {
					t.Fatalf("threshold evidence changed: %+v", result)
				}
				signed, err := SignIndex(copy.profile, []TestCase{in}, copy.qa)
				if err != nil {
					t.Fatal(err)
				}
				index, err := VerifyIndex(copy.profile, []TestCase{in}, signed)
				if err != nil || index.ActivationAuthorized {
					t.Fatalf("independent index verification: %v", err)
				}
				for _, gate := range index.Gates {
					if gate.ID == "G5" && gate.Status == Pass {
						t.Fatal("an operations fixture alone cannot pass G5")
					}
				}
				path := t.TempDir()
				prefix := "G5-OPERATIONS.IMPLEMENTATION."
				testfixture.WriteFile(t, filepath.Join(path, prefix+"report"), in.Report)
				testfixture.WriteFile(t, filepath.Join(path, prefix+"dsse.json"), in.Statement)
				for i, file := range operationFiles() {
					testfixture.WriteFile(t, filepath.Join(path, prefix+file), *in.Operations.files()[i])
				}
				reopened, err := ReadCases(path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyIndex(copy.profile, reopened, signed); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestOperationsRejectsReusedAndContradictoryEvidence(t *testing.T) {
	f := newOperationsFixture(t)
	in := f.input(t, 20)
	in.Statement = attestOperationsFixture(t, f, in)
	for _, tc := range []struct {
		name string
		edit func(*TestCase)
	}{
		{"missing-originals", func(in *TestCase) { in.Operations = nil }},
		{"reused-window", func(in *TestCase) {
			in.Operations.Timings = bytes.Replace(in.Operations.Timings, []byte("local-clock"), []byte("other-clock"), 1)
		}},
		{"wrong-profile", func(in *TestCase) {
			in.Operations.Appends = bytes.Replace(in.Operations.Appends, []byte(f.plan.ProfileDigest), []byte(testfixture.Digest([]byte("another profile"))), 1)
		}},
		{"changed-sink-state", func(in *TestCase) {
			in.Operations.Sink = bytes.Replace(in.Operations.Sink, []byte("fixture-sink"), []byte("replaced-sink"), 1)
		}},
		{"missing-sink-signature", func(in *TestCase) { in.Operations.SinkSignature = nil }},
		{"wrong-pilot-summary", func(in *TestCase) {
			in.Report = bytes.Replace(in.Report, []byte("20140"), []byte("20141"), 1)
			in.Statement = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited := in
			op := *in.Operations
			edited.Operations = &op
			tc.edit(&edited)
			if _, err := AttestCase(f.profile, f.claims, edited, f.producer); err == nil {
				t.Fatal("producer signed invalid original evidence")
			}
			if _, err := RunCase(edited, f.profile); err == nil {
				t.Fatal("reader admitted changed or incomplete evidence")
			}
		})
	}

	legacy := caseStatement{Version: Version, ProfileDigest: f.profile.digest, ReportDigest: testfixture.Digest(in.Report), Claims: f.claims}
	var err error
	in.Statement, err = sign(caseMediaType, legacy, f.producer, f.profile.keys[Implementation], MaxCaseBytes, f.profile.checkCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCase(in, f.profile); err == nil {
		t.Fatal("old signed case acquired gate authority after attaching new originals")
	}
}

func TestOperationsClockUncertaintyRequiresConservativeContainment(t *testing.T) {
	f := newOperationsFixture(t)
	gap := 2 * time.Millisecond
	f.plan.ClockUncertaintyNS = int64(gap)
	f.profile.operationsPlans = map[Phase]string{f.claims.Phase: testfixture.Digest(mustOperationJSON(t, f.plan))}
	for i := range f.timings {
		f.timings[i].FinishedAt = f.timings[i].FinishedAt.Add(-gap)
	}
	for i := range f.appends {
		c := f.readback[i].Confirmation
		c.ObservedAt = c.ObservedAt.Add(-gap)
	}
	audit := f.readback[len(f.readback)-1].Readback
	audit.HealthyFrom = f.plan.Delivery.HealthyStart.Add(-gap)
	audit.HealthyThrough = f.plan.Delivery.HealthyEnd.Add(30*time.Second + gap)
	audit.ReconciledAt = f.plan.Delivery.DrainEnd.Add(gap)
	in := f.input(t, 20)
	in.Statement = attestOperationsFixture(t, f, in)
	if r, err := RunCase(in, f.profile); err != nil || r.Result().Status != Pass {
		t.Fatalf("exact conservative bounds should qualify the fixture: %v, %v", r.Result().Status, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*sinkReadback)
	}{
		{"health-start", func(s *sinkReadback) { s.HealthyFrom = s.HealthyFrom.Add(time.Nanosecond) }},
		{"health-end", func(s *sinkReadback) { s.HealthyThrough = s.HealthyThrough.Add(-time.Nanosecond) }},
		{"drain-end", func(s *sinkReadback) { s.ReconciledAt = s.ReconciledAt.Add(-time.Nanosecond) }},
		{"plan-end", func(s *sinkReadback) { s.ReconciledAt = f.plan.WindowEnd.Add(-gap + time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := *audit
			defer func() { *audit = previous }()
			tc.edit(audit)
			if _, err := AttestCase(f.profile, f.claims, f.input(t, 20), f.producer); err == nil {
				t.Fatal("accepted an operations window outside its conservative clock bound")
			}
		})
	}
	audit.ReconciledAt = f.plan.WindowEnd.Add(-gap)
	attestOperationsFixture(t, f, f.input(t, 20))
}

func attestOperationsFixture(t *testing.T, f operationsFixture, in TestCase) []byte {
	t.Helper()
	signed, err := AttestCase(f.profile, f.claims, in, f.producer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func mustOperationJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func operationLines[T any](t *testing.T, rows []T) []byte {
	t.Helper()
	var raw []byte
	for _, row := range rows {
		raw = append(raw, mustOperationJSON(t, row)...)
		raw = append(raw, '\n')
	}
	return raw
}
