package fleet_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

func testCoverageCLI(t *testing.T, ctx context.Context, admin *sql.DB, adminDSN string, writerDB *sql.DB, writer *fleet.Store, writerName, readerDSN, goTool string, req fleet.Request, bundle domain.VerifiedBundle) {
	t.Helper()
	const deployment = "70000000-0000-4000-8000-000000000067"
	requestID := func(revision int64) string { return fmt.Sprintf("67000000-0000-4000-8000-%012d", revision) }
	execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.enrollments
		SELECT 'tenant-a',$1::uuid,oid::regrole,1,7,3 FROM pg_catalog.pg_roles WHERE rolname=$2`, deployment, writerName)
	req.DeploymentUID, req.Health = deployment, nil
	now := inventory.Timestamp(time.Now().UnixMilli())
	window := inventory.Window{ObservedAt: now - 100, ExpiresAt: now + 30_000}
	req.Roster.Window = window
	target := req.Roster.Targets[0]
	offline := inventory.HostKey("fixture-cluster", "offline", "fixture-boot")
	missing := inventory.HostKey("fixture-cluster", "missing", "")
	req.Roster.Targets = []inventory.Target{target, {Key: offline}, {Key: missing}}
	combo := req.Assignments[0].Combination
	req.Assignments = []fleet.Assignment{{Target: target.Key, Combination: combo}, {Target: offline, Combination: combo}, {Target: missing, Combination: combo}}
	expect := req.Coverage.Expectations[0]
	expect.PlanDigest, expect.RequiredHooks = req.Roster.SourceDigest, []string{"fixture-hook"}
	req.Coverage.Expectations = []inventory.OperationExpectation{expect}
	app := req.Coverage.Applicability[0]
	app.Window = window
	offlineApp := app
	offlineApp.Target = offline
	req.Coverage.Applicability = []inventory.ApplicabilityEvidence{app, offlineApp}
	capability := req.Coverage.Capabilities[0]
	capability.Window = window
	req.Coverage.Capabilities = []inventory.CapabilityEvidence{capability}
	lease := inventory.Window{ObservedAt: now - 100, ExpiresAt: now + 1_000}
	req.Coverage.Operations = []inventory.OperationStatus{{Target: target.Key, IntentRevision: "1", ScenarioDigest: expect.ScenarioDigest,
		Effect: expect.Effect, Scope: expect.Scope, PlanDigest: expect.PlanDigest, Generation: expect.Generation, RecoveryEpoch: expect.RecoveryEpoch,
		ConfirmedActive: true, ActiveHooks: expect.RequiredHooks, Observation: window, Authorization: inventory.Authorization{Mode: inventory.Lease, Window: lease}}}
	advance := func(revision int64) fleet.Record {
		t.Helper()
		var err error
		req.RequestID, req.PreviousRevision = requestID(revision), revision-1
		req.PinnedTargetDigest, err = fleet.TargetDigest(req.Roster, req.Assignments)
		if err != nil {
			t.Fatal(err)
		}
		record, err := writer.Advance(ctx, req, bundle)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	first := advance(1)
	if wait := time.Until(time.UnixMilli(int64(lease.ExpiresAt))); wait > 0 {
		time.Sleep(wait + 5*time.Millisecond)
	}
	second := advance(2)
	execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.enrollments SET desired_generation=2,recovery_epoch=4
		WHERE tenant_id='tenant-a' AND deployment_uid=$1`, deployment)
	replacement := inventory.HostKey("fixture-cluster", "fixture-node", "replacement-boot")
	req.Generation, req.RecoveryEpoch, req.Roster.IntentRevision = 2, 4, "2"
	req.Roster.Targets = []inventory.Target{{Key: replacement, AgentOnline: true, RunningBuild: "fixed"}}
	req.Assignments = []fleet.Assignment{{Target: replacement, Combination: combo}}
	app.Target, app.State, app.FixedRunningBuild = replacement, domain.Fixed, "fixed"
	req.Coverage.Applicability = []inventory.ApplicabilityEvidence{app}
	req.Coverage.Capabilities, req.Coverage.Expectations, req.Coverage.Operations = nil, nil, nil
	third := advance(3)
	retained := req
	time.Sleep(2 * time.Millisecond)
	req.Roster.Window = inventory.Window{ObservedAt: now - 200, ExpiresAt: now - 100}
	fourth := advance(4)
	appendLegacy := func(revision int64, decision fleet.Decision, archived *fleet.Request) {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		decision.Revision, decision.CoverageValidUntil = revision, 0
		decision.EvaluatedAt = inventory.Timestamp(time.Now().UnixMilli())
		input := []byte("{}")
		if archived != nil {
			copy := *archived
			copy.RequestID, copy.PreviousRevision = requestID(revision), revision-1
			var err error
			input, err = json.Marshal(copy)
			if err != nil {
				t.Fatal(err)
			}
		}
		inputDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(input))
		encoded, err := json.Marshal(decision)
		if err != nil {
			t.Fatal(err)
		}
		var stamp time.Time
		if err := writerDB.QueryRowContext(ctx, `SELECT vetomesh_fleet.append_decision('tenant-a',$1,$2,$3,2,7,4,$4,$5,$6,0)`,
			deployment, requestID(revision), revision-1, inputDigest, string(input), string(encoded)).Scan(&stamp); err != nil {
			t.Fatal("could not seed legacy journal evidence", err)
		}
	}
	appendLegacy(5, third.Decision, &retained)
	incomplete := fourth.Decision
	incomplete.Effect, incomplete.Reason = domain.Contain, "LEGACY_INSUFFICIENT_EVIDENCE"
	appendLegacy(6, incomplete, nil)
	incomplete.Effect = domain.Observe
	appendLegacy(7, incomplete, nil)
	operator := filepath.Join(t.TempDir(), "operator")
	build := exec.CommandContext(ctx, goTool, "build", "-mod=readonly", "-o", operator, "../../cmd/vetomesh-operator")
	if raw, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build operator: %s %v", raw, err)
	}
	read := func(dsn, tenant, effect string, opts ...string) ([]byte, error) {
		args := append([]string{"coverage", "--deployment-uid", deployment, "--tenant", tenant, "--effect", effect}, opts...)
		cli := exec.CommandContext(ctx, operator, args...)
		cli.Env = append(os.Environ(), "VETOMESH_FLEET_DSN="+dsn)
		return cli.Output()
	}
	type counts struct{ A, U, E, F int }
	type sample struct {
		Revision           int64
		RecordedAt         time.Time
		State              string
		ExpectedTargets    []inventory.TargetKey
		Counts             *counts
		Sets               map[string][]inventory.TargetKey
		FleetRatio         *inventory.Ratio
		EligibleRatio      *inventory.Ratio
		EvidenceValidUntil *time.Time
	}
	type report struct {
		Mode    string
		Samples []sample
		Gaps    []struct{ Reasons []string }
	}
	var got report
	raw, err := read(readerDSN, "tenant-a", "OBSERVE", "--after", "0", "--through", "7")
	if err != nil || json.Unmarshal(raw, &got) != nil || got.Mode != "HISTORICAL_REVISIONS" || len(got.Samples) != 7 {
		t.Fatalf("could not read historical coverage: %s %v", raw, err)
	}
	a, b, c := got.Samples[0], got.Samples[1], got.Samples[2]
	if a.Counts == nil || *a.Counts != (counts{A: 2, U: 1, E: 1, F: 1}) || len(a.ExpectedTargets) != 3 || !slices.Equal(a.Sets["U"], []inventory.TargetKey{missing}) ||
		!slices.Equal(a.Sets["F"], []inventory.TargetKey{target.Key}) || a.FleetRatio == nil || *a.FleetRatio != (inventory.Ratio{Numerator: 1, Denominator: 3}) ||
		a.EligibleRatio == nil || *a.EligibleRatio != (inventory.Ratio{Numerator: 1, Denominator: 1}) || !a.RecordedAt.Equal(first.RecordedAt) {
		t.Fatalf("incorrect original point counts: %+v", a)
	}
	if b.Counts == nil || *b.Counts != (counts{A: 2, U: 1, E: 1}) || !b.RecordedAt.Equal(second.RecordedAt) || c.Counts == nil ||
		*c.Counts != (counts{}) || c.FleetRatio != nil || c.EligibleRatio != nil || !c.RecordedAt.Equal(third.RecordedAt) {
		t.Fatalf("expiry/empty denominator distorted: %+v %+v", b, c)
	}
	t.Run("recorded coverage freshness is exclusive", func(t *testing.T) {
		setDecision := func(t *testing.T, decision fleet.Decision) {
			t.Helper()
			encoded, err := json.Marshal(decision)
			if err != nil {
				t.Fatal(err)
			}
			execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.decisions SET decision=$1::jsonb
				WHERE tenant_id='tenant-a' AND deployment_uid=$2 AND revision=1`, string(encoded), deployment)
		}
		defer setDecision(t, first.Decision)
		for _, tc := range []struct {
			name   string
			bound  inventory.Timestamp
			state  string
			counts *counts
		}{
			{"at expiry", first.Decision.EvaluatedAt, "EVIDENCE_UNAVAILABLE", nil},
			{"past expiry", first.Decision.EvaluatedAt - 1, "EVIDENCE_UNAVAILABLE", nil},
			{"missing legacy bound", 0, "RECONSTRUCTED_SNAPSHOT", &counts{A: 2, U: 1, E: 1, F: 1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				archived := first.Decision
				archived.CoverageValidUntil = tc.bound
				setDecision(t, archived)
				var historical report
				raw, err := read(readerDSN, "tenant-a", "OBSERVE", "--after", "0", "--through", "1")
				if err != nil || json.Unmarshal(raw, &historical) != nil || len(historical.Samples) != 1 {
					t.Fatalf("could not read edited archival fixture: %s %v", raw, err)
				}
				point := historical.Samples[0]
				if point.State != tc.state || point.EvidenceValidUntil != nil || len(point.ExpectedTargets) != 3 {
					t.Fatalf("wrong evidence state at the recorded bound: %+v", point)
				}
				if tc.counts == nil && (point.Counts != nil || point.Sets != nil || point.FleetRatio != nil || point.EligibleRatio != nil) {
					t.Fatalf("expired evidence produced counts or ratios: %+v", point)
				}
				if tc.counts != nil && (point.Counts == nil || *point.Counts != *tc.counts || !slices.Equal(point.Sets["F"], []inventory.TargetKey{target.Key})) {
					t.Fatalf("legacy point lost reconstructable coverage: %+v", point)
				}
			})
		}
	})
	if legacy := got.Samples[4]; legacy.State != "RECONSTRUCTED_SNAPSHOT" || legacy.Counts == nil || *legacy.Counts != (counts{}) {
		t.Fatalf("complete legacy roster was unavailable: %+v", legacy)
	}
	for i, state := range map[int]string{3: "STALE_ROSTER", 5: "SCOPE_EFFECT_MISMATCH", 6: "EVIDENCE_UNAVAILABLE"} {
		row := got.Samples[i]
		if row.Counts != nil || row.FleetRatio != nil || row.EligibleRatio != nil || row.State != state {
			t.Fatalf("unavailable denominators were invented in %+v", row)
		}
	}
	var reasons []string
	for _, gap := range got.Gaps {
		reasons = append(reasons, gap.Reasons...)
	}
	for _, want := range []string{"NO_CONTINUITY_EVIDENCE", "RECORDED_LEASE_EXPIRED", "ROSTER_CHANGED", "BOOT_CHANGED", "RECOVERY_EPOCH_CHANGED", "EFFECT_CHANGED"} {
		if !slices.Contains(reasons, want) {
			t.Fatalf("missing interval reason %q in %v", want, reasons)
		}
	}
	raw, err = read(readerDSN, "tenant-a", "OBSERVE", "--current")
	if err != nil || json.Unmarshal(raw, &got) != nil || got.Mode != "CURRENT_UNVERIFIED" || len(got.Samples) != 1 || got.Samples[0].Revision != 7 {
		t.Fatalf("historical head presented as current evidence: %s %v", raw, err)
	}
	readerB := login(t, ctx, admin, adminDSN, "tenant-b", false)
	if raw, err := read(readerB, "tenant-a", "OBSERVE", "--after", "0", "--through", "7"); err == nil || len(raw) != 0 {
		t.Fatalf("cross-tenant coverage was exposed: %s %v", raw, err)
	}
	raw, err = read(readerB, "tenant-b", "OBSERVE", "--after", "0", "--through", "7")
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Samples) != 0 {
		t.Fatalf("foreign deployment visible from tenant B: %s %v", raw, err)
	}
	writerB := login(t, ctx, admin, adminDSN, "tenant-b", true)
	bURL, err := url.Parse(writerB)
	if err != nil {
		t.Fatal("invalid tenant B writer URL")
	}
	execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.enrollments
		SELECT 'tenant-b',$1::uuid,oid::regrole,2,7,4 FROM pg_catalog.pg_roles WHERE rolname=$2`, deployment, bURL.User.Username())
	retained.PreviousRevision = 0
	retained.Roster.Window = inventory.Window{ObservedAt: now - 100, ExpiresAt: inventory.Timestamp(time.Now().UnixMilli()) + 15_000}
	bRecord, err := open(t, ctx, database(t, writerB)).Advance(ctx, retained, bundle)
	if err != nil {
		t.Fatal("could not commit tenant B coverage", err)
	}
	raw, err = read(readerB, "tenant-b", "OBSERVE", "--after", "0", "--through", "7")
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Samples) != 1 || !got.Samples[0].RecordedAt.Equal(bRecord.RecordedAt) {
		t.Fatalf("tenant B did not receive only its own record at the same UID: %s %v", raw, err)
	}
	var revisions int
	if err = writerDB.QueryRowContext(ctx, `SELECT count(*) FROM vetomesh_fleet.decisions WHERE deployment_uid=$1`, deployment).Scan(&revisions); err != nil || revisions != 7 {
		t.Fatalf("coverage changed journal size to %d: %v", revisions, err)
	}
}
