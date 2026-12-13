package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

// CoverageQuery selects either a bounded revision range or the latest journal point.
type CoverageQuery struct {
	Tenant, DeploymentUID string
	Effect                domain.Effect
	After, Through        int64
	Current               bool
}

type CoverageView struct {
	Tenant        string           `json:"tenant"`
	DeploymentUID string           `json:"deploymentUID"`
	Effect        domain.Effect    `json:"effect"`
	Mode          string           `json:"mode"`
	AsOf          time.Time        `json:"asOf"`
	Samples       []CoverageSample `json:"samples"`
	Gaps          []CoverageGap    `json:"gaps"`
}

type CoverageCounts struct{ A, U, E, F int }

type CoverageSets struct {
	A, U, E, F []inventory.TargetKey
}

type CoverageRatio struct {
	Numerator   int `json:"numerator"`
	Denominator int `json:"denominator"`
}

type CoverageMemberGap struct {
	Target  inventory.TargetKey `json:"target"`
	Reasons []inventory.Gap     `json:"reasons"`
}

type CoverageSample struct {
	Revision           int64                 `json:"revision"`
	Generation         int64                 `json:"generation"`
	ControllerEpoch    int64                 `json:"controllerEpoch"`
	RecoveryEpoch      int64                 `json:"recoveryEpoch"`
	RecordedEffect     domain.Effect         `json:"recordedEffect"`
	ScenarioDigest     string                `json:"scenarioDigest"`
	TargetDigest       string                `json:"targetDigest"`
	RosterSourceDigest string                `json:"rosterSourceDigest,omitempty"`
	RosterExpiresAt    *time.Time            `json:"rosterExpiresAt,omitempty"`
	EvidenceValidUntil *time.Time            `json:"evidenceValidUntil,omitempty"`
	RecordedAt         time.Time             `json:"recordedAt"`
	EvaluatedAt        time.Time             `json:"evaluatedAt"`
	State              string                `json:"state"`
	ExpectedTargets    []inventory.TargetKey `json:"expectedTargets"`
	Counts             *CoverageCounts       `json:"counts"`
	Sets               *CoverageSets         `json:"sets"`
	FleetRatio         *CoverageRatio        `json:"fleetRatio"`
	EligibleRatio      *CoverageRatio        `json:"eligibleRatio"`
	MemberGaps         []CoverageMemberGap   `json:"memberGaps"`

	leases     []coverageLease
	rosterKeys []inventory.TargetKey
}

type coverageLease struct {
	Target    inventory.TargetKey `json:"target"`
	ExpiresAt time.Time           `json:"expiresAt"`
}

// CoverageGap describes uncertainty between points or an unrecorded revision range.
type CoverageGap struct {
	AfterRevision   int64           `json:"afterRevision"`
	ThroughRevision int64           `json:"throughRevision"`
	FromAt          *time.Time      `json:"fromAt,omitempty"`
	UntilAt         *time.Time      `json:"untilAt,omitempty"`
	Reasons         []string        `json:"reasons"`
	ExpiredLeases   []coverageLease `json:"expiredLeases,omitempty"`
}

// Coverage never treats journal decision points as continuous runtime confirmation.
func (s *Store) Coverage(ctx context.Context, q CoverageQuery) (CoverageView, error) {
	if !canonicalUUID.MatchString(q.DeploymentUID) || q.Effect.Validate() != nil || !identifier(q.Tenant) ||
		(q.Current && (q.After != 0 || q.Through != 0)) ||
		(!q.Current && (q.After < 0 || q.Through <= q.After || q.Through-q.After > 32)) {
		return CoverageView{}, invalid("select --current or a range of 1 to 32 journal revisions and an exact coverage effect")
	}
	if q.Tenant != s.tenant {
		return CoverageView{}, denied("fleet login is not enrolled for the requested tenant")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return CoverageView{}, unavailable("could not start read-only coverage transaction")
	}
	defer tx.Rollback()
	view := CoverageView{
		Tenant: q.Tenant, DeploymentUID: q.DeploymentUID, Effect: q.Effect, Mode: "HISTORICAL_REVISIONS",
		Samples: []CoverageSample{}, Gaps: []CoverageGap{},
	}
	var tenant sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT vetomesh_fleet.authorized_tenant(), statement_timestamp()`).Scan(&tenant, &view.AsOf); err != nil {
		return CoverageView{}, unavailable("could not read fleet coverage scope")
	}
	if !tenant.Valid || tenant.String != q.Tenant {
		return CoverageView{}, denied("fleet login tenant enrollment changed")
	}
	view.AsOf = view.AsOf.UTC()
	const matching = `SELECT revision, recorded_at, desired_generation, controller_epoch, recovery_epoch, request_id::text, request_digest, snapshot, decision
		FROM vetomesh_fleet.decisions WHERE tenant_id = $1 AND deployment_uid = $2 `
	var rows *sql.Rows
	if q.Current {
		view.Mode = "CURRENT_UNVERIFIED"
		rows, err = tx.QueryContext(ctx, matching+`ORDER BY revision DESC LIMIT 1`, q.Tenant, q.DeploymentUID)
	} else {
		rows, err = tx.QueryContext(ctx, matching+`AND revision > $3 AND revision <= $4 ORDER BY revision`, q.Tenant, q.DeploymentUID, q.After, q.Through)
	}
	if err != nil {
		return CoverageView{}, unavailable("could not read fleet coverage evidence")
	}
	defer rows.Close()
	for rows.Next() {
		var c CoverageSample
		var requestID, inputDigest string
		var request, decision []byte
		err := rows.Scan(&c.Revision, &c.RecordedAt, &c.Generation, &c.ControllerEpoch, &c.RecoveryEpoch, &requestID, &inputDigest, &request, &decision)
		if err != nil || !c.loadDecision(q, requestID, inputDigest, request, decision) {
			return CoverageView{}, unavailable("could not decode fleet coverage evidence")
		}
		view.Samples = append(view.Samples, c)
	}
	if err := rows.Err(); err != nil {
		return CoverageView{}, unavailable("fleet coverage read was interrupted")
	}
	view.addGaps(q)
	return view, nil
}

func (c *CoverageSample) loadDecision(q CoverageQuery, requestID, inputDigest string, request, decision []byte) bool {
	var d Decision
	recordedMillis := c.RecordedAt.UnixMilli()
	if json.Unmarshal(decision, &d) != nil || d.Revision != c.Revision || d.Generation != c.Generation ||
		d.ControllerEpoch != c.ControllerEpoch || d.RecoveryEpoch != c.RecoveryEpoch || d.Effect.Validate() != nil ||
		recordedMillis <= 0 || d.EvaluatedAt == 0 || d.EvaluatedAt > inventory.Timestamp(recordedMillis) || len(d.Members) > 4096 {
		return false
	}
	c.RecordedAt, c.EvaluatedAt = c.RecordedAt.UTC(), timeAt(d.EvaluatedAt).UTC()
	c.RecordedEffect, c.ScenarioDigest, c.TargetDigest = d.Effect, d.ScenarioDigest, d.TargetDigest
	c.rosterKeys = make([]inventory.TargetKey, 0, len(d.Members))
	for _, member := range d.Members {
		c.rosterKeys = append(c.rosterKeys, member.Target)
	}
	c.State = "SCOPE_EFFECT_MISMATCH"
	if d.Effect != q.Effect {
		return true
	}
	c.State = "EVIDENCE_UNAVAILABLE"
	c.ExpectedTargets, c.MemberGaps = c.rosterKeys, []CoverageMemberGap{}
	for _, member := range d.Members {
		if len(member.Gaps) != 0 {
			c.MemberGaps = append(c.MemberGaps, CoverageMemberGap{Target: member.Target, Reasons: member.Gaps})
		}
	}
	var req Request
	if json.Unmarshal(request, &req) != nil || req.RequestID != requestID || req.DeploymentUID != q.DeploymentUID ||
		req.Generation != c.Generation || req.ControllerEpoch != c.ControllerEpoch || req.RecoveryEpoch != c.RecoveryEpoch ||
		req.PreviousRevision != c.Revision-1 || req.Roster.IntentRevision != strconv.FormatInt(c.Generation, 10) ||
		req.Coverage.Effect != d.Effect || req.Coverage.Now != 0 || req.Coverage.ScenarioDigest != c.ScenarioDigest ||
		!validDigest(c.ScenarioDigest) || !validDigest(req.Roster.SourceDigest) {
		return true
	}
	computed, err := digest(req)
	if err != nil || computed != inputDigest {
		return true
	}
	snapshot, _, err := req.snapshotAt(d.EvaluatedAt)
	if err != nil {
		return true
	}
	targets := snapshot.Targets()
	assignments, err := assigned(targets, req.Assignments)
	if err != nil || len(targets) != len(d.Members) {
		return true
	}
	pin, err := digest(assignments)
	if err != nil || pin != c.TargetDigest || pin != req.PinnedTargetDigest {
		return true
	}
	for i, target := range targets {
		if d.Members[i].Target != target.Key || d.Members[i].Combination != assignments[i].Combination {
			return true
		}
	}
	c.RosterSourceDigest = snapshot.SourceDigest()
	c.RosterExpiresAt = coverageTime(snapshot.Window().ExpiresAt)
	if !snapshot.Window().Current(d.EvaluatedAt) {
		c.State = "STALE_ROSTER"
		return true
	}
	until := d.CoverageValidUntil
	if d.Reason == "STALE_SNAPSHOT" || (until != 0 && (until <= d.EvaluatedAt || until > snapshot.Window().ExpiresAt)) {
		return true
	}
	for _, expect := range req.Coverage.Expectations {
		if expect.Generation == 0 || expect.RecoveryEpoch != uint64(c.RecoveryEpoch) || expect.IntentRevision != snapshot.IntentRevision() {
			return true
		}
	}
	req.Coverage.Now = d.EvaluatedAt
	coverage, err := inventory.ComputeCoverage(snapshot, req.Coverage)
	if err != nil {
		return true
	}
	sets := CoverageSets{A: []inventory.TargetKey{}, U: []inventory.TargetKey{}, E: []inventory.TargetKey{}, F: []inventory.TargetKey{}}
	for i, t := range targets {
		key, member := t.Key, d.Members[i]
		eligible, protected := coverage.Eligible.Has(key), coverage.Protected.Has(key)
		if member.Eligible != eligible || member.Protected != protected || !slices.Equal(member.Gaps, coverage.Gaps[key]) {
			return true
		}
		if coverage.Affected.Has(key) {
			sets.A = append(sets.A, key)
		}
		if coverage.Unknown.Has(key) {
			sets.U = append(sets.U, key)
		}
		if eligible {
			sets.E = append(sets.E, key)
		}
		if protected {
			sets.F = append(sets.F, key)
		}
	}
	c.State = "RECONSTRUCTED_SNAPSHOT"
	if until != 0 {
		c.State = "RECORDED_SNAPSHOT"
		c.EvidenceValidUntil = coverageTime(until)
	}
	c.Counts = &CoverageCounts{A: len(sets.A), U: len(sets.U), E: len(sets.E), F: len(sets.F)}
	c.Sets = &sets
	c.FleetRatio, c.EligibleRatio = reportRatio(coverage.Conservative), reportRatio(coverage.Qualified)
	for _, op := range req.Coverage.Operations {
		if coverage.Protected.Has(op.Target) && op.Effect == d.Effect && op.ScenarioDigest == d.ScenarioDigest &&
			op.IntentRevision == snapshot.IntentRevision() && op.Authorization.Mode == inventory.Lease {
			if expiresAt := coverageTime(op.Authorization.Window.ExpiresAt); expiresAt != nil {
				c.leases = append(c.leases, coverageLease{Target: op.Target, ExpiresAt: *expiresAt})
			}
		}
	}
	return true
}

func coverageTime(ms inventory.Timestamp) *time.Time {
	const lastRFC3339Millisecond = 253402300799999 // 9999-12-31T23:59:59.999Z.
	if ms > lastRFC3339Millisecond {
		return nil
	}
	stamp := timeAt(ms).UTC()
	return &stamp
}

func reportRatio(ratio *inventory.Ratio) *CoverageRatio {
	if ratio == nil {
		return nil
	}
	return &CoverageRatio{Numerator: ratio.Numerator, Denominator: ratio.Denominator}
}

func (v *CoverageView) addGaps(q CoverageQuery) {
	if len(v.Samples) == 0 {
		v.Gaps = append(v.Gaps, CoverageGap{AfterRevision: q.After, ThroughRevision: q.Through, Reasons: []string{"HISTORY_UNAVAILABLE"}})
		return
	}
	if !q.Current && v.Samples[0].Revision-1 > q.After {
		v.Gaps = append(v.Gaps, CoverageGap{AfterRevision: q.After, ThroughRevision: v.Samples[0].Revision - 1, Reasons: []string{"UNRECORDED_REVISIONS"}})
	}
	for i := 1; i < len(v.Samples); i++ {
		before, after := &v.Samples[i-1], &v.Samples[i]
		gap := coverageInterval(before, after.Revision, after.EvaluatedAt)
		if after.Revision-before.Revision > 1 {
			gap.Reasons = append(gap.Reasons, "UNRECORDED_REVISIONS")
		}
		for _, boundary := range []struct {
			changed bool
			reason  string
		}{
			{before.TargetDigest != after.TargetDigest, "ROSTER_CHANGED"},
			{changedBoot(before.rosterKeys, after.rosterKeys), "BOOT_CHANGED"},
			{before.Generation != after.Generation, "GENERATION_CHANGED"},
			{before.ControllerEpoch != after.ControllerEpoch, "CONTROLLER_EPOCH_CHANGED"},
			{before.RecoveryEpoch != after.RecoveryEpoch, "RECOVERY_EPOCH_CHANGED"},
			{before.RecordedEffect != after.RecordedEffect, "EFFECT_CHANGED"},
			{before.ScenarioDigest != after.ScenarioDigest, "RELEASE_CHANGED"},
		} {
			if boundary.changed {
				gap.Reasons = append(gap.Reasons, boundary.reason)
			}
		}
		v.Gaps = append(v.Gaps, gap)
	}
	last := &v.Samples[len(v.Samples)-1]
	if q.Current {
		gap := coverageInterval(last, last.Revision, v.AsOf)
		gap.Reasons = append(gap.Reasons, "CURRENT_QUALIFICATION_UNAVAILABLE")
		v.Gaps = append(v.Gaps, gap)
	} else if q.Through > last.Revision {
		v.Gaps = append(v.Gaps, CoverageGap{AfterRevision: last.Revision, ThroughRevision: q.Through, Reasons: []string{"UNRECORDED_REVISIONS"}})
	}
}

func coverageInterval(before *CoverageSample, through int64, until time.Time) CoverageGap {
	gap := CoverageGap{AfterRevision: before.Revision, ThroughRevision: through, Reasons: []string{"NO_CONTINUITY_EVIDENCE"}}
	if until.Before(before.EvaluatedAt) {
		gap.Reasons = append(gap.Reasons, "CLOCK_DISCONTINUITY")
		return gap
	}
	if until.After(before.EvaluatedAt) {
		gap.FromAt, gap.UntilAt = &before.EvaluatedAt, &until
	}
	for _, expiry := range []struct {
		at     *time.Time
		reason string
	}{{before.RosterExpiresAt, "RECORDED_ROSTER_EXPIRED"}, {before.EvidenceValidUntil, "RECORDED_EVIDENCE_EXPIRED"}} {
		if expiry.at != nil && !expiry.at.Before(before.EvaluatedAt) && !expiry.at.After(until) {
			gap.Reasons = append(gap.Reasons, expiry.reason)
		}
	}
	for _, lease := range before.leases {
		if lease.ExpiresAt.After(before.EvaluatedAt) && !lease.ExpiresAt.After(until) {
			gap.ExpiredLeases = append(gap.ExpiredLeases, lease)
		}
	}
	if len(gap.ExpiredLeases) != 0 {
		gap.Reasons = append(gap.Reasons, "RECORDED_LEASE_EXPIRED")
	}
	return gap
}

func changedBoot(a, b []inventory.TargetKey) bool {
	type node struct{ cluster, uid string }
	boots := make(map[node]string, len(a))
	for _, key := range a {
		if key.BootID != "" {
			boots[node{key.ClusterUID, key.NodeUID}] = key.BootID
		}
	}
	for _, key := range b {
		if prior := boots[node{key.ClusterUID, key.NodeUID}]; prior != "" && key.BootID != "" && prior != key.BootID {
			return true
		}
	}
	return false
}
