package qualification

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Status string

const (
	Pass          Status = "PASS"
	Fail          Status = "FAIL"
	Blocked       Status = "BLOCKED"
	NotRun        Status = "NOT_RUN"
	Excluded      Status = "EXCLUDED"
	NotApplicable Status = "NOT_APPLICABLE"
)

type caseDefinition struct {
	id         string
	assertions []string
}

// Keep these claims aligned with VALIDATION sections 5, 7 and 8. The stable
// assertion names are required, even when the evidence producer reports failure.
var cases = [...]caseDefinition{
	{"P0-01", []string{"BUNDLE_INTEGRITY_AND_SIGNER", "INVALID_RELEASE_PRESERVES_ACTIVE_GENERATION"}},
	{"P0-02", []string{"MISSING_CAPABILITY_REJECTED", "EFFECT_NOT_DOWNGRADED"}},
	{"P0-03", []string{"AUDIT_ALLOWS_SENTINEL_CHANGE", "MATCHED_WITHOUT_DENIAL"}},
	{"P0-04", []string{"PROTECTED_CHANGE_PREVENTED", "ALL_DECLARED_ROUTES"}},
	{"P0-05", []string{"PRIOR_EFFECTS_RETAINED", "CONTAINMENT_CLASSIFICATION"}},
	{"P0-06", []string{"EXACT_REPLAY_AFTER_RESTART", "CONFLICT_AND_FENCING"}},
	{"P0-07", []string{"PARTIAL_SCOPE_EXCLUDED", "ONLY_OWNED_OBJECTS_REVERTED"}},
	{"P0-08", []string{"OFFLINE_LEASE_BOUNDARY", "NO_EXTENSION_FROM_RETRY_OR_CLOCK"}},
	{"P0-09", []string{"INDEPENDENT_RECOVERY", "RESTART_AND_REBOOT_SUPPRESSION"}},
	{"P0-10", []string{"OFFLINE_LOCAL_DECISIONS", "DURABLE_IDS_REPLAYED"}},
	{"P0-11", []string{"RESTART_RECONCILIATION", "OLD_BOOT_AND_PROCESS_REUSE"}},
	{"P0-12", []string{"UNAUTHORIZED_MUTATION_BLOCKED", "OWNED_DRIFT_WITHDRAWS_COVERAGE"}},
	{"P0-13", []string{"DATAPLANE_ISOLATION", "EXISTING_ALLOW_AND_ROUTE_LIMITS"}},
	{"P0-14", []string{"STABLE_CONSUMED_OBJECT", "ALIASES_INCOMPLETE_INPUT_AND_CHANGE"}},
	{"P0-15", []string{"ASYNC_ROUTE_OUTCOMES", "PREEXISTING_STATE_BOUNDARY"}},
	{"P0-16", []string{"BUILD_DRIFT_REJECTED", "EXACT_ADAPTATION_SCOPE"}},
	{"P0-17", []string{"FOUR_FACTS_INDEPENDENT", "CORRELATION_AND_BOUNDARY_REQUIRED"}},
	{"P0-18", []string{"LOSS_AND_DURABILITY_TRANSITIONS", "REPLAY_DEDUP_AND_RETENTION"}},
	{"P0-19", []string{"SINGLE_OWNER", "REPLACEMENT_AND_PEER_IDENTITY"}},
	{"P0-20", []string{"BOOTSTRAP_AND_HEARTBEAT_GAPS", "EXPECTED_DENOMINATOR_RETAINED"}},
	{"G0-CONTRACTS", []string{"SCHEMAS_CONSISTENT", "UNKNOWN_SEMANTICS_REJECTED", "EVIDENCE_INTEGRITY"}},
	{"RUNTIME-CONTROLS", []string{"DECLARED_SEED_AND_CORPUS", "PROTECTED_AND_PERMITTED_10000_REPETITIONS", "EIGHT_CONCURRENT_WORKERS"}},
	{"G3-DURABILITY", []string{"DURABILITY_BOUNDARY_DOCUMENTED", "LOSS_MODEL_DOCUMENTED"}},
	{"G5-BENCHMARK", []string{"DECLARED_PROFILE_MEASURED", "FIVE_PAIRED_TRIALS", "P99_LATENCY_TARGET", "THROUGHPUT_TARGET", "SENSOR_CPU_TARGET", "SENSOR_RSS_TARGET"}},
	{"G5-OFFLINE-DRAIN", []string{"SIXTY_MINUTES_OFFLINE", "EVENT_RATE_AND_SIZE", "WAL_LIMIT", "FSYNC_AND_STORAGE_RESERVE", "DURABLE_EVENT_RECONCILIATION", "DRAIN_REPORTED"}},
	{"G5-OPERATIONS", []string{"DRIFT_TARGET", "ACTIVATION_TARGET", "RECOVERY_TARGET", "SEVEN_DAY_TARGET_MINUTES", "DURABLE_DELIVERY_TARGET"}},
	{"G5-CANARY", []string{"CANARY_OWNER_ASSIGNED", "INDEPENDENT_RECOVERY_READY"}},
	{"G6-BASELINE", []string{"PRIOR_EVIDENCE_CHECKED", "EXACT_BUILD_CHANGE", "NEW_EVIDENCE_PER_APPLICABLE_GATE"}},
}

type Assertion struct {
	ID          string `json:"id"`
	Finding     string `json:"finding"`
	Observation string `json:"observation"`
}

// Claims carries an enrolled producer's measurements and assertion outcomes.
// Status is left empty for an executed result. PASS and FAIL are derived.
type Claims struct {
	CaseID        string      `json:"caseId"`
	Phase         Phase       `json:"phase"`
	EnvironmentID string      `json:"environmentId"`
	ObservedAt    time.Time   `json:"observedAt"`
	Status        Status      `json:"status,omitempty"`
	Owner         string      `json:"owner,omitempty"`
	Reason        string      `json:"reason,omitempty"`
	Assertions    []Assertion `json:"assertions,omitempty"`
}

type caseStatement struct {
	Version       string             `json:"version"`
	ProfileDigest string             `json:"profileDigest"`
	ReportDigest  string             `json:"reportDigest"`
	Claims        Claims             `json:"claims"`
	Benchmark     *benchmarkDigests  `json:"benchmark,omitempty"`
	Operations    *operationsDigests `json:"operations,omitempty"`
}

// TestCase contains the original detached statement and exact report bytes.
// RunCase imports evidence and does not execute programs or read report paths.
type TestCase struct {
	Statement, Report []byte
	Benchmark         *BenchmarkEvidence
	Operations        *OperationsEvidence
	expected          slot
}

type CaseResult struct {
	CaseID          string            `json:"caseId"`
	Phase           Phase             `json:"phase"`
	Status          Status            `json:"status"`
	EnvironmentID   string            `json:"environmentId,omitempty"`
	ObservedAt      *time.Time        `json:"observedAt,omitempty"`
	StatementDigest string            `json:"statementDigest,omitempty"`
	ReportDigest    string            `json:"reportDigest,omitempty"`
	ProducerKeyID   string            `json:"producerKeyId,omitempty"`
	Owner           string            `json:"owner,omitempty"`
	Reason          string            `json:"reason,omitempty"`
	Assertions      []Assertion       `json:"assertions,omitempty"`
	Benchmark       *benchmarkDigests `json:"benchmark,omitempty"`
	Operations      *OperationsResult `json:"operations,omitempty"`
}

// EvidenceRecord can only be issued by RunCase. It is bound to the exact
// profile and enrollment under which the statement was authenticated.
type EvidenceRecord struct {
	profileDigest, policyDigest string
	result                      CaseResult
}

func (r EvidenceRecord) Result() CaseResult {
	out := r.result
	out.Assertions = slices.Clone(out.Assertions)
	if out.ObservedAt != nil {
		value := *out.ObservedAt
		out.ObservedAt = &value
	}
	if out.Benchmark != nil {
		value := *out.Benchmark
		out.Benchmark = &value
	}
	if out.Operations != nil {
		value := *out.Operations
		value.Recovery = slices.Clone(value.Recovery)
		out.Operations = &value
	}
	return out
}

func AttestCase(p QualificationProfile, claims Claims, input TestCase, key ed25519.PrivateKey) ([]byte, error) {
	result, err := p.checkCase(claims, input)
	if err != nil {
		return nil, err
	}
	statement := caseStatement{Version: Version, ProfileDigest: p.digest, ReportDigest: digest(input.Report), Claims: claims, Benchmark: result.Benchmark}
	if result.Operations != nil {
		statement.Operations = &result.Operations.Digests
	}
	return sign(caseMediaType, statement, key, p.keys[claims.Phase], MaxCaseBytes, p.checkCurrent)
}

func RunCase(input TestCase, p QualificationProfile) (EvidenceRecord, error) {
	e, payload, err := openEnvelope(input.Statement, caseMediaType, MaxCaseBytes)
	if err != nil {
		return EvidenceRecord{}, err
	}
	s, err := Decode[caseStatement](payload)
	if err != nil || s.Version != Version || p.digest == "" || s.ProfileDigest != p.digest {
		return EvidenceRecord{}, errors.New("case statement does not match the pinned qualification profile")
	}
	producer := p.keys[s.Claims.Phase]
	if err := authenticate(e, payload, producer); err != nil {
		return EvidenceRecord{}, err
	}
	if input.expected.id != "" && input.expected != (slot{s.Claims.CaseID, s.Claims.Phase}) {
		return EvidenceRecord{}, errors.New("case statement does not match the evidence file name")
	}
	if s.ReportDigest != digest(input.Report) {
		return EvidenceRecord{}, errors.New("original case report SHA-256 mismatch")
	}
	result, err := p.checkCase(s.Claims, input)
	if err != nil {
		return EvidenceRecord{}, err
	}
	if (s.Benchmark == nil) != (result.Benchmark == nil) ||
		(s.Benchmark != nil && *s.Benchmark != *result.Benchmark) {
		return EvidenceRecord{}, errors.New("original benchmark files differ from the signed evidence")
	}
	if (s.Operations == nil) != (result.Operations == nil) ||
		(s.Operations != nil && *s.Operations != result.Operations.Digests) {
		return EvidenceRecord{}, errors.New("original operations measurements differ from the signed evidence")
	}
	result.StatementDigest, result.ReportDigest, result.ProducerKeyID = digest(input.Statement), s.ReportDigest, producer.id
	if err := p.checkCurrent(); err != nil {
		return EvidenceRecord{}, err
	}
	return EvidenceRecord{profileDigest: p.digest, policyDigest: p.policyDigest, result: result}, nil
}

func (p QualificationProfile) checkCase(c Claims, input TestCase) (CaseResult, error) {
	out, err := p.checkClaims(c, input.Report)
	if err != nil {
		return CaseResult{}, err
	}
	if c.CaseID == "G5-OPERATIONS" && c.Status == "" {
		if input.Benchmark != nil {
			return CaseResult{}, errors.New("benchmark inputs only belong to the executed benchmark case")
		}
		return p.checkOperations(c, input, out)
	}
	if input.Operations != nil {
		return CaseResult{}, errors.New("operations inputs only belong to the executed operations case")
	}
	if c.CaseID != "G5-BENCHMARK" || c.Status != "" {
		if input.Benchmark != nil {
			return CaseResult{}, errors.New("benchmark inputs only belong to the executed benchmark case")
		}
		if c.CaseID == "P0-13" && c.Status == "" {
			return checkNetworkCase(p.scope.NetworkAdapter, input.Report, out)
		}
		return out, nil
	}
	files, within, err := checkBenchmark(p.scope.BenchmarkProfileDigest, input.Benchmark, input.Report)
	if err != nil {
		return CaseResult{}, err
	}
	out.Benchmark = &files
	if !within {
		out.Status = Fail
	}
	return out, nil
}

func (p QualificationProfile) checkClaims(c Claims, report []byte) (CaseResult, error) {
	now, err := p.current()
	if err != nil {
		return CaseResult{}, err
	}
	def, ok := definition(c.CaseID)
	if !ok || p.keys[c.Phase].id == "" || c.EnvironmentID != p.environments[c.Phase] || !utc(c.ObservedAt) || c.ObservedAt.Before(p.notBefore) ||
		!c.ObservedAt.Before(p.notAfter) || c.ObservedAt.After(now) || len(report) == 0 || len(report) > MaxReportBytes {
		return CaseResult{}, errors.New("invalid case, unenrolled phase, out-of-window observation, or missing original report")
	}
	out := CaseResult{
		CaseID: c.CaseID, Phase: c.Phase, Status: c.Status, EnvironmentID: c.EnvironmentID,
		ObservedAt: &c.ObservedAt, Reason: c.Reason, Owner: c.Owner,
	}
	switch c.Status {
	case Blocked, NotRun:
		if !text(c.Reason) || len(c.Assertions) != 0 || (c.Owner != "" && !identifier(c.Owner)) {
			return CaseResult{}, errors.New("blocked or unrun case requires a reason and no executed assertions")
		}
		return out, nil
	case Excluded:
		if !slices.Contains(p.scope.Exclusions, Exclusion{c.CaseID, c.Owner, c.Reason}) || len(c.Assertions) != 0 {
			return CaseResult{}, errors.New("case exclusion is outside the independently approved scope")
		}
		return out, nil
	case "":
		if !p.permitsExecutedPhase(c.Phase) {
			return CaseResult{}, errors.New("an offline fixture or design-only release cannot supply an executed integration or qualification result")
		}
	default:
		return CaseResult{}, errors.New("executed status must be derived from required assertion outcomes")
	}
	if c.Reason != "" || (c.Owner != "" && !identifier(c.Owner)) ||
		(c.CaseID == "G5-CANARY" && c.Owner == "") || (c.CaseID == "G6-BASELINE" && p.scope.Expansion == nil) {
		return CaseResult{}, errors.New("invalid execution metadata, or missing canary owner or expansion predecessor")
	}
	status, err := evaluateAssertions(def, c.Assertions)
	if err != nil {
		return CaseResult{}, err
	}
	out.Status = status
	out.Assertions = slices.Clone(c.Assertions)
	slices.SortFunc(out.Assertions, func(a, b Assertion) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (p QualificationProfile) permitsExecutedPhase(phase Phase) bool {
	return phase == Implementation || !p.designOnly && p.scope.Kind != OfflineFixture
}

func evaluateAssertions(def caseDefinition, assertions []Assertion) (Status, error) {
	want := map[string]bool{"POSITIVE_CONTROL": true, "ALLOWED_CONTROL": true}
	for _, id := range def.assertions {
		want[id] = true
	}
	if len(assertions) != len(want) {
		return "", fmt.Errorf("%s requires every fixed assertion and both controls", def.id)
	}
	status := Pass
	for _, a := range assertions {
		if !want[a.ID] || !text(a.Observation) || (a.Finding != "MET" && a.Finding != "VIOLATED") {
			return "", fmt.Errorf("%s contains an unknown, duplicate or unobserved assertion", def.id)
		}
		delete(want, a.ID)
		if a.Finding == "VIOLATED" {
			status = Fail
		}
	}
	return status, nil
}

func definition(id string) (caseDefinition, bool) {
	for _, c := range cases {
		if c.id == id {
			return c, true
		}
	}
	return caseDefinition{}, false
}
