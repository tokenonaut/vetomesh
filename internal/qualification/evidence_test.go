package qualification_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/qualification"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func fixture(t *testing.T) (string, qualification.Scope, qualification.Policy, time.Time, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	setup := testfixture.NewAudit(t, nil)
	now := time.Now().UTC().Truncate(time.Second)
	producer, qa := testfixture.NewKey(t), testfixture.NewKey(t)
	scope := qualification.Scope{
		Version: qualification.Version, ProfileID: "synthetic-observe", Kind: qualification.OfflineFixture,
		Repository: setup.Layout.Ref.Repository, ReleaseDigest: setup.Layout.Ref.Digest,
		ScenarioID: "design-only-file-observation", VariantID: "safe-fixture",
		Revision: strings.Repeat("a", 40), FixtureDigest: testfixture.Digest([]byte("inert fixture")),
		Effect: domain.Observe, AdaptationScope: domain.NodeRuntime,
		Build: setup.Build, Dimensions: setup.Dimensions,
	}
	policy := qualification.Policy{
		Version: qualification.Version, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		QAKey: publicKey(qa), Sources: []qualification.SourcePin{{Phase: qualification.Implementation, Key: publicKey(producer), EnvironmentID: "isolated-fixture"}},
	}
	return setup.Layout.Ref.Layout, scope, policy, now, producer, qa
}

func publicKey(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

func TestSignedIndexBindsCaseBytesPhaseAndRelease(t *testing.T) {
	layout, scope, policy, now, producer, qa := fixture(t)
	profile, err := qualification.Open(layout, scope, policy, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	claims := qualification.Claims{
		CaseID: "G0-CONTRACTS", Phase: qualification.Implementation, ObservedAt: now, EnvironmentID: "isolated-fixture",
		Assertions: []qualification.Assertion{
			{ID: "ALLOWED_CONTROL", Finding: "MET", Observation: "line 1: fixture accepted"},
			{ID: "POSITIVE_CONTROL", Finding: "MET", Observation: "line 2: invalid enum rejected"},
			{ID: "SCHEMAS_CONSISTENT", Finding: "MET", Observation: "line 3: schema match"},
			{ID: "UNKNOWN_SEMANTICS_REJECTED", Finding: "MET", Observation: "line 2: invalid enum rejected"},
			{ID: "EVIDENCE_INTEGRITY", Finding: "MET", Observation: "line 4: forged record rejected"},
		},
	}
	report := []byte("fixture accepted\ninvalid enum rejected\nschema match\nforged record rejected\n")
	env, err := qualification.AttestCase(profile, claims, qualification.TestCase{Report: report}, producer)
	if err != nil {
		t.Fatal(err)
	}
	test := qualification.TestCase{Statement: env, Report: report}
	record, err := qualification.RunCase(test, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		phase qualification.Phase
		want  qualification.Status
	}{{qualification.Implementation, qualification.Pass}, {qualification.Qualification, qualification.NotRun}} {
		gate, err := qualification.EvaluateGate([]qualification.EvidenceRecord{record}, qualification.GateDefinition{ID: "G0", Phase: row.phase, Profile: profile})
		if err != nil || gate.Status != row.want {
			t.Fatalf("G0 %s = %+v, %v; want %s", row.phase, gate, err, row.want)
		}
	}
	envelope, err := qualification.SignIndex(profile, []qualification.TestCase{test}, qa)
	if err != nil {
		t.Fatal(err)
	}
	index, err := qualification.VerifyIndex(profile, []qualification.TestCase{test}, envelope)
	if err != nil || index.ActivationAuthorized || index.Scope.ReleaseDigest != scope.ReleaseDigest || len(index.Gates) != 21 {
		t.Fatalf("verified index = %+v, %v", index, err)
	}
	tampered := test
	tampered.Report = append(append([]byte(nil), report...), 'x')
	if _, err := qualification.VerifyIndex(profile, []qualification.TestCase{tampered}, envelope); err == nil {
		t.Fatal("index verified substituted case bytes")
	}
	if _, err := qualification.VerifyIndex(profile, nil, envelope); err == nil {
		t.Fatal("index verified without the signed case record")
	}
	if _, err := qualification.SignIndex(profile, []qualification.TestCase{test}, producer); err == nil {
		t.Fatal("case key could sign as the independent QA authority")
	}
	if _, err := qualification.SignIndex(profile, []qualification.TestCase{test, test}, qa); err == nil {
		t.Fatal("duplicate case statements were accepted")
	}
	alteredBuild := scope
	alteredBuild.Build.KernelBuildID = "independent-new-build"
	different, err := qualification.Open(layout, alteredBuild, policy, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := qualification.VerifyIndex(different, []qualification.TestCase{test}, envelope); err == nil {
		t.Fatal("signed case and index were transferred to a different kernel build")
	}
	wrongRelease := scope
	wrongRelease.ReleaseDigest = testfixture.Digest([]byte("absent wrapper"))
	if _, err := qualification.Open(layout, wrongRelease, policy, func() time.Time { return now }); err == nil {
		t.Fatal("scope admitted a digest without the original OCI wrapper")
	}
	wrongEffect := scope
	wrongEffect.Effect = domain.DenyOperation
	if _, err := qualification.Open(layout, wrongEffect, policy, func() time.Time { return now }); err == nil {
		t.Fatal("scope substituted denial for observation")
	}
	var envelopeMap map[string]any
	if err := json.Unmarshal(envelope, &envelopeMap); err != nil {
		t.Fatal(err)
	}
	envelopeMap["payloadType"] = "application/vnd.vetomesh.qualification-case.v1alpha1+json"
	retyped, err := json.Marshal(envelopeMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := qualification.VerifyIndex(profile, []qualification.TestCase{test}, retyped); err == nil {
		t.Fatal("the index verified under a substituted signature domain")
	}
	claims.Status = qualification.Pass
	claims.Assertions = nil
	if _, err := qualification.AttestCase(profile, claims, qualification.TestCase{Report: report}, producer); err == nil {
		t.Fatal("a declared PASS was accepted without observed assertions")
	}
}

func TestIndexRetainsCaseStatesAndRequiresIndependentPilotInputs(t *testing.T) {
	layout, scope, policy, now, producer, qa := fixture(t)
	scope.Exclusions = []qualification.Exclusion{{
		CaseID: "P0-13", Owner: "scope-reviewer", Reason: "the observation profile has no network response adapter",
	}}
	benchmark := benchmarkFixture(t, false)
	scope.BenchmarkProfileDigest = testfixture.Digest(benchmark.Benchmark.Profile)
	labKey := testfixture.NewKey(t)
	policy.Sources = append(policy.Sources, qualification.SourcePin{
		Phase: qualification.Qualification, EnvironmentID: "declared-lab", Key: publicKey(labKey),
	})
	profile, err := qualification.Open(layout, scope, policy, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	record := func(id string, status qualification.Status, owner, reason string, assertions []qualification.Assertion) qualification.TestCase {
		t.Helper()
		report := []byte(id + ": isolated fixture report")
		claims := qualification.Claims{
			CaseID: id, Phase: qualification.Implementation, EnvironmentID: "isolated-fixture",
			ObservedAt: now, Status: status, Owner: owner, Reason: reason, Assertions: assertions,
		}
		input := qualification.TestCase{Report: report}
		signed, err := qualification.AttestCase(profile, claims, input, producer)
		if err != nil {
			t.Fatal(err)
		}
		return qualification.TestCase{Statement: signed, Report: report}
	}
	assertions := func(ids ...string) []qualification.Assertion {
		var out []qualification.Assertion
		for _, id := range append([]string{"POSITIVE_CONTROL", "ALLOWED_CONTROL"}, ids...) {
			out = append(out, qualification.Assertion{ID: id, Finding: "MET", Observation: "synthetic measured outcome for " + id})
		}
		return out
	}
	bench := assertions("DECLARED_PROFILE_MEASURED", "FIVE_PAIRED_TRIALS", "P99_LATENCY_TARGET", "THROUGHPUT_TARGET", "SENSOR_CPU_TARGET", "SENSOR_RSS_TARGET")
	benchClaims := qualification.Claims{
		CaseID: "G5-BENCHMARK", Phase: qualification.Implementation, EnvironmentID: "isolated-fixture", ObservedAt: now, Assertions: bench,
	}
	benchmark.Statement, err = qualification.AttestCase(profile, benchClaims, benchmark, producer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := qualification.AttestCase(profile, benchClaims, qualification.TestCase{Report: benchmark.Report}, producer); err == nil {
		t.Fatal("benchmark summary admitted without original measurements")
	}
	scopeExclusion := scope.Exclusions[0]
	exclusion := record(scopeExclusion.CaseID, qualification.Excluded, scopeExclusion.Owner, scopeExclusion.Reason, nil)
	blocked := record("P0-07", qualification.Blocked, "", "test backend unavailable", nil)
	unrun := record("P0-06", qualification.NotRun, "", "replay test not scheduled", nil)
	failedAssertions := assertions("FOUR_FACTS_INDEPENDENT", "CORRELATION_AND_BOUNDARY_REQUIRED")
	failedAssertions[3].Finding = "VIOLATED"
	failed := record("P0-17", "", "", "", failedAssertions)
	all := []qualification.TestCase{benchmark, exclusion, blocked, unrun, failed}
	signed, err := qualification.SignIndex(profile, all, qa)
	if err != nil {
		t.Fatal(err)
	}
	reordered := slices.Clone(all)
	slices.Reverse(reordered)
	index, err := qualification.VerifyIndex(profile, reordered, signed)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id   string
		want qualification.Status
	}{
		{"P0-01", qualification.NotRun}, {"P0-07", qualification.Blocked}, {"P0-06", qualification.NotRun},
		{"P0-13", qualification.Excluded}, {"P0-17", qualification.Fail}, {"G5-BENCHMARK", qualification.Pass},
		{"G5-OFFLINE-DRAIN", qualification.NotRun}, {"G5-OPERATIONS", qualification.NotRun}, {"G5-CANARY", qualification.NotRun},
	} {
		i := slices.IndexFunc(index.Cases, func(c qualification.CaseResult) bool {
			return c.CaseID == row.id && c.Phase == qualification.Implementation
		})
		if i < 0 || index.Cases[i].Status != row.want {
			t.Fatalf("%s did not retain %s", row.id, row.want)
		}
		if row.want == qualification.Excluded && (index.Cases[i].Owner != scopeExclusion.Owner || index.Cases[i].Reason != scopeExclusion.Reason) {
			t.Fatal("exclusion owner or reason was lost")
		}
	}
	benchRecord, err := qualification.RunCase(benchmark, profile)
	if err != nil {
		t.Fatal(err)
	}
	pilot, err := qualification.EvaluateGate([]qualification.EvidenceRecord{benchRecord},
		qualification.GateDefinition{ID: "G5", Phase: qualification.Implementation, Profile: profile})
	if err != nil || pilot.Status != qualification.NotRun {
		t.Fatalf("throughput and latency evidence alone completed the pilot: %+v, %v", pilot, err)
	}
	claims := qualification.Claims{
		CaseID: "G5-BENCHMARK", Phase: qualification.Qualification, EnvironmentID: "declared-lab", ObservedAt: now, Assertions: bench,
	}
	if _, err := qualification.AttestCase(profile, claims, benchmark, labKey); err == nil {
		t.Fatal("offline fixture was promoted to runtime qualification")
	}
	substitution := benchmark
	changed := *benchmark.Benchmark
	substitution.Benchmark = &changed
	changed.Windows = append(append([]byte(nil), changed.Windows...), ' ')
	if _, err := qualification.RunCase(substitution, profile); err == nil {
		t.Fatal("substituted benchmark windows retained an enrolled verdict")
	}
	changed = *benchmark.Benchmark
	changed.Resources = []byte(strings.Replace(string(changed.Resources), `"steady_state_cpu_millicores":1000`, `"steady_state_cpu_millicores":1001`, 1))
	substitution.Statement, err = qualification.AttestCase(profile, benchClaims, substitution, producer)
	if err != nil {
		t.Fatal(err)
	}
	overBudget, err := qualification.RunCase(substitution, profile)
	if err != nil || overBudget.Result().Status != qualification.Fail {
		t.Fatalf("over-budget resources were not evaluated independently: %+v, %v", overBudget, err)
	}
	lastPairFailed := benchmarkFixture(t, true)
	lastPairFailed.Statement, err = qualification.AttestCase(profile, benchClaims, lastPairFailed, producer)
	if err != nil {
		t.Fatal(err)
	}
	lastPair, err := qualification.RunCase(lastPairFailed, profile)
	if err != nil || lastPair.Result().Status != qualification.Fail {
		t.Fatalf("the one failing pair was hidden by the other four: %+v, %v", lastPair, err)
	}
	scope.Expansion = &qualification.Expansion{PriorProfileDigest: index.ProfileDigest, PriorBuildDigest: index.BuildDigest}
	if _, err := qualification.Open(layout, scope, policy, func() time.Time { return now }); err == nil {
		t.Fatal("the existing build was accepted as an expansion")
	}
	lowOrder := policy
	lowOrder.QAKey = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	if _, err := qualification.Open(layout, scope, lowOrder, func() time.Time { return now }); err == nil {
		t.Fatal("low-order QA key enrolled")
	}
}

// Use the #88 window and comparison formats at both inclusive 5% thresholds.
func benchmarkFixture(t *testing.T, failLastPair bool) qualification.TestCase {
	return benchmarkFixtureAt(t, failLastPair, 0)
}

func benchmarkFixtureAt(t *testing.T, failLastPair bool, first uint64) qualification.TestCase {
	t.Helper()
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	profile := []byte(`{"fixture":"synthetic workload and exact build tuple"}`)
	profileDigest := strings.TrimPrefix(testfixture.Digest(profile), "sha256:")
	var windows []any
	for pair := 0; pair <= 5; pair++ {
		modes := []string{"baseline", "enforce"}
		if pair == 0 {
			modes = []string{"audit"}
		}
		for _, mode := range modes {
			for _, kind := range []string{"latency", "throughput"} {
				row := map[string]any{
					"profile_sha256": profileDigest, "kind": kind, "mode": mode, "pair": pair,
					"warmup_start_ns": first, "sample_start_ns": first + 60e9, "sample_end_ns": first + 360e9,
					"completed": 100_000,
				}
				if kind == "latency" {
					value := 100
					if mode == "enforce" {
						value = 105
					}
					row["offered_per_second"] = 500
					row["latency_ns_counts"] = [][2]int{{80, 98_999}, {value, 1}, {300, 1000}}
				} else {
					row["concurrency"] = 32
					if mode == "enforce" {
						row["completed"] = 95_000
						if failLastPair && pair == 5 {
							row["completed"] = 0
						}
					}
				}
				windows = append(windows, row)
				first += 360e9
			}
		}
	}
	raw := encode(windows)
	windowDigest := strings.TrimPrefix(testfixture.Digest(raw), "sha256:")
	var pairs []any
	for pair := 1; pair <= 5; pair++ {
		rate, loss, within := 316.6666666666667, 5, true
		if failLastPair && pair == 5 {
			rate, loss, within = 0, 100, false
		}
		pairs = append(pairs, map[string]any{
			"pair": pair, "baseline_p99_ns": 100, "enforce_p99_ns": 105, "baseline_ops_per_second": 333.3333333333333,
			"enforce_ops_per_second": rate, "latency_overhead_pct": 5, "throughput_loss_pct": loss, "within_limits": within,
		})
	}
	return qualification.TestCase{
		Report: encode(map[string]any{
			"profile_sha256": profileDigest, "windows_sha256": windowDigest, "pairs": pairs, "audit_p99_ns": 100,
			"audit_ops_per_second": 333.3333333333333, "all_pairs_within_limits": !failLastPair,
		}),
		Benchmark: &qualification.BenchmarkEvidence{
			Profile: profile, Windows: raw,
			Resources: encode(map[string]any{
				"profile_sha256": profileDigest, "windows_sha256": windowDigest,
				"steady_state_cpu_millicores": 1000, "peak_combined_rss_bytes": 1 << 30,
			}),
		},
	}
}

func TestQualificationRejectsNullAndWildcardScope(t *testing.T) {
	type values struct {
		Count uint64 `json:"count"`
		Flag  bool   `json:"flag"`
		Label string `json:"label"`
	}
	if _, err := qualification.Decode[values]([]byte(`{"count":0,"flag":false,"label":""}`)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"count":null,"flag":false,"label":""}`,
		`{"count":0,"flag":null,"label":""}`,
		`{"count":0,"flag":false,"label":null}`,
	} {
		if _, err := qualification.Decode[values]([]byte(invalid)); err == nil {
			t.Errorf("decoded null as a scalar in %s", invalid)
		}
	}
	layout, scope, policy, now, _, _ := fixture(t)
	scope.Kind = qualification.LabCandidate
	for _, edit := range []func(*qualification.Scope){
		func(s *qualification.Scope) { s.Build.KernelRelease = "6.12.*" },
		func(s *qualification.Scope) { s.Build.RuntimeBuild = "fixture-runtime?" },
		func(s *qualification.Scope) { s.Dimensions.KubernetesVersion = "1.31.*" },
		func(s *qualification.Scope) { s.Dimensions.ApplicationBuildID = "app-?" },
	} {
		invalid := scope
		edit(&invalid)
		if _, err := qualification.Open(layout, invalid, policy, func() time.Time { return now }); err == nil {
			t.Error("accepted a wildcard in the exact lab tuple")
		}
	}
}

func TestBenchmarkParityWithPythonComparator(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for parity with the repository comparator")
	}
	layout, scope, policy, now, producer, _ := fixture(t)
	claims := qualification.Claims{
		CaseID: "G5-BENCHMARK", Phase: qualification.Implementation, EnvironmentID: "isolated-fixture", ObservedAt: now,
	}
	for _, id := range []string{"POSITIVE_CONTROL", "ALLOWED_CONTROL", "DECLARED_PROFILE_MEASURED", "FIVE_PAIRED_TRIALS",
		"P99_LATENCY_TARGET", "THROUGHPUT_TARGET", "SENSOR_CPU_TARGET", "SENSOR_RSS_TARGET"} {
		claims.Assertions = append(claims.Assertions, qualification.Assertion{ID: id, Finding: "MET", Observation: "original comparator parity fixture"})
	}
	for _, row := range []struct {
		name  string
		start uint64
		edit  string
		valid bool
	}{
		{"beyond 104 days", 1 << 54, "", true},
		{"maximum uint64 timestamp", math.MaxUint64 - 22*360e9, "", true},
		{"false warmup", 0, "false", false},
		{"empty histogram", 0, "[]", false},
		{"uint64 overflow", 0, "18446744073709551616", false},
		{"duplicate ignored metadata", 0, "duplicate", false},
		{"precise histograms and ignored metadata", 0, "large", true},
		{"legacy incidental run metadata", 0, "legacy incidental", true},
		{"legacy zero failure counters", 0, "legacy zero counters", true},
		{"legacy failed sample", 0, "legacy nonzero count", false},
		{"legacy failed warmup", 0, "legacy nonzero warmup", false},
		{"legacy malformed failure counter", 0, "legacy malformed count", false},
		{"legacy null failure counter", 0, "legacy null count", false},
		{"native capture arrays", 0, "native arrays", true},
		{"pinned workload offered load drift", 0, "native rate drift", false},
		{"pinned workload concurrency drift", 0, "native concurrency drift", false},
		{"native profile requires workload", 0, "native missing workload", false},
		{"native workload requires an integer rate", 0, "native malformed workload", false},
		{"native exact schedule with elapsed drain", 0, "native schedule limit", true},
		{"native schedule overflow with elapsed drain", 0, "native schedule overflow", false},
		{"native schedule underflow with elapsed drain", 0, "native schedule underflow", false},
		{"native compact schedule overflow", 0, "native compact schedule overflow", false},
		{"native throughput above latency schedule limit", 0, "native valid throughput", true},
		{"native compact capture", 0, "native compact", true},
		{"native incomplete capture", 0, "native incomplete", false},
		{"native failed sample", 0, "native failure", false},
		{"native failed warmup", 0, "native warmup failure", false},
		{"native mixed format", 0, "native mixed", false},
		{"native profile with all capture metadata removed", 0, "native stripped", false},
		{"native missing field", 0, "native missing", false},
		{"native missing failure counter", 0, "native missing count", false},
		{"native boolean failure count", 0, "native malformed", false},
		{"native numeric completion flag", 0, "native numeric flag", false},
		{"native null slot", 0, "native null slot", false},
		{"native malformed run ID", 0, "native malformed run", false},
		{"native malformed boot ID", 0, "native malformed boot", false},
		{"native changed run", 0, "native run", false},
		{"native changed boot", 0, "native boot", false},
		{"native wrong window position", 0, "native position", false},
		{"native wrong slot kind", 0, "native slot", false},
		{"native malformed source digest", 0, "native digest", false},
		{"native no completions", 0, "native empty", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := benchmarkFixtureAt(t, false, row.start)
			captureEdit := strings.HasPrefix(row.edit, "native ") || strings.HasPrefix(row.edit, "legacy ")
			if captureEdit {
				editBenchmarkCapture(t, &input, row.edit)
			} else if row.edit == "large" {
				var rows []map[string]any
				if err := json.Unmarshal(input.Benchmark.Windows, &rows); err != nil {
					t.Fatal(err)
				}
				for _, w := range rows {
					w["runner_metadata"] = map[string]any{"labels": []string{"fixture", "precise-clock"}, "note": nil}
					if w["kind"] == "latency" {
						bins := make([][2]int, 10_000)
						for i := range bins {
							bins[i] = [2]int{1_000_000 + i*1_000, 10}
						}
						w["latency_ns_counts"], w["concurrency"] = bins, map[string]any{"ignored": true}
					} else {
						w["offered_per_second"], w["latency_ns_counts"] = false, "ignored by the throughput comparison"
					}
				}
				var err error
				input.Benchmark.Windows, err = json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
				if len(input.Benchmark.Windows) <= 1<<20 {
					t.Fatal("expected realistic measurement windows above 1 MiB")
				}
				t.Logf("original windows file: %d bytes", len(input.Benchmark.Windows))
			} else if row.edit == "duplicate" {
				input.Benchmark.Windows = []byte(strings.Replace(string(input.Benchmark.Windows), "[{", `[{"extra":1,"extra":2,`, 1))
			} else if row.edit == "[]" {
				input.Benchmark.Windows = []byte(strings.Replace(string(input.Benchmark.Windows), "[[80,98999],[100,1],[300,1000]]", row.edit, 1))
			} else if row.edit != "" {
				input.Benchmark.Windows = []byte(strings.Replace(string(input.Benchmark.Windows), `"warmup_start_ns":0`, `"warmup_start_ns":`+row.edit, 1))
			}
			dir := t.TempDir()
			profilePath, windowsPath := filepath.Join(dir, "profile.json"), filepath.Join(dir, "windows.json")
			testfixture.WriteFile(t, profilePath, input.Benchmark.Profile)
			testfixture.WriteFile(t, windowsPath, input.Benchmark.Windows)
			command := exec.CommandContext(t.Context(), python, "../../scripts/compare_benchmark.py", profilePath, windowsPath)
			raw, pyErr := command.Output()
			if pyErr != nil && captureEdit {
				if len(raw) != 0 || !strings.Contains(pyErr.Error(), "exit status 2") {
					t.Fatalf("invalid capture should exit 2 without a comparison: %q, %v", raw, pyErr)
				}
			}
			if (pyErr == nil) != row.valid {
				t.Errorf("repository comparator validity = %v; want %t", pyErr, row.valid)
			}
			if row.valid {
				input.Report = raw
			}
			if row.edit == "large" {
				var resources map[string]any
				if err := json.Unmarshal(input.Benchmark.Resources, &resources); err != nil {
					t.Fatal(err)
				}
				resources["windows_sha256"] = strings.TrimPrefix(testfixture.Digest(input.Benchmark.Windows), "sha256:")
				updated, err := json.Marshal(resources)
				if err != nil {
					t.Fatal(err)
				}
				testfixture.WriteFile(t, filepath.Join(dir, "resources.json"), updated)
				input.Benchmark, err = qualification.ReadBenchmark(dir, "")
				if err != nil {
					t.Fatal(err)
				}
			}
			pinned := scope
			pinned.BenchmarkProfileDigest = testfixture.Digest(input.Benchmark.Profile)
			profile, err := qualification.Open(layout, pinned, policy, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			signed, err := qualification.AttestCase(profile, claims, input, producer)
			if (err == nil) != row.valid {
				t.Fatalf("Go comparator validity = %v; want %t", err, row.valid)
			}
			if captureEdit && !row.valid && !strings.Contains(err.Error(), "benchmark capture") {
				t.Fatalf("expected a capture metadata rejection, got %v", err)
			}
			if row.valid {
				input.Statement = signed
				got, err := qualification.RunCase(input, profile)
				if err != nil || got.Result().Status != qualification.Pass {
					t.Fatalf("valid comparison did not survive signed import: %+v, %v", got, err)
				}
			}
		})
	}
}

// Keep comparison and resource digests current so the importer must evaluate
// the capture metadata itself when the performance numbers still agree.
func editBenchmarkCapture(t *testing.T, input *qualification.TestCase, edit string) {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal(input.Benchmark.Windows, &rows); err != nil {
		t.Fatal(err)
	}
	originalProfile := input.Benchmark.Profile
	input.Benchmark.Profile = []byte(`{"hardware":"synthetic fixture","workload":{"url":"http://127.0.0.1:8080/fixture","body_sha256":"2689367b205c16ce32ed4200942b8b8b1e262dfc70d9bc9fbc77c49699a4f1df","offered_per_second":500,"concurrency":32,"timeout_ms":1000}}`)
	if strings.HasPrefix(edit, "legacy ") {
		input.Benchmark.Profile = []byte(`{"workload":{"description":"historical capture from another runner","offered_per_second":500,"concurrency":32}}`)
	}
	switch edit {
	case "native missing workload":
		input.Benchmark.Profile = originalProfile
	case "native malformed workload":
		input.Benchmark.Profile = []byte(strings.Replace(string(input.Benchmark.Profile), "500,", "500.0,", 1))
	}
	oldProfile := strings.TrimPrefix(testfixture.Digest(originalProfile), "sha256:")
	profile := strings.TrimPrefix(testfixture.Digest(input.Benchmark.Profile), "sha256:")
	for i, w := range rows {
		w["profile_sha256"] = profile
		if strings.HasPrefix(edit, "legacy ") {
			w["run_id"], w["window"], w["runner_boot_id"] = "legacy-run", fmt.Sprint(i), "opaque-runner"
			continue
		}
		w["run_id"], w["runner_boot_id"], w["window"] = "run-2026", "01234567-89ab-4cde-8fed-0123456789ab", i+1
		w["plan_sha256"] = strings.TrimPrefix(testfixture.Digest(fmt.Appendf(nil, "plan %d", i)), "sha256:")
		w["requests_sha256"] = strings.TrimPrefix(testfixture.Digest(fmt.Appendf(nil, "requests %d", i)), "sha256:")
		w["capture_complete"], w["failed"], w["warmup_failed"] = true, 0, 0
		if w["kind"] == "latency" {
			p99 := 100
			if w["mode"] == "enforce" {
				p99 = 105
			}
			w["completed"], w["latency_ns_counts"] = 150_000, [][2]int{{80, 98_999}, {p99, 50_001}, {300, 1000}}
		}
	}
	last := rows[len(rows)-1]
	switch edit {
	case "native rate drift", "native concurrency drift":
		for _, w := range rows {
			if edit == "native rate drift" && w["kind"] == "latency" {
				w["offered_per_second"] = 501
			}
			if edit == "native concurrency drift" && w["kind"] == "throughput" {
				w["concurrency"] = 33
			}
		}
	case "native schedule limit", "native schedule underflow", "native schedule overflow", "native compact schedule overflow":
		// 500/s for 300 scheduled seconds, even if the measured interval includes drain.
		for i, w := range rows {
			if i != 0 {
				w["warmup_start_ns"] = w["warmup_start_ns"].(float64) + 1e9
				w["sample_start_ns"] = w["sample_start_ns"].(float64) + 1e9
			}
			w["sample_end_ns"] = w["sample_end_ns"].(float64) + 1e9
		}
		count := 150_000
		switch edit {
		case "native schedule underflow":
			count--
		case "native schedule overflow", "native compact schedule overflow":
			count++
		}
		rows[0]["completed"] = count
		rows[0]["latency_ns_counts"] = [][2]int{{80, 98_999}, {100, count - 99_999}, {300, 1000}}
		if edit == "native compact schedule overflow" {
			delete(rows[0], "latency_ns_counts")
			rows[0]["latency_ns_counts_uvarint_v1"] = "ULeFBhTShgPIAegH"
		}
	case "native valid throughput":
		rows[1]["completed"] = 200_000
	case "legacy incidental":
		rows[0]["run_id"] = "another legacy label"
	case "legacy zero counters":
		rows[0]["failed"], rows[1]["warmup_failed"] = 0, 0
		last["failed"], last["warmup_failed"] = 0, 0
	case "legacy nonzero count":
		last["failed"] = 1
	case "legacy nonzero warmup":
		last["warmup_failed"] = 1
	case "legacy malformed count":
		last["failed"] = false
	case "legacy null count":
		last["warmup_failed"] = nil
	case "native compact":
		for _, row := range rows {
			if row["kind"] != "latency" {
				continue
			}
			// 80 ns x 98,999, 100 or 105 ns x 50,001, 300 ns x 1,000.
			wire := "ULeFBhTRhgPIAegH"
			if row["mode"] == "enforce" {
				wire = "ULeFBhnRhgPDAegH"
			}
			delete(row, "latency_ns_counts")
			row["latency_ns_counts_uvarint_v1"] = wire
		}
	case "native incomplete":
		last["capture_complete"] = false
	case "native failure":
		last["failed"] = 1
	case "native warmup failure":
		last["warmup_failed"] = 1
	case "native mixed", "native stripped":
		stripped := rows
		if edit == "native mixed" {
			stripped = rows[len(rows)-1:]
		}
		for _, row := range stripped {
			for _, field := range []string{"run_id", "runner_boot_id", "window", "plan_sha256", "requests_sha256", "capture_complete"} {
				delete(row, field)
			}
			if edit == "native stripped" {
				delete(row, "failed")
				delete(row, "warmup_failed")
			}
		}
	case "native missing":
		delete(last, "requests_sha256")
	case "native missing count":
		delete(last, "warmup_failed")
	case "native malformed":
		last["failed"] = false
	case "native numeric flag":
		last["capture_complete"] = 1
	case "native null slot":
		last["window"] = nil
	case "native malformed run":
		last["run_id"] = "run/escape"
	case "native malformed boot":
		last["runner_boot_id"] = "not-a-linux-boot-id"
	case "native run":
		last["run_id"] = "another-run"
	case "native boot":
		last["runner_boot_id"] = "01234567-89ab-4cde-8fed-0123456789ac"
	case "native position":
		last["window"] = 21
	case "native slot":
		rows[0], rows[1] = rows[1], rows[0]
		for i := range 2 {
			rows[i]["window"] = i + 1
			rows[i]["warmup_start_ns"] = float64(i) * 360e9
			rows[i]["sample_start_ns"] = float64(i)*360e9 + 60e9
			rows[i]["sample_end_ns"] = float64(i+1) * 360e9
		}
	case "native digest":
		last["plan_sha256"] = strings.Repeat("A", 64)
	case "native empty":
		last["completed"] = 0
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.TrimPrefix(testfixture.Digest(input.Benchmark.Windows), "sha256:")
	fresh := strings.TrimPrefix(testfixture.Digest(raw), "sha256:")
	input.Benchmark.Windows = raw
	input.Benchmark.Resources = []byte(strings.ReplaceAll(strings.ReplaceAll(string(input.Benchmark.Resources), old, fresh), oldProfile, profile))
	input.Report = []byte(strings.ReplaceAll(strings.ReplaceAll(string(input.Report), old, fresh), oldProfile, profile))
}

func TestQualificationResamplesClockAtTrustBoundaries(t *testing.T) {
	layout, scope, policy, now, producer, qa := fixture(t)
	fixed := func() time.Time { return now }
	active, err := qualification.Open(layout, scope, policy, fixed)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := qualification.SignIndex(active, nil, qa)
	if err != nil {
		t.Fatal(err)
	}
	claims := qualification.Claims{
		CaseID: "G0-CONTRACTS", Phase: qualification.Implementation, EnvironmentID: "isolated-fixture",
		ObservedAt: now, Status: qualification.Blocked, Reason: "the fixture did not run",
	}
	input := qualification.TestCase{Report: []byte("blocker report")}
	input.Statement, err = qualification.AttestCase(active, claims, input, producer)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name        string
		changeAfter int
		changed     time.Time
		want        string
		run         func(qualification.QualificationProfile) error
	}{
		{"expiry during OCI read", 1, policy.NotAfter, "enrollment expired", nil},
		{"rollback during OCI read", 1, now.Add(-time.Second), "moved backward", nil},
		{"expiry before attestation", 3, policy.NotAfter, "enrollment expired", func(p qualification.QualificationProfile) error {
			_, err := qualification.AttestCase(p, claims, input, producer)
			return err
		}},
		{"expiry before signing index", 3, policy.NotAfter, "enrollment expired", func(p qualification.QualificationProfile) error {
			_, err := qualification.SignIndex(p, nil, qa)
			return err
		}},
		{"rollback before returning index", 3, now.Add(-time.Second), "moved backward", func(p qualification.QualificationProfile) error {
			_, err := qualification.VerifyIndex(p, nil, signed)
			return err
		}},
		{"clock lost before returning case", 3, time.Time{}, "clock unavailable", func(p qualification.QualificationProfile) error {
			_, err := qualification.RunCase(input, p)
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			samples := 0
			clock := func() time.Time {
				samples++
				if samples == row.changeAfter+1 {
					return row.changed
				}
				return now
			}
			profile, err := qualification.Open(layout, scope, policy, clock)
			if row.run != nil {
				if err != nil {
					t.Fatal(err)
				}
				err = row.run(profile)
			}
			if err == nil || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("trust boundary returned %v; want %q", err, row.want)
			}
			if row.run != nil {
				if _, err := qualification.VerifyIndex(profile, nil, signed); err == nil {
					t.Fatal("a later clock sample revived the retired profile")
				}
			}
		})
	}
}
