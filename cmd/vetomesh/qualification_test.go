package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/qualification"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestQualificationCLIAuthenticatesExample(t *testing.T) {
	setup := testfixture.NewAudit(t, nil)
	dir, evidence := t.TempDir(), t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	scope := qualification.Scope{
		Version: qualification.Version, ProfileID: "cli-fixture", Kind: qualification.OfflineFixture,
		Repository: setup.Layout.Ref.Repository, ReleaseDigest: setup.Layout.Ref.Digest,
		ScenarioID: "design-only-file-observation", VariantID: "safe-fixture",
		Revision: strings.Repeat("a", 40), FixtureDigest: testfixture.Digest([]byte("inert fixture")),
		Effect: domain.Observe, AdaptationScope: domain.NodeRuntime,
		Build: setup.Build, Dimensions: setup.Dimensions,
	}
	source, qa := testfixture.NewKey(t), testfixture.NewKey(t)
	pub := func(k ed25519.PrivateKey) string {
		return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	pins := qualification.Policy{
		Version: qualification.Version, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), QAKey: pub(qa),
		Sources: []qualification.SourcePin{{Phase: qualification.Implementation, Key: pub(source), EnvironmentID: "fixture-runner"}},
	}
	claims := qualification.Claims{
		CaseID: "G0-CONTRACTS", Phase: qualification.Implementation, EnvironmentID: "fixture-runner", ObservedAt: now,
		Status: qualification.Blocked, Reason: "fixture intentionally leaves contract execution blocked",
	}
	writeJSON := func(name string, value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		testfixture.WriteFile(t, path, data)
		return path
	}
	sourceSeed, qaSeed := filepath.Join(dir, "source.seed"), filepath.Join(dir, "qa.seed")
	testfixture.WriteFile(t, sourceSeed, source.Seed())
	testfixture.WriteFile(t, qaSeed, qa.Seed())
	scopeFile, pinsFile, claimsFile := writeJSON("scope.json", scope), writeJSON("pins.json", pins), writeJSON("claims.json", claims)
	base := []string{"--layout", setup.Layout.Ref.Layout, "--scope", scopeFile, "--pins", pinsFile}
	call := func(code int, command string, flags ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		args := append(append([]string{"qualification", command}, base...), flags...)
		if got := run(args, &out); got != code {
			t.Fatalf("%s exit = %d, want %d: %s", command, got, code, out.String())
		}
		return out.Bytes()
	}
	caseReport := filepath.Join(evidence, "G0-CONTRACTS.IMPLEMENTATION.report")
	testfixture.WriteFile(t, caseReport, []byte("The example did not execute a real qualification check."))
	caseFile := filepath.Join(evidence, "G0-CONTRACTS.IMPLEMENTATION.dsse.json")
	testfixture.WriteFile(t, caseFile, call(0, "attest-case", "--claims", claimsFile, "--report", caseReport, "--seed", sourceSeed))
	if data := call(0, "run-case", "--case", caseFile, "--report", caseReport); !bytes.Contains(data, []byte(`"status":"BLOCKED"`)) {
		t.Fatalf("case import failed to preserve blocked status: %s", data)
	}
	indexPath := filepath.Join(dir, "index.dsse.json")
	testfixture.WriteFile(t, indexPath, call(0, "sign-index", "--evidence-dir", evidence, "--seed", qaSeed))
	data := call(0, "verify-index", "--evidence-dir", evidence, "--index", indexPath)
	var report struct {
		Verified bool
		qualification.Index
	}
	if err := json.Unmarshal(data, &report); err != nil || !report.Verified || report.ActivationAuthorized ||
		report.Scope.ReleaseDigest != scope.ReleaseDigest || len(report.Gates) != 21 {
		t.Fatalf("invalid independent verification report: %s", data)
	}
	testfixture.WriteFile(t, caseReport, []byte("changed qualification result"))
	if data := call(1, "verify-index", "--evidence-dir", evidence, "--index", indexPath); !bytes.Contains(data, []byte("SHA-256 mismatch")) {
		t.Fatalf("verify failed for the wrong reason: %s", data)
	}
	if err := os.Rename(caseFile, filepath.Join(evidence, "G0-CONTRACTS.INTEGRATION.dsse.json")); err != nil {
		t.Fatal(err)
	}
	if data := call(1, "verify-index", "--evidence-dir", evidence, "--index", indexPath); !bytes.Contains(data, []byte("pair is incomplete")) {
		t.Fatalf("verify failed for the wrong reason after replacing the case path: %s", data)
	}
	if err := os.Rename(caseReport, filepath.Join(evidence, "G0-CONTRACTS.INTEGRATION.report")); err != nil {
		t.Fatal(err)
	}
	if data := call(1, "verify-index", "--evidence-dir", evidence, "--index", indexPath); !bytes.Contains(data, []byte("does not match the evidence file name")) {
		t.Fatalf("verify failed for the wrong reason after replacing the case slot: %s", data)
	}
	claims.CaseID = "G5-OPERATIONS"
	claims.Status, claims.Reason = "", ""
	for _, id := range []string{"POSITIVE_CONTROL", "ALLOWED_CONTROL", "DRIFT_TARGET", "ACTIVATION_TARGET", "RECOVERY_TARGET", "SEVEN_DAY_TARGET_MINUTES", "DURABLE_DELIVERY_TARGET"} {
		claims.Assertions = append(claims.Assertions, qualification.Assertion{ID: id, Finding: "MET", Observation: "original pilot report"})
	}
	writeJSON("claims.json", claims)
	pilotReport := filepath.Join(dir, "pilot.report")
	testfixture.WriteFile(t, pilotReport, []byte(`{"rosterDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","intervalsDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","effect":"DENY_OPERATION","startUnixSeconds":0,"endUnixSeconds":604800,"observedUntil":604800,"expectedTargetMinutes":10080,"currentTargetMinutes":10069,"failedTargetMinutes":0,"unknownTargetMinutes":0,"missingTargetMinutes":11,"thresholdMet":false}`))
	call(1, "attest-case", "--claims", claimsFile, "--report", pilotReport, "--seed", sourceSeed)
}
