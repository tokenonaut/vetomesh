package conformance_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

// A change before signing tests the signed assertion itself. A change after
// signing tests the integrity of already issued evidence or content.
type trustCase struct {
	name       string
	code       domain.ErrorCode
	beforeSign func(*trustFixture)
	afterSign  func(*testing.T, *trustFixture, *trust.TrustSnapshot)
}

func publisherCases() []trustCase {
	return []trustCase{
		{name: "missing publisher signature", code: domain.CodeValidationRequired, afterSign: func(_ *testing.T, _ *trustFixture, s *trust.TrustSnapshot) { s.Publisher = nil }},
		{name: "publisher claims a different issuer", code: domain.CodeIntegrityFailed, beforeSign: func(f *trustFixture) { object(f.Publication["optional"])["issuer"] = "https://other.example" }},
		{name: "publisher claims a different identity", code: domain.CodeIntegrityFailed, beforeSign: func(f *trustFixture) { object(f.Publication["optional"])["identity"] = "other.publisher.example" }},
		{name: "untrusted publisher signs expected claims", code: domain.CodePermissionDenied, afterSign: func(t *testing.T, f *trustFixture, s *trust.TrustSnapshot) {
			f.PublisherKey = testfixture.NewKey(t)
			s.Publisher = f.snapshot(t).Publisher
		}},
		{name: "wrapper revoked by local policy", code: domain.CodePermissionDenied, beforeSign: func(f *trustFixture) {
			f.Policy["revokedDigests"] = []string{f.ref.Digest}
		}},
		{name: "expired offline revocation snapshot", code: domain.CodeExpired, beforeSign: func(f *trustFixture) {
			f.Policy["revocationNextUpdate"] = f.now.Format(time.RFC3339)
		}},
		{name: "signed publication from a different repository", code: domain.CodeIntegrityFailed, beforeSign: func(f *trustFixture) {
			setPath(f.Publication, []string{"critical", "identity", "docker-reference"}, "registry.example/other/scenarios")
		}},
		{name: "publisher payload changed after signing", code: domain.CodeIntegrityFailed, afterSign: changePublisherPayload},
		{name: "same-size layer changed after signing", code: domain.CodeIntegrityFailed, afterSign: func(t *testing.T, f *trustFixture, _ *trust.TrustSnapshot) {
			raw, err := os.ReadFile(f.layerPath)
			if err != nil {
				t.Fatal(err)
			}
			raw[0] ^= 1
			testfixture.WriteFile(t, f.layerPath, raw)
		}},
	}
}

func changePublisherPayload(t *testing.T, f *trustFixture, s *trust.TrustSnapshot) {
	t.Helper()
	// Whitespace preserves the decoded claims and changes the authenticated bytes.
	var envelope map[string]any
	if err := json.Unmarshal(s.Publisher, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["payload"] = base64.StdEncoding.EncodeToString(append(manifestJSON(t, f.Publication), '\n'))
	s.Publisher = manifestJSON(t, envelope)
}

func validatorCases() []trustCase {
	return []trustCase{
		{name: "correct wrapper digest"},
		{name: "revoked additional report in the same passed record", code: domain.CodePermissionDenied, beforeSign: func(f *trustFixture) {
			f.Policy["revokedDigests"] = []string{testfixture.Digest([]byte(additionalReport))}
		}},
		{name: "revoked declared report outside the passed record", code: domain.CodePermissionDenied, beforeSign: func(f *trustFixture) {
			f.Policy["revokedDigests"] = []string{testfixture.Digest([]byte(unreferencedReport))}
		}},
		{name: "validator signed a report outside the passed record", code: domain.CodeValidationFailed, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["evidenceDigest"] = testfixture.Digest([]byte(unreferencedReport))
		}},
		{name: "missing external attestation", code: domain.CodeValidationRequired, afterSign: func(_ *testing.T, _ *trustFixture, s *trust.TrustSnapshot) { s.Attestation = nil }},
		{name: "validator signed Scenario config digest", code: domain.CodeIntegrityFailed, beforeSign: func(f *trustFixture) {
			subject := object(array(f.Statement["subject"])[0])
			object(subject["digest"])["sha256"] = strings.TrimPrefix(f.configDigest, "sha256:")
		}},
		{name: "validator signed a digest outside the report list", code: domain.CodeValidationFailed, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["evidenceDigest"] = qaOtherDigest
		}},
		{name: "validator signature does not authenticate the statement", code: domain.CodeIntegrityFailed, afterSign: func(t *testing.T, f *trustFixture, s *trust.TrustSnapshot) {
			var envelope map[string]any
			if err := json.Unmarshal(s.Attestation, &envelope); err != nil {
				t.Fatal(err)
			}
			// A raw Ed25519 signature on the statement omits the DSSE payload type and PAE.
			sig := ed25519.Sign(f.ValidatorKey, manifestJSON(t, f.Statement))
			object(array(envelope["signatures"])[0])["sig"] = base64.StdEncoding.EncodeToString(sig)
			s.Attestation = manifestJSON(t, envelope)
		}},
		{name: "untrusted validator signs expected claims", code: domain.CodePermissionDenied, afterSign: func(t *testing.T, f *trustFixture, s *trust.TrustSnapshot) {
			f.ValidatorKey = testfixture.NewKey(t)
			s.Attestation = f.snapshot(t).Attestation
		}},
		{name: "expired external attestation", code: domain.CodeExpired, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["notAfter"] = f.now.Format(time.RFC3339)
		}},
		{name: "unvalidated external report", code: domain.CodeValidationFailed, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["localValidation"] = "UNTESTED"
		}},
		{name: "unknown applicability", code: domain.CodeValidationFailed, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["affectedness"] = "UNKNOWN"
		}},
		{name: "design-only external report", code: domain.CodeValidationFailed, beforeSign: func(f *trustFixture) {
			object(f.Statement["predicate"])["evidenceMaturity"] = "DESIGN_ONLY"
		}},
	}
}

func (c trustCase) prepare(t *testing.T, f *trustFixture) trust.TrustSnapshot {
	t.Helper()
	if c.beforeSign != nil {
		c.beforeSign(f)
	}
	snapshot := f.snapshot(t)
	if c.afterSign != nil {
		c.afterSign(t, f, &snapshot)
	}
	return snapshot
}

func checkGoVerification(t *testing.T, f *trustFixture, snapshot trust.TrustSnapshot, want domain.ErrorCode) {
	t.Helper()
	receipt, err := trust.VerifyBundle(f.ref, snapshot)
	if want != "" {
		var rejection *domain.Error
		if !errors.As(err, &rejection) || rejection.Code != want || rejection.Message == "" {
			t.Fatalf("expected %s rejection, got %v", want, err)
		}
		if receipt.Reference() != nil {
			t.Fatal("rejection returned a verified reference")
		}
		for _, report := range []string{additionalReport, unreferencedReport} {
			if _, ok := receipt.Layer(testfixture.Digest([]byte(report))); ok {
				t.Fatal("rejection exposed a report layer")
			}
		}
		return
	}
	if err != nil {
		t.Fatalf("signed ENFORCE fixture rejected: %v", err)
	}
	if got := receipt.Reference().GetDigest(); got != f.ref.Digest {
		t.Errorf("verified %q, expected wrapper %q", got, f.ref.Digest)
	}
	if len(receipt.AllowedIdentities()) != 0 {
		t.Fatal("bundle verification granted runtime plugin authority")
	}
	for _, report := range []string{additionalReport, unreferencedReport} {
		if layer, ok := receipt.Layer(testfixture.Digest([]byte(report))); !ok || string(layer) != report {
			t.Fatal("verified receipt did not retain a declared report")
		}
	}
	evidence := receipt.Evidence()
	if evidence.EvidenceDigest != object(f.Statement["predicate"])["evidenceDigest"] {
		t.Errorf("missing or incorrect validation report digest %q", evidence.EvidenceDigest)
	}
	if !evidence.RevocationCheckedAt.Equal(f.now.Add(-30*time.Minute)) || !evidence.RevocationNextUpdate.Equal(f.now.Add(30*time.Minute)) {
		t.Errorf("receipt does not identify the offline revocation window: %v to %v", evidence.RevocationCheckedAt, evidence.RevocationNextUpdate)
	}
	if evidence.Publisher.Identity != "vetomesh.specification.example" || evidence.Validator.Identity != "synthetic.validator.example" {
		t.Errorf("unexpected verified identities: publisher %q, validator %q", evidence.Publisher.Identity, evidence.Validator.Identity)
	}
	if got := receipt.ValidUntil(); !got.Equal(f.now.Add(20 * time.Minute)) {
		t.Errorf("receipt expires at %v, expected attestation expiry %v", got, f.now.Add(20*time.Minute))
	}
	original, err := os.ReadFile(f.layerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.layerPath); err != nil {
		t.Fatal(err)
	}
	layerDigest := testfixture.Digest(original)
	verifiedLayer, ok := receipt.Layer(layerDigest)
	if !ok || !bytes.Equal(verifiedLayer, original) {
		t.Fatal("receipt did not retain verified layer bytes after source removal")
	}
	verifiedLayer[0] ^= 1
	if fresh, ok := receipt.Layer(layerDigest); !ok || !bytes.Equal(fresh, original) {
		t.Fatal("caller changed a verified layer in the receipt")
	}
	if _, ok := receipt.Layer(qaOtherDigest); ok {
		t.Fatal("receipt returned an undeclared layer")
	}

}

func TestRejectUntrustedBundle(t *testing.T) {
	for _, tc := range publisherCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrustFixture(t, time.Hour)
			checkGoVerification(t, f, tc.prepare(t, f), tc.code)
		})
	}
}

func TestExternalAttestationBindsFinalDigest(t *testing.T) {
	for _, tc := range validatorCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrustFixture(t, time.Hour)
			checkGoVerification(t, f, tc.prepare(t, f), tc.code)
		})
	}
}

func TestTrustChecksClockBeforeIssuingReceipt(t *testing.T) {
	for _, tc := range []struct {
		name string
		step time.Duration
		code domain.ErrorCode
	}{
		{"jump to attestation expiry", 20 * time.Minute, domain.CodeExpired},
		{"clock moved backwards", -time.Second, domain.CodeClockUntrusted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrustFixture(t, time.Hour)
			snapshot := f.snapshot(t)
			instant := f.now
			snapshot.Now = func() time.Time {
				at := instant
				instant = instant.Add(tc.step)
				return at
			}
			checkGoVerification(t, f, snapshot, tc.code)
		})
	}
}

func TestTrustRejectsFutureScenario(t *testing.T) {
	f := trustFixtureWithWindow(t, trustRepo, 10*time.Minute, time.Hour)
	checkGoVerification(t, f, f.snapshot(t), domain.CodePreconditionFailed)
}

func TestTrustRejectsExpiredScenario(t *testing.T) {
	f := newTrustFixture(t, -time.Minute)
	checkGoVerification(t, f, f.snapshot(t), domain.CodeExpired)
}

// Snapshot the complete local input tree and working directory so the CLI test
// can observe created, deleted, and modified files, including any local Stage output.
func treeContents(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			tree[path] = "dir"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tree[path] = testfixture.Digest(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestVerifyCLI(t *testing.T) {
	cli := filepath.Join(t.TempDir(), "vetomesh")
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(goTool, "build", "-o", cli, "../../cmd/vetomesh")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}

	for _, tc := range append(publisherCases(), validatorCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrustFixture(t, time.Hour)
			s := tc.prepare(t, f)
			wantExit := 0
			if tc.code != "" {
				wantExit = 1
			}
			checkTrustCLI(t, cli, f, s, wantExit, tc.code, "--layout", ".")
		})
	}
	t.Run("oversized policy file", func(t *testing.T) {
		f := newTrustFixture(t, time.Hour)
		s := f.snapshot(t)
		s.Policy = bytes.Repeat([]byte(" "), (64<<10)+1)
		checkTrustCLI(t, cli, f, s, 2, domain.CodeInvalidArgument, "--layout", ".")
	})
	t.Run("scenario window opens later", func(t *testing.T) {
		f := trustFixtureWithWindow(t, trustRepo, 10*time.Minute, time.Hour)
		checkTrustCLI(t, cli, f, f.snapshot(t), 1, domain.CodePreconditionFailed, "--layout", ".")
	})
	t.Run("ambiguous layout and registry", func(t *testing.T) {
		f := newTrustFixture(t, time.Hour)
		checkTrustCLI(t, cli, f, f.snapshot(t), 2, domain.CodeInvalidArgument, "--layout", ".", "--registry")
	})
	t.Run("registry rejects invalid signature before fetch", func(t *testing.T) {
		f := newTrustFixture(t, time.Hour)
		s := f.snapshot(t)
		changePublisherPayload(t, f, &s)
		var attempts atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		}))
		t.Cleanup(proxy.Close)
		setChildProxy(t, proxy.URL)
		checkTrustCLI(t, cli, f, s, 1, domain.CodeIntegrityFailed, "--registry")
		if attempts.Load() != 0 {
			t.Fatal("invalid publisher signature triggered a registry connection")
		}
	})
	t.Run("signed release from HTTPS registry", func(t *testing.T) {
		checkRegistryCLI(t, cli)
	})
}

func checkTrustCLI(t *testing.T, cli string, f *trustFixture, s trust.TrustSnapshot, wantExit int, code domain.ErrorCode, source ...string) {
	t.Helper()
	// Run from an isolated directory containing the local inputs.
	for name, data := range map[string][]byte{"policy.json": s.Policy, "publisher.json": s.Publisher, "attestation.json": s.Attestation} {
		testfixture.WriteFile(t, filepath.Join(f.ref.Layout, name), data)
	}
	args := append([]string{"verify"}, source...)
	args = append(args, "--repository", f.ref.Repository, "--digest", f.ref.Digest,
		"--policy", "policy.json", "--publisher", "publisher.json", "--attestation", "attestation.json")
	cmd := exec.Command(cli, args...)
	cmd.Dir = f.ref.Layout
	before := treeContents(t, cmd.Dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != wantExit {
		t.Fatalf("expected exit %d, got %v\n%s\n%s", wantExit, err, stdout.Bytes(), stderr.Bytes())
	}
	var got struct {
		Verified             *bool  `json:"verified"`
		ActivationAuthorized *bool  `json:"activationAuthorized"`
		Code                 string `json:"code"`
		Message              string `json:"message"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid CLI output: %v\n%s", err, stdout.Bytes())
	}
	if got.Verified == nil || *got.Verified != (code == "") || got.ActivationAuthorized == nil || *got.ActivationAuthorized {
		t.Errorf("invalid verification or activation result: %s", stdout.Bytes())
	}
	if got.Code != string(code) || code != "" && got.Message == "" {
		t.Errorf("expected %q, got %s", code, stdout.Bytes())
	}
	if !maps.Equal(before, treeContents(t, cmd.Dir)) {
		t.Fatal("verify changed the input layout or the working directory")
	}
}
