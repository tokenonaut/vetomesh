package testfixture_test

import (
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestAuditReceiptBindsReportAndInertPayload(t *testing.T) {
	fixture := testfixture.NewAudit(t, nil)
	evidence := fixture.Release.Evidence()
	if evidence.Publisher.Identity != "vetomesh.specification.example" || evidence.Validator.Identity != "synthetic.validator.example" {
		t.Fatal("expected independently verified publisher and validator identities")
	}
	report, ok := fixture.Release.Layer(evidence.EvidenceDigest)
	want := `{"version":"v1alpha1","variantId":"safe-fixture","compatibilityId":"exact-fixture","testSuiteDigest":"sha256:` + strings.Repeat("f", 64) + `","compilerDigest":"` + fixture.Build.CompilerDigest + `"}`
	if !ok || string(report) != want {
		t.Fatalf("unexpected attested report %q", report)
	}
	payload, ok := fixture.Release.Layer(fixture.Build.NativePayloadDigest)
	if !ok || string(payload) != `{"fixture":"inert policy"}` {
		t.Fatalf("unexpected payload %q", payload)
	}
}
