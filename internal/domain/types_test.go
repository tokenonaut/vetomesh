package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func TestClosedEnumsRejectUnknownAndZero(t *testing.T) {
	for _, value := range []interface{ Validate() error }{
		domain.Effect(""), domain.Effect("KILL_PROCESS"),
		domain.AdaptationScope(""), domain.AdaptationScope("ANY_SCOPE"),
		domain.EvidenceMaturity(""), domain.EvidenceMaturity("CERTIFIED"),
		domain.LocalValidation(""), domain.LocalValidation("PASS"),
		domain.ApplicabilityStatus(""), domain.ApplicabilityStatus("PROTECTED"),
		domain.Mode(""), domain.Mode("AUTOMATIC"),
		domain.ErrorCode(""), domain.ErrorCode("SUCCESS"),
	} {
		if value.Validate() == nil {
			t.Errorf("accepted invalid %T value %q", value, value)
		}
		if _, err := json.Marshal(value); err == nil {
			t.Errorf("serialized invalid %T value %q", value, value)
		}
	}
	for _, raw := range []string{`"KILL_PROCESS"`, `""`, `null`, `17`} {
		value := domain.DenyOperation
		if err := json.Unmarshal([]byte(raw), &value); err == nil {
			t.Errorf("accepted effect %s", raw)
		}
		if value != domain.DenyOperation {
			t.Fatal("rejected input changed the existing value")
		}
	}
	for _, value := range []domain.Effect{domain.Observe, domain.DenyOperation, domain.DenyPrerequisite, domain.Contain, domain.ReplaceCode} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var decoded domain.Effect
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded != value {
			t.Fatalf("effect changed: %q -> %q", value, decoded)
		}
	}
}

func TestVerifiedBundleCannotBeClaimedByJSON(t *testing.T) {
	var bundle domain.VerifiedBundle
	if bundle.Reference() != nil {
		t.Fatal("zero value claims a verified bundle")
	}
	if err := json.Unmarshal([]byte(`{"localValidation":"PASSED","verified":true}`), &bundle); err == nil {
		t.Fatal("self-asserted JSON created a verification handle")
	}
	if bundle.Reference() != nil {
		t.Fatal("rejected claim changed verification handle")
	}
}
