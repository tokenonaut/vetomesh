package domain_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func TestUInt64JSONUsesCanonicalDecimalStrings(t *testing.T) {
	for _, test := range []struct {
		value domain.UInt64
		json  string
	}{
		{0, `"0"`}, {42, `"42"`}, {domain.UInt64(math.MaxUint64), `"18446744073709551615"`},
	} {
		data, err := json.Marshal(test.value)
		if err != nil || string(data) != test.json {
			t.Fatalf("marshal %d: %s, %v", test.value, data, err)
		}
		var value domain.UInt64
		if err := json.Unmarshal([]byte(test.json), &value); err != nil || value != test.value {
			t.Fatalf("decode %s: %d, %v", test.json, value, err)
		}
	}
	for _, raw := range []string{`0`, `42`, `null`, `""`, `"00"`, `"01"`, `"+1"`, `"-1"`, `"1e3"`, `"1.0"`, `"18446744073709551616"`} {
		value := domain.UInt64(9)
		if err := json.Unmarshal([]byte(raw), &value); err == nil {
			t.Errorf("accepted %s", raw)
		}
		if value != 9 {
			t.Errorf("rejected %s changed destination", raw)
		}
	}
}

func readContext() domain.OperationContext {
	return domain.OperationContext{
		TransactionID:  "b159ad8e-6c8c-4e8a-b57e-ed4455d7ed94",
		IdempotencyKey: "read-1", RequestDigest: "sha256:" + strings.Repeat("a", 64),
		RequestedAt: "2026-12-03T10:00:00Z", NotAfter: "2026-12-03T10:01:00Z", MaxExecutionMS: 1000,
	}
}

func TestOperationContextMethodRequirements(t *testing.T) {
	ctx := readContext()
	for _, method := range []domain.Method{domain.MethodProbe, domain.MethodStatus} {
		if err := ctx.Validate(method); err != nil {
			t.Fatalf("read context: %v", err)
		}
	}
	if ctx.Validate(domain.MethodPlan) == nil {
		t.Fatal("Plan accepted missing intent, generation and snapshot")
	}
	intent, snapshot, plan := ctx.RequestDigest, ctx.RequestDigest, ctx.RequestDigest
	generation := domain.UInt64(0)
	ctx.IntentDigest, ctx.TargetSnapshotDigest, ctx.ExpectedGeneration, ctx.FencingEpoch = &intent, &snapshot, &generation, 1
	if err := ctx.Validate(domain.MethodPlan); err != nil {
		t.Fatalf("generation zero must differ from absent: %v", err)
	}
	if ctx.Validate(domain.MethodActivate) == nil {
		t.Fatal("Activate accepted absent plan digest")
	}
	ctx.PlanDigest = &plan
	if ctx.Validate(domain.MethodPlan) == nil {
		t.Fatal("Plan accepted a plan_digest")
	}
	for _, method := range []domain.Method{domain.MethodStage, domain.MethodValidate, domain.MethodActivate, domain.MethodRollback, domain.MethodUnload} {
		if err := ctx.Validate(method); err != nil {
			t.Fatalf("complete %s context: %v", method, err)
		}
	}
	ctx.FencingEpoch = 0
	if ctx.Validate(domain.MethodActivate) == nil {
		t.Fatal("mutation accepted controller epoch zero")
	}
	if ctx.Validate(domain.Method("Unknown")) == nil {
		t.Fatal("accepted unknown method")
	}
}

func TestOperationContextRejectsMalformedEnvelope(t *testing.T) {
	ctx := readContext()
	data, err := json.Marshal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"expected_generation":null`) {
		t.Fatal("absent generation was changed into zero")
	}
	if !strings.Contains(string(data), `"fencing_epoch":"0"`) {
		t.Fatal("uint64 mapping was lost")
	}
	for _, raw := range []string{
		strings.Replace(string(data), `"max_execution_ms":1000`, `"max_execution_ms":0`, 1),
		strings.Replace(string(data), `"fencing_epoch":"0",`, "", 1),
		strings.Replace(string(data), `"fencing_epoch":"0"`, `"fencing_epoch":null`, 1),
		strings.Replace(string(data), `"fencing_epoch":"0"`, `"fencing_epoch":"0","fencing_epoch":"1"`, 1),
		strings.Replace(string(data), `"fencing_epoch":"0"`, `"fencing_epoch":"0","Fencing_Epoch":"7"`, 1),
		strings.Replace(string(data), "10:01:00Z", "10:01:00,1Z", 1),
		strings.Replace(string(data), "10:01:00Z", "1:01:00Z", 1),
		strings.Replace(string(data), `"requested_at":`, `"unknown_security_field":true,"requested_at":`, 1),
		strings.Replace(string(data), "10:01:00Z", "09:59:00Z", 1),
		strings.Replace(string(data), "10:01:00Z", "10:01:00+00:00", 1),
	} {
		var decoded domain.OperationContext
		if err := json.Unmarshal([]byte(raw), &decoded); err == nil && decoded.Validate(domain.MethodProbe) == nil {
			t.Errorf("accepted invalid context %s", raw)
		}
	}
}
