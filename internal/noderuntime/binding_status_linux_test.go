package noderuntime

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestBindingStatusPublishesSignedReadbackAndPreservesCutoffOnLoss(t *testing.T) {
	f := newAgentFixture(t)
	const foreign = `{"type":"OtherCondition","status":"Unknown","observedGeneration":0,"reason":"OtherOwner","message":"","lastTransitionTime":"2026-01-01T00:00:00.123456789Z"}`
	f.status = json.RawMessage(`{"observedGeneration":91,"incompatibilityReasons":["OtherOwner"],"conditions":[` + foreign + `]}`)
	var writes int
	f.statusPatch = func(w http.ResponseWriter, req *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.URL.Path != "/apis/vetomesh.security.example/v1alpha1/namespaces/policy/mitigationbindings/bind-one/status" ||
			req.Header.Get("Authorization") != "Bearer status-token" || req.Header.Get("Content-Type") != "application/json-patch+json" {
			t.Error("status did not use its separate exact status authority")
			w.WriteHeader(403)
			return
		}
		var ops []struct {
			Op, Path string
			Value    json.RawMessage
		}
		if err := json.NewDecoder(req.Body).Decode(&ops); err != nil || len(ops) != 4 ||
			ops[0].Op != "test" || ops[0].Path != "/metadata/uid" || string(ops[0].Value) != `"`+fixtureBinding+`"` ||
			ops[1].Op != "test" || ops[1].Path != "/metadata/resourceVersion" || string(ops[1].Value) != `"`+f.rv+`"` ||
			ops[2].Op != "test" || ops[2].Path != "/metadata/generation" || string(ops[2].Value) != "1" ||
			ops[3].Op != "add" || ops[3].Path != "/status" {
			t.Error("status did not send the exact Binding CAS")
			w.WriteHeader(422)
			return
		}
		f.status = bytes.Clone(ops[3].Value)
		writes++
		f.rv = strconv.Itoa(21 + writes)
		// Commit followed by gateway error. The writer must read back the
		// same status and may never send the same PATCH again.
		w.WriteHeader(502)
	}
	g := f.offered(t)
	raw, err := json.Marshal(signed(t, g, f.primary))
	if err != nil {
		t.Fatal(err)
	}
	publisher := &bindingStatusWriter{token: "status-token", current: func() bool { return true }}
	result, err := f.a.reconcile(t.Context(), "submit", bytes.NewReader(raw), nil)
	if err != nil || result.readback != nil || writes != 0 {
		t.Fatalf("initial mutation was published as readback: %+v, %v", result, err)
	}
	result, err = f.a.reconcile(t.Context(), "status", bytes.NewReader(raw), nil)
	if err != nil || result.readback == nil || result.readback.reply.Readback == nil {
		t.Fatalf("root broker supplied no source proof: %+v, %v", result, err)
	}
	if got := publisher.publish(t.Context(), f.a, result.readback); got != "CONFIRMED" {
		t.Fatalf("commit after lost response was %s", got)
	}
	fields, conditions, first, err := readBindingStatus(f.status)
	if err != nil || writes != 1 || string(fields["observedGeneration"]) != "91" || string(fields["incompatibilityReasons"]) != `["OtherOwner"]` ||
		len(conditions) != 2 || string(conditions[0]) != foreign || first.condition.Reason != "OwnedObservationPresent" ||
		first.operation.Message.GetCoverageState().String() != "UNKNOWN" || first.operation.Message.EffectiveEffect != nil ||
		first.operation.Message.GetNode().GetBootId() != fixtureBoot ||
		first.operation.Message.GetLeaseDeadline().GetDeadlineNs() != uint64(g.BootLeaseUntilNS) ||
		first.cutoff.Time.After(result.readback.reply.Readback.ValidUntil) {
		t.Fatalf("wrong persisted projection: %s (%v)", f.status, err)
	}
	if got := publisher.publish(t.Context(), f.a, result.readback); got != "CONFIRMED" || writes != 1 {
		t.Fatalf("exact replay returned %s and sent %d writes", got, writes)
	}
	older := *result.readback
	older.binding.status = bytes.Clone(f.status)
	clock := f.b.clock
	f.b.clock = func() (time.Time, int64, string, error) {
		at, elapsed, boot, err := clock()
		return at.Add(time.Second), elapsed + int64(time.Second), boot, err
	}
	f.a.clock = f.b.clock
	result, err = f.a.reconcile(t.Context(), "status", bytes.NewReader(raw), nil)
	if err != nil || result.readback == nil || result.readback.reply.Readback == nil ||
		publisher.publish(t.Context(), f.a, result.readback) != "CONFIRMED" || writes != 2 {
		t.Fatalf("new independent broker observation did not advance status: %+v, %v", result, err)
	}
	_, sameConditions, newer, err := readBindingStatus(f.status)
	if err != nil || len(sameConditions) != 2 || string(sameConditions[0]) != foreign ||
		newer.operation.Message.GetObservedAt() == first.operation.Message.GetObservedAt() {
		t.Fatalf("the second observation changed foreign data or kept its former instant: %s (%v)", f.status, err)
	}
	for _, status := range []string{"CURRENT_EVIDENCE_UNAVAILABLE", "RECONCILIATION_REQUIRED", "ENFORCEMENT_EXPIRED", "RECOVERY_SUPPRESSED"} {
		// This call saw the first publication. Its later API read sees a
		// fresher positive for the same transaction.
		older.reply = Reply{Status: status}
		if got := publisher.publish(t.Context(), f.a, &older); got != "WITHHELD" || writes != 2 {
			t.Fatalf("old %s returned %s and overwrote the new observation", status, got)
		}
	}
	f.a.clock = func() (time.Time, int64, string, error) {
		return newer.cutoff.Time.Add(time.Second), result.readback.reply.Readback.BootUntilNS + 1, fixtureBoot, nil
	}
	if got := publisher.publish(t.Context(), f.a, result.readback); got != "CONFIRMED" || writes != 3 {
		t.Fatalf("lost current evidence returned %s and sent %d writes", got, writes)
	}
	_, _, expired, err := readBindingStatus(f.status)
	if err != nil || expired.condition.Reason != "EvidenceUnavailable" || expired.condition.Status != "Unknown" ||
		!expired.cutoff.Equal(&newer.cutoff) || expired.operation.Message.GetObservedAt() != newer.operation.Message.GetObservedAt() ||
		expired.operation.Message.GetLeaseState().String() != "UNKNOWN" {
		t.Fatalf("expired proof lost its historical timing: %s (%v)", f.status, err)
	}
}
