package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kjson "sigs.k8s.io/json"
)

const (
	bindingStatusFile      = "node-binding-status.json"
	bindingStatusCondition = "ObservationReadback"
)

type bindingStatusSource struct {
	binding bindingRead
	grant   Grant
	reply   Reply
}

type bindingStatusWriter struct {
	token   string
	current func() bool
}

func installedBindingStatusWriter(readerToken string) (*bindingStatusWriter, error) {
	raw, err := nodeinstall.Read(bindingStatusFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var cfg struct{ Version, Token string }
	issues, decodeErr := kjson.UnmarshalStrict(raw, &cfg)
	if err != nil || decodeErr != nil || len(issues) != 0 || cfg.Version != "v1alpha1" || len(cfg.Token) == 0 ||
		len(cfg.Token) > 16<<10 || strings.ContainsAny(cfg.Token, " \t\r\n") || cfg.Token == readerToken {
		return nil, errDenied
	}
	return &bindingStatusWriter{cfg.Token, func() bool {
		next, err := nodeinstall.Read(bindingStatusFile)
		return err == nil && bytes.Equal(next, raw)
	}}, nil
}

type bindingStatusFields struct {
	operation *api.ABIRecord[*pb.OperationStatus]
	cutoff    metav1.Time
	condition metav1.Condition
	index     int
}

func readBindingStatus(raw []byte) (map[string]json.RawMessage, []json.RawMessage, bindingStatusFields, error) {
	value := map[string]json.RawMessage{}
	if len(raw) != 0 && (json.Unmarshal(raw, &value) != nil || value == nil) {
		return nil, nil, bindingStatusFields{}, errSelection
	}
	var conditions []json.RawMessage
	if wire := value["conditions"]; wire != nil && json.Unmarshal(wire, &conditions) != nil {
		return nil, nil, bindingStatusFields{}, errSelection
	}
	owned := bindingStatusFields{index: -1}
	for i, entry := range conditions {
		var id struct{ Type string }
		if json.Unmarshal(entry, &id) != nil {
			return nil, nil, bindingStatusFields{}, errSelection
		}
		if id.Type != bindingStatusCondition {
			continue
		}
		owned.index = i
		if json.Unmarshal(entry, &owned.condition) != nil ||
			json.Unmarshal(value["operation"], &owned.operation) != nil ||
			json.Unmarshal(value["snapshotExpiresAt"], &owned.cutoff) != nil {
			return nil, nil, bindingStatusFields{}, errSelection
		}
		break
	}
	return value, conditions, owned, nil
}

func (s bindingStatusSource) observed(now time.Time, bootNS int64) (bindingStatusFields, bool) {
	r := s.reply.Readback
	g, b := s.grant, s.binding
	if r == nil || r.SelectionDigest != b.digest || r.SelectionDigest != g.BindingSelectionDigest || !r.ObservedAt.Before(r.ValidUntil) ||
		r.ValidUntil.Sub(r.ObservedAt) > 5*time.Second || now.UTC().Before(r.ObservedAt) || !now.UTC().Before(r.ValidUntil) ||
		r.BootUntilNS <= bootNS || r.BootUntilNS > g.BootLeaseUntilNS || r.ValidUntil.After(g.LeaseUntil) || !now.Before(b.localUntil) {
		return bindingStatusFields{}, false
	}
	rec := s.reply.Record
	if rec == nil || rec.State != journal.Recorded || string(rec.TransactionID) != b.transaction ||
		rec.Generation <= b.selection.JournalGeneration || rec.Generation-b.selection.JournalGeneration != 1 ||
		g.Operation.PlanDigest == nil || b.selection.Spec.Node == nil {
		return bindingStatusFields{}, false
	}
	var reason string
	switch s.reply.Status {
	case "OWNED_OBSERVATION_PRESENT":
		reason = "OwnedObservationPresent"
	case "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN":
		reason = "HandleVerifiedHeartbeatUnknown"
	default:
		return bindingStatusFields{}, false
	}
	cutoff := minTime(r.ValidUntil, b.selection.Spec.NotAfter.Time).Truncate(time.Second)
	if !now.UTC().Before(cutoff) || !r.ObservedAt.Before(cutoff) {
		return bindingStatusFields{}, false
	}
	issued, err := time.Parse(time.RFC3339Nano, string(g.Operation.RequestedAt))
	leaseMS := (g.BootLeaseUntilNS - g.BootFromNS) / int64(time.Millisecond)
	if err != nil || leaseMS <= 0 || leaseMS > int64((30*time.Minute)/time.Millisecond) {
		return bindingStatusFields{}, false
	}
	node := b.selection.Spec.Node.Message
	op := &pb.OperationStatus{
		TransactionId: proto.String(b.transaction), BindingId: proto.String(b.selection.UID),
		State: pb.OperationState_UNKNOWN.Enum(), DesiredGeneration: proto.Uint64(b.selection.DesiredGeneration),
		ObservedGeneration: proto.Uint64(uint64(rec.Generation)), FencingEpoch: proto.Uint64(uint64(g.Operation.FencingEpoch)),
		RecoveryEpoch: proto.Uint64(uint64(g.Operation.RecoveryEpoch)), PlanDigest: proto.String(string(*g.Operation.PlanDigest)),
		Node: node, ObservedAt: proto.String(r.ObservedAt.Format(time.RFC3339Nano)), CoverageState: pb.CoverageState_UNKNOWN.Enum(),
		LeaseState: pb.LeaseState_VALID.Enum(),
		LeaseDeadline: &pb.LocalDeadline{Node: node, Clock: pb.LocalClock_NODE_LOCAL_MONOTONIC.Enum(),
			DeadlineNs: proto.Uint64(uint64(g.BootLeaseUntilNS)), IssuedAt: proto.String(issued.UTC().Format(time.RFC3339Nano)),
			DurationMs: proto.Uint32(uint32(leaseMS))},
	}
	return bindingStatusFields{
		operation: &api.ABIRecord[*pb.OperationStatus]{Message: op}, cutoff: metav1.NewTime(cutoff),
		condition: metav1.Condition{Type: bindingStatusCondition, Status: metav1.ConditionTrue, Reason: reason,
			ObservedGeneration: b.selection.Generation, LastTransitionTime: metav1.NewTime(r.ObservedAt.Truncate(time.Second)),
			Message: "The broker inspected the enrolled OBSERVE handle."},
	}, true
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (s bindingStatusSource) withhold(now time.Time, old bindingStatusFields) (bindingStatusFields, bool) {
	if old.operation == nil || old.cutoff.IsZero() || old.condition.ObservedGeneration != s.binding.selection.Generation ||
		old.operation.Message.GetBindingId() != s.binding.selection.UID || old.operation.Message.GetTransactionId() != s.binding.transaction ||
		old.condition.Status != metav1.ConditionTrue {
		return bindingStatusFields{}, false
	}
	reason := "EvidenceUnavailable"
	lease := pb.LeaseState_UNKNOWN
	_, _, before, err := readBindingStatus(s.binding.status)
	explicit := false
	if err == nil && sameBindingStatus(before, old) {
		// An older broker denial cannot withdraw a newer independent sample
		// found while preparing our CAS, even for the same transaction.
		switch s.reply.Status {
		case "ENFORCEMENT_EXPIRED":
			reason, lease, explicit = "LeaseExpired", pb.LeaseState_EXPIRED, true
		case "RECOVERY_SUPPRESSED":
			reason, explicit = "RecoverySuppressed", true
		case "RECONCILIATION_REQUIRED", "CURRENT_EVIDENCE_UNAVAILABLE":
			explicit = true
		}
	}
	if !explicit && now.UTC().Before(old.cutoff.Time) {
		return bindingStatusFields{}, false
	}
	old.operation = old.operation.DeepCopy()
	old.operation.Message.LeaseState = lease.Enum()
	old.condition.Status = metav1.ConditionUnknown
	old.condition.Reason = reason
	old.condition.Message = "No current OBSERVE handle evidence is available."
	old.condition.LastTransitionTime = metav1.NewTime(now.UTC().Truncate(time.Second))
	return old, true
}

func (s bindingStatusSource) sameScope(r bindingRead) bool { return s.binding.digest == r.digest }

func sameBindingStatus(a, b bindingStatusFields) bool {
	if !a.condition.LastTransitionTime.Equal(&b.condition.LastTransitionTime) {
		return false
	}
	a.condition.LastTransitionTime, b.condition.LastTransitionTime = metav1.Time{}, metav1.Time{}
	return a.operation != nil && b.operation != nil && proto.Equal(a.operation.Message, b.operation.Message) &&
		a.cutoff.Equal(&b.cutoff) && a.condition == b.condition
}

func (w *bindingStatusWriter) publish(ctx context.Context, a *bindingAgent, s *bindingStatusSource) string {
	if s == nil || !w.current() || !a.current() {
		return "WITHHELD"
	}
	first, err := a.read(ctx)
	if err != nil || !s.sameScope(first) {
		return "WITHHELD"
	}
	raw, conditions, old, err := readBindingStatus(first.status)
	if err != nil {
		return "WITHHELD"
	}
	if old.condition.Type == "" && (raw["operation"] != nil || raw["snapshotExpiresAt"] != nil) {
		return "WITHHELD"
	}
	now, bootNS, boot, err := a.clock()
	if err != nil || boot != a.cfg.BootID {
		return "WITHHELD"
	}
	next, ok := s.observed(now, bootNS)
	if ok {
		if old.operation != nil {
			if old.condition.Status == next.condition.Status && old.condition.Reason == next.condition.Reason {
				next.condition.LastTransitionTime = old.condition.LastTransitionTime
			}
			seen, err := time.Parse(time.RFC3339Nano, old.operation.Message.GetObservedAt())
			at, _ := time.Parse(time.RFC3339Nano, next.operation.Message.GetObservedAt())
			if err != nil || !at.After(seen) {
				if sameBindingStatus(old, next) {
					return "CONFIRMED"
				}
				return "WITHHELD"
			}
		}
	} else if next, ok = s.withhold(now, old); !ok {
		return "WITHHELD"
	}
	// Keep raw foreign status values and condition entries in the CAS payload.
	condition, err := json.Marshal(next.condition)
	if err != nil {
		return "WITHHELD"
	}
	if old.index < 0 {
		conditions = append(conditions, condition)
	} else {
		conditions[old.index] = condition
	}
	for key, field := range map[string]any{"operation": next.operation, "snapshotExpiresAt": next.cutoff, "conditions": conditions} {
		wire, err := json.Marshal(field)
		if err != nil {
			return "WITHHELD"
		}
		raw[key] = wire
	}
	type patchOp struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	body, err := json.Marshal([]patchOp{
		{"test", "/metadata/uid", first.selection.UID}, {"test", "/metadata/resourceVersion", first.resourceVersion},
		{"test", "/metadata/generation", first.selection.Generation}, {"add", "/status", raw},
	})
	if err != nil {
		return "WITHHELD"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, a.cfg.Origin+"/apis/"+api.SchemeGroupVersion.String()+
		"/namespaces/"+a.cfg.Namespace+"/mitigationbindings/"+a.cfg.Name+"/status", bytes.NewReader(body))
	if err != nil {
		return "WITHHELD"
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json-patch+json")
	now, bootNS, boot, err = a.clock()
	if err != nil || boot != a.cfg.BootID || !w.current() || !a.current() || ctx.Err() != nil {
		return "WITHHELD"
	}
	isPositive := next.condition.Status == metav1.ConditionTrue
	if _, current := s.observed(now, bootNS); isPositive && !current {
		return "WITHHELD"
	}
	resp, err := a.client.Do(req)
	if err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 512<<10))
		resp.Body.Close()
		if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusUnprocessableEntity || resp.StatusCode == http.StatusForbidden {
			return "REJECTED"
		}
	}
	// A lost response gets an exact readback. A changed candidate is never
	// adopted as this observation and the PATCH is not retransmitted.
	after, err := a.read(ctx)
	if err != nil || !s.sameScope(after) || !w.current() {
		return "UNCONFIRMED"
	}
	_, _, saved, err := readBindingStatus(after.status)
	if err != nil || !sameBindingStatus(saved, next) {
		return "UNCONFIRMED"
	}
	now, bootNS, boot, err = a.clock()
	if _, current := s.observed(now, bootNS); isPositive && (err != nil || boot != a.cfg.BootID || !current) {
		return "RECORDED_HISTORICAL"
	}
	return "CONFIRMED"
}
