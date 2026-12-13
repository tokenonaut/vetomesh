package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
)

// UInt64 uses the canonical ABI JSON representation, distinct from manifest integers.
type UInt64 uint64

func (v UInt64) MarshalJSON() ([]byte, error) {
	return []byte(strconv.Quote(strconv.FormatUint(uint64(v), 10))), nil
}

func (v *UInt64) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(parsed, 10) != raw {
		return fmt.Errorf("UInt64 requires a canonical decimal string: %s", data)
	}
	*v = UInt64(parsed)
	return nil
}

type UtcTimestamp string

func (v UtcTimestamp) Validate() error {
	if !utcPattern.MatchString(string(v)) {
		return fmt.Errorf("timestamp requires canonical RFC 3339 UTC form")
	}
	if _, err := time.Parse(time.RFC3339Nano, string(v)); err != nil {
		return fmt.Errorf("invalid UTC timestamp: %w", err)
	}
	return nil
}

type Method string

const (
	MethodProbe    Method = "Probe"
	MethodPlan     Method = "Plan"
	MethodStage    Method = "Stage"
	MethodValidate Method = "Validate"
	MethodActivate Method = "Activate"
	MethodStatus   Method = "Status"
	MethodRollback Method = "Rollback"
	MethodUnload   Method = "Unload"
)

type OperationContext struct {
	TransactionID        UUID         `json:"transaction_id"`
	IdempotencyKey       Token        `json:"idempotency_key"`
	RequestDigest        Digest       `json:"request_digest"`
	IntentDigest         *Digest      `json:"intent_digest"`
	PlanDigest           *Digest      `json:"plan_digest"`
	ExpectedGeneration   *UInt64      `json:"expected_generation"`
	FencingEpoch         UInt64       `json:"fencing_epoch"`
	RecoveryEpoch        UInt64       `json:"recovery_epoch"`
	TargetSnapshotDigest *Digest      `json:"target_snapshot_digest"`
	RequestedAt          UtcTimestamp `json:"requested_at"`
	NotAfter             UtcTimestamp `json:"not_after"`
	MaxExecutionMS       uint32       `json:"max_execution_ms"`
}

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	tokenPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	utcPattern    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$`)
)

// Validate checks representation and method requirements, never authorization or current epochs.
// Deadline persistence, clock trust, CAS and fencing are node responsibilities in T06/T08.
func (c OperationContext) Validate(method Method) error {
	if !uuidPattern.MatchString(c.TransactionID) {
		return fmt.Errorf("transaction_id must be a canonical UUID")
	}
	if !tokenPattern.MatchString(c.IdempotencyKey) {
		return fmt.Errorf("idempotency_key must be a Token")
	}
	if !digestPattern.MatchString(c.RequestDigest) {
		return fmt.Errorf("request_digest must be a SHA-256 digest")
	}
	for name, value := range map[string]*Digest{"intent_digest": c.IntentDigest, "plan_digest": c.PlanDigest, "target_snapshot_digest": c.TargetSnapshotDigest} {
		if value != nil && !digestPattern.MatchString(*value) {
			return fmt.Errorf("%s must be a SHA-256 digest", name)
		}
	}
	if err := c.RequestedAt.Validate(); err != nil {
		return fmt.Errorf("requested_at: %w", err)
	}
	if err := c.NotAfter.Validate(); err != nil {
		return fmt.Errorf("not_after: %w", err)
	}
	requested, _ := time.Parse(time.RFC3339Nano, string(c.RequestedAt))
	deadline, _ := time.Parse(time.RFC3339Nano, string(c.NotAfter))
	if !deadline.After(requested) {
		return fmt.Errorf("not_after must follow requested_at")
	}
	if c.MaxExecutionMS == 0 {
		return fmt.Errorf("max_execution_ms must be positive")
	}
	switch method {
	case MethodProbe, MethodStatus:
		return nil
	case MethodPlan:
		if c.PlanDigest != nil {
			return fmt.Errorf("Plan requires a null plan_digest")
		}
	case MethodStage, MethodValidate, MethodActivate, MethodRollback, MethodUnload:
		if c.PlanDigest == nil {
			return fmt.Errorf("%s requires plan_digest", method)
		}
	default:
		return fmt.Errorf("unsupported lifecycle method %q", method)
	}
	if c.IntentDigest == nil || c.ExpectedGeneration == nil || c.TargetSnapshotDigest == nil {
		return fmt.Errorf("%s requires intent_digest, expected_generation and target_snapshot_digest", method)
	}
	if c.FencingEpoch == 0 {
		return fmt.Errorf("%s requires a nonzero fencing_epoch", method)
	}
	return nil
}

func (c *OperationContext) UnmarshalJSON(data []byte) error {
	if len(data) > 4<<20 {
		return fmt.Errorf("context exceeds 4 MiB envelope limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return fmt.Errorf("context must be an object")
	}
	fields := map[string]bool{}
	required := map[string]bool{"transaction_id": true, "idempotency_key": true, "request_digest": true, "intent_digest": true, "plan_digest": true, "expected_generation": true, "fencing_epoch": true, "recovery_epoch": true, "target_snapshot_digest": true, "requested_at": true, "not_after": true, "max_execution_ms": true}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name := key.(string)
		if !required[name] {
			return fmt.Errorf("unknown field %q", name)
		}
		if fields[name] {
			return fmt.Errorf("duplicate field %q", name)
		}
		fields[name] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing context data")
	}
	for name := range required {
		if !fields[name] {
			return fmt.Errorf("missing required field %s", name)
		}
	}
	type plainContext OperationContext
	var decoded plainContext
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	candidate := OperationContext(decoded)
	if err := candidate.Validate(MethodProbe); err != nil {
		return err
	}
	*c = candidate
	return nil
}

func (c OperationContext) MarshalJSON() ([]byte, error) {
	if err := c.Validate(MethodProbe); err != nil {
		return nil, err
	}
	type plainContext OperationContext
	return json.Marshal(plainContext(c))
}
