// Package plugin provides closed ABI codecs and registration, without runtime authority.
package plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ValidationError retains domain semantics across wrapped field errors.
type ValidationError struct {
	Code    pb.ErrorCode_Value
	Message string
}

func (e *ValidationError) Error() string { return e.Message }
func unsupportedVersion(message string) error {
	return &ValidationError{Code: pb.ErrorCode_UNSUPPORTED_VERSION, Message: message}
}
func errorCode(err error) pb.ErrorCode_Value {
	var validation *ValidationError
	if errors.As(err, &validation) {
		return validation.Code
	}
	return pb.ErrorCode_INVALID_ARGUMENT
}

const MaxEnvelopeBytes = 4 << 20
const MaxDepth = 64
const MaxListItems = 4096

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// ValidateMessage verifies structure and declared relationships. It does not verify signatures,
// current generations, clock trust, measured evidence, transport identity or permission grants.
func ValidateMessage(message proto.Message) error {
	if message == nil || !message.ProtoReflect().IsValid() {
		return fmt.Errorf("message is absent")
	}
	if proto.Size(message) > MaxEnvelopeBytes {
		return fmt.Errorf("envelope exceeds 4 MiB")
	}
	return validateMessage(message.ProtoReflect(), 0)
}

func validateMessage(m protoreflect.Message, depth int) error {
	if depth > MaxDepth {
		return fmt.Errorf("message exceeds maximum depth")
	}
	if len(m.GetUnknown()) != 0 {
		return fmt.Errorf("%s contains unknown security fields", m.Descriptor().FullName())
	}
	file := m.Descriptor().ParentFile()
	if file != pb.File_vetomesh_v1alpha1_lifecycle_proto && file != pb.File_vetomesh_v1alpha1_scenario_proto && file != pb.File_vetomesh_v1alpha1_events_proto && file != pb.File_vetomesh_v1alpha1_extensions_proto {
		return unsupportedVersion(fmt.Sprintf("unsupported message schema %s", m.Descriptor().FullName()))
	}
	oneofs := m.Descriptor().Oneofs()
	for i := 0; i < oneofs.Len(); i++ {
		oneof := oneofs.Get(i)
		if !oneof.IsSynthetic() && m.WhichOneof(oneof) == nil {
			return fmt.Errorf("%s.%s requires exactly one variant", m.Descriptor().Name(), oneof.Name())
		}
	}
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() && m.WhichOneof(o) != f {
			continue
		}
		if f.IsList() {
			list := m.Get(f).List()
			min := uint32(0)
			max := uint32(MaxListItems)
			if proto.HasExtension(f.Options(), pb.E_MinItems) {
				min = proto.GetExtension(f.Options(), pb.E_MinItems).(uint32)
			}
			if proto.HasExtension(f.Options(), pb.E_MaxItems) {
				max = proto.GetExtension(f.Options(), pb.E_MaxItems).(uint32)
			}
			if uint32(list.Len()) < min || uint32(list.Len()) > max {
				return fmt.Errorf("%s requires %d..%d items", f.FullName(), min, max)
			}
			for n := 0; n < list.Len(); n++ {
				if err := validateValue(f, list.Get(n), depth); err != nil {
					return fmt.Errorf("%s[%d]: %w", f.Name(), n, err)
				}
			}
			continue
		}
		if !m.Has(f) {
			if proto.GetExtension(f.Options(), pb.E_Nullable).(bool) {
				continue
			}
			return fmt.Errorf("missing required field %s", f.FullName())
		}
		if err := validateValue(f, m.Get(f), depth); err != nil {
			return fmt.Errorf("%s: %w", f.FullName(), err)
		}
	}
	if proto.HasExtension(m.Descriptor().Options(), pb.E_SchemaDefinition) {
		definition := proto.GetExtension(m.Descriptor().Options(), pb.E_SchemaDefinition).(string)
		if err := scenario.ValidateDefinition(definition, messageObject(m, true)); err != nil {
			return fmt.Errorf("%s: %w", definition, err)
		}
	}
	return validateRelationships(m.Interface())
}

func validateValue(f protoreflect.FieldDescriptor, value protoreflect.Value, depth int) error {
	switch f.Kind() {
	case protoreflect.MessageKind:
		return validateMessage(value.Message(), depth+1)
	case protoreflect.EnumKind:
		if value.Enum() == 0 || f.Enum().Values().ByNumber(value.Enum()) == nil {
			return fmt.Errorf("unknown or unspecified %s value %d", f.Enum().FullName(), value.Enum())
		}
	case protoreflect.StringKind:
		raw := value.String()
		min, max := uint32(1), uint32(2048)
		if proto.HasExtension(f.Options(), pb.E_MinLength) {
			min = proto.GetExtension(f.Options(), pb.E_MinLength).(uint32)
		}
		if proto.HasExtension(f.Options(), pb.E_MaxLength) {
			max = proto.GetExtension(f.Options(), pb.E_MaxLength).(uint32)
		}
		length := len(raw)
		unit := "UTF-8 bytes"
		if proto.HasExtension(f.Options(), pb.E_MinLength) || proto.HasExtension(f.Options(), pb.E_MaxLength) {
			// These explicit limits come from JSON Schema, which counts Unicode characters.
			length = utf8.RuneCountInString(raw)
			unit = "Unicode characters"
		}
		if !utf8.ValidString(raw) || uint32(length) < min || uint32(length) > max {
			return fmt.Errorf("string requires %d..%d %s", min, max, unit)
		}
		if expected := proto.GetExtension(f.Options(), pb.E_Constant).(string); expected != "" && raw != expected {
			if f.FullName() == "vetomesh.v1alpha1.LogicalIR.version" {
				return unsupportedVersion("unsupported logical IR version")
			}
			return fmt.Errorf("expected constant %q", expected)
		}
		switch proto.GetExtension(f.Options(), pb.E_Format).(string) {
		case "uuid":
			if !uuidPattern.MatchString(raw) {
				return fmt.Errorf("invalid canonical UUID")
			}
		case "token":
			if !tokenPattern.MatchString(raw) {
				return fmt.Errorf("invalid Token")
			}
		case "identifier":
			return scenario.ValidateDefinition("Identifier", raw)
		case "digest":
			return scenario.ValidateDefinition("Sha256Digest", raw)
		case "cve":
			return scenario.ValidateCVEID(raw)
		case "https_uri":
			return scenario.ValidateDefinition("HttpsUri", raw)
		case "timestamp":
			return domain.UtcTimestamp(raw).Validate()
		case "abi":
			if raw != "v1alpha1" {
				return unsupportedVersion(fmt.Sprintf("unsupported ABI version %q", raw))
			}
		case "identifier_path":
			segments := strings.Split(raw, "/")
			if len(segments) > 16 {
				return fmt.Errorf("repository exceeds 16 segments")
			}
			for _, segment := range segments {
				if err := scenario.ValidateDefinition("Identifier", segment); err != nil {
					return err
				}
			}
		}
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind:
		if proto.HasExtension(f.Options(), pb.E_MinValue) && value.Uint() < proto.GetExtension(f.Options(), pb.E_MinValue).(uint64) {
			return fmt.Errorf("value is below minimum")
		}
		if proto.HasExtension(f.Options(), pb.E_MaxValue) && value.Uint() > proto.GetExtension(f.Options(), pb.E_MaxValue).(uint64) {
			return fmt.Errorf("value exceeds maximum")
		}
	}
	return nil
}

func operationContext(c *pb.OperationContext) domain.OperationContext {
	var generation *domain.UInt64
	if c.ExpectedGeneration != nil {
		n := domain.UInt64(*c.ExpectedGeneration)
		generation = &n
	}
	return domain.OperationContext{
		TransactionID: c.GetTransactionId(), IdempotencyKey: c.GetIdempotencyKey(), RequestDigest: c.GetRequestDigest(), IntentDigest: c.IntentDigest, PlanDigest: c.PlanDigest,
		ExpectedGeneration: generation, FencingEpoch: domain.UInt64(c.GetFencingEpoch()), RecoveryEpoch: domain.UInt64(c.GetRecoveryEpoch()), TargetSnapshotDigest: c.TargetSnapshotDigest,
		RequestedAt: domain.UtcTimestamp(c.GetRequestedAt()), NotAfter: domain.UtcTimestamp(c.GetNotAfter()), MaxExecutionMS: c.GetMaxExecutionMs(),
	}
}

func validateRelationships(message proto.Message) error {
	switch m := message.(type) {
	case *pb.OperationContext:
		return operationContext(m).Validate(domain.MethodProbe)
	case *pb.ProbeRequest:
		supported := false
		for _, version := range m.AcceptedAbiVersions {
			if version == "v1alpha1" {
				supported = true
			}
		}
		if !supported {
			return unsupportedVersion("no accepted ABI version is supported")
		}
	case *pb.PlanRequest:
		if err := operationContext(m.Context).Validate(domain.MethodPlan); err != nil {
			return err
		}
		return validateSelectedTargets(m.GetAdaptationScope(), m.Targets)
	case *pb.StageRequest:
		return operationContext(m.Context).Validate(domain.MethodStage)
	case *pb.ValidateRequest:
		return operationContext(m.Context).Validate(domain.MethodValidate)
	case *pb.ActivateRequest:
		if err := operationContext(m.Context).Validate(domain.MethodActivate); err != nil {
			return err
		}
		if len(m.Plan.Violations) > 0 || len(m.Validation.Violations) > 0 {
			return fmt.Errorf("activation contains violations")
		}
		if m.Plan.GetMode() == pb.PlanMode_ENFORCE && (m.Validation.GetLocalValidation() != pb.LocalValidation_PASSED || len(m.Attestations) == 0) {
			return fmt.Errorf("enforce requires independent validation references")
		}
	case *pb.RollbackRequest:
		return operationContext(m.Context).Validate(domain.MethodRollback)
	case *pb.UnloadRequest:
		return operationContext(m.Context).Validate(domain.MethodUnload)
	case *pb.ExporterRequest:
		return operationContext(m.Context).Validate(domain.MethodActivate)
	case *pb.ResponderRequest:
		return operationContext(m.Context).Validate(domain.MethodActivate)
	case *pb.ProcessIdentity:
		if m.GetProcessScope() == pb.ProcessScope_HOST && m.Workload != nil {
			return fmt.Errorf("HOST process must not contain workload identity")
		}
		if m.GetProcessScope() == pb.ProcessScope_WORKLOAD && (m.Workload == nil || !proto.Equal(m.Node, m.Workload.Node)) {
			return fmt.Errorf("WORKLOAD process requires the same node identity")
		}
	case *pb.CandidatePlan:
		if err := validateSelectedTargets(m.GetAdaptationScope(), m.Targets); err != nil {
			return err
		}
		if m.GetAdaptationScope() == pb.AdaptationScope_WORKLOAD_RECREATE && !m.GetRequiresRestart() {
			return fmt.Errorf("WORKLOAD_RECREATE requires restart")
		}
		if m.GetMode() == pb.PlanMode_ENFORCE && m.GetRequiredEffect() != m.GetDeliveredEffect() {
			return fmt.Errorf("enforce cannot downgrade the required effect")
		}
		if m.GetMode() == pb.PlanMode_AUDIT && m.GetDeliveredEffect() != pb.Effect_OBSERVE {
			return fmt.Errorf("audit can only deliver OBSERVE")
		}
	case *pb.TypedValue:
		expected := map[pb.ValueKind_Value]protoreflect.Name{pb.ValueKind_STRING: "string_value", pb.ValueKind_BOOLEAN: "boolean_value", pb.ValueKind_UINT64: "uint64_value", pb.ValueKind_STRING_LIST: "string_list_value"}
		if m.ProtoReflect().WhichOneof(m.ProtoReflect().Descriptor().Oneofs().ByName("value")).Name() != expected[m.GetKind()] {
			return fmt.Errorf("TypedValue kind does not match value")
		}
	case *pb.DetectorEnvelope:
		expected := map[pb.DetectorEnvelopeKind_Value]protoreflect.Name{pb.DetectorEnvelopeKind_DATA: "data", pb.DetectorEnvelopeKind_GAP: "gap", pb.DetectorEnvelopeKind_HEARTBEAT: "heartbeat", pb.DetectorEnvelopeKind_END: "end"}
		if m.ProtoReflect().WhichOneof(m.ProtoReflect().Descriptor().Oneofs().ByName("body")).Name() != expected[m.GetKind()] {
			return fmt.Errorf("DetectorEnvelope kind does not match body")
		}
	case *pb.ResponseAction:
		expected := map[pb.ResponseActionKind_Value]protoreflect.Name{pb.ResponseActionKind_APPLY_APPROVED_PLAN: "apply_approved_plan", pb.ResponseActionKind_ROLLBACK_APPROVED_PLAN: "rollback_approved_plan", pb.ResponseActionKind_UNLOAD_OWNED_PLAN: "unload_owned_plan"}
		if m.ProtoReflect().WhichOneof(m.ProtoReflect().Descriptor().Oneofs().ByName("body")).Name() != expected[m.GetKind()] {
			return fmt.Errorf("ResponseAction kind does not match body")
		}
	case *pb.AdvisoryRecord:
		if m.GetAuthority() != pb.EvidenceAuthority_UNTRUSTED_EVIDENCE {
			return fmt.Errorf("feed authority must be UNTRUSTED_EVIDENCE")
		}
	case *pb.AnalysisResult:
		if m.GetAuthority() != pb.EvidenceAuthority_PROPOSAL_ONLY {
			return fmt.Errorf("analysis authority must be PROPOSAL_ONLY")
		}
	case *pb.AttestationResult:
		if m.GetAuthority() != pb.EvidenceAuthority_VALIDATION_ONLY {
			return fmt.Errorf("validator authority must be VALIDATION_ONLY")
		}
	case *pb.ExportReceipt:
		if m.GetDurability() != pb.DurabilityBoundary_NONE && (m.CommittedAt == nil || m.AckId == nil || len(m.Evidence) == 0) {
			return fmt.Errorf("durable export requires commit time, ack and evidence")
		}
	case *pb.DurableReceipt:
		if m.GetBoundary() == pb.DurabilityBoundary_NONE || len(m.Evidence) == 0 {
			return fmt.Errorf("durable receipt requires a concrete boundary and evidence")
		}
	case *pb.FeedSyncRequest:
		if m.GetMaxRecords() == 0 || m.GetMaxRecords() > MaxListItems {
			return fmt.Errorf("max_records must be 1..4096")
		}
	case *pb.DetectorWatchRequest:
		if m.GetMaxRecordsPerMessage() == 0 || m.GetMaxRecordsPerMessage() > MaxListItems {
			return fmt.Errorf("max_records_per_message must be 1..4096")
		}
	case *pb.NativeEnvelope:
		if m.Workload != nil && !proto.Equal(m.Node, m.Workload.Identity.Node) {
			return fmt.Errorf("event workload belongs to another node")
		}
		if m.Process != nil && !proto.Equal(m.Node, m.Process.Identity.Node) {
			return fmt.Errorf("event process belongs to another node")
		}
		if m.Process != nil && m.Process.Identity.GetProcessScope() == pb.ProcessScope_HOST && m.Workload != nil {
			return fmt.Errorf("host event must not invent workload identity")
		}
		if m.Process != nil && m.Process.Identity.GetProcessScope() == pb.ProcessScope_WORKLOAD && m.Workload != nil && !proto.Equal(m.Workload.Identity, m.Process.Identity.Workload) {
			return fmt.Errorf("event and process workload identities must match")
		}
	}
	reflected := message.ProtoReflect()
	if oneof := reflected.Descriptor().Oneofs().ByName("outcome"); oneof != nil {
		selected := reflected.WhichOneof(oneof)
		ok := reflected.Get(reflected.Descriptor().Fields().ByName("ok")).Bool()
		if ok != (selected.Name() == "value") {
			return fmt.Errorf("Result ok discriminator does not match outcome")
		}
	}
	fields := reflected.Descriptor().Fields()
	expiry := fields.ByName("expires_at")
	if expiry != nil && reflected.Has(expiry) {
		end, _ := time.Parse(time.RFC3339Nano, reflected.Get(expiry).String())
		for _, name := range []protoreflect.Name{"issued_at", "captured_at", "validated_at", "observed_at"} {
			if startField := fields.ByName(name); startField != nil && reflected.Has(startField) {
				start, _ := time.Parse(time.RFC3339Nano, reflected.Get(startField).String())
				if !end.After(start) {
					return fmt.Errorf("expires_at must follow %s", name)
				}
			}
		}
	}
	return nil
}

// messageObject preserves schema enums and numbers. ABI JSON uses snake_case and decimal strings.
func messageObject(m protoreflect.Message, schema bool) map[string]any {
	object := map[string]any{}
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() && m.WhichOneof(o) != f {
			continue
		}
		name := string(f.Name())
		if schema {
			name = f.JSONName()
		}
		if !m.Has(f) && proto.GetExtension(f.Options(), pb.E_Nullable).(bool) {
			if !schema && !f.IsList() {
				object[name] = nil
			}
			continue
		}
		if f.IsList() {
			list := m.Get(f).List()
			values := make([]any, list.Len())
			for n := 0; n < list.Len(); n++ {
				values[n] = valueObject(f, list.Get(n), schema)
			}
			object[name] = values
		} else {
			object[name] = valueObject(f, m.Get(f), schema)
		}
	}
	return object
}

func valueObject(f protoreflect.FieldDescriptor, v protoreflect.Value, schema bool) any {
	switch f.Kind() {
	case protoreflect.MessageKind:
		return messageObject(v.Message(), schema)
	case protoreflect.EnumKind:
		return string(f.Enum().Values().ByNumber(v.Enum()).Name())
	case protoreflect.Uint64Kind:
		number := fmt.Sprint(v.Uint())
		if schema {
			return json.Number(number)
		}
		return number
	case protoreflect.Uint32Kind:
		return v.Uint()
	case protoreflect.StringKind:
		return v.String()
	case protoreflect.BoolKind:
		return v.Bool()
	default:
		panic("unsupported ABI field kind: " + f.Kind().String())
	}
}

// Only the unambiguous scope-to-level requirements belong to the structural gate.
// T05 must verify the backend/intent-specific target levels for the remaining scopes.
func validateSelectedTargets(scope pb.AdaptationScope_Value, targets *pb.TargetSnapshot) error {
	if len(targets.Nodes)+len(targets.Workloads)+len(targets.Processes)+len(targets.EndpointIds) == 0 {
		return fmt.Errorf("%s requires a nonempty selected target set", scope)
	}
	switch scope {
	case pb.AdaptationScope_HOST_KERNEL:
		if len(targets.Nodes) == 0 {
			return fmt.Errorf("HOST_KERNEL requires node targets")
		}
	case pb.AdaptationScope_WORKLOAD_RECREATE:
		if len(targets.Workloads) == 0 {
			return fmt.Errorf("WORKLOAD_RECREATE requires workload targets")
		}
	}
	return nil
}
