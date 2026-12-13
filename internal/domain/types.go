// Package domain defines declarative contracts. Structural validity never grants authority.
package domain

import (
	"encoding/json"
	"fmt"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/trust/receipt"
)

// Effect has a closed set of values. Its zero value is invalid.
type Effect string

const (
	Observe          Effect = "OBSERVE"
	DenyOperation    Effect = "DENY_OPERATION"
	DenyPrerequisite Effect = "DENY_PREREQUISITE"
	Contain          Effect = "CONTAIN"
	ReplaceCode      Effect = "REPLACE_CODE"
)

func (v Effect) Validate() error {
	switch v {
	case Observe, DenyOperation, DenyPrerequisite, Contain, ReplaceCode:
		return nil
	default:
		return fmt.Errorf("invalid Effect: %q", v)
	}
}

func (v Effect) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *Effect) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := Effect(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// AdaptationScope has a closed set of values. Its zero value is invalid.
type AdaptationScope string

const (
	NodeRuntime        AdaptationScope = "NODE_RUNTIME"
	WorkloadRecreate   AdaptationScope = "WORKLOAD_RECREATE"
	ApplicationConfig  AdaptationScope = "APPLICATION_CONFIG"
	ApplicationRuntime AdaptationScope = "APPLICATION_RUNTIME"
	HostKernel         AdaptationScope = "HOST_KERNEL"
)

func (v AdaptationScope) Validate() error {
	switch v {
	case NodeRuntime, WorkloadRecreate, ApplicationConfig, ApplicationRuntime, HostKernel:
		return nil
	default:
		return fmt.Errorf("invalid AdaptationScope: %q", v)
	}
}

func (v AdaptationScope) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *AdaptationScope) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := AdaptationScope(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// EvidenceMaturity has a closed set of values. Its zero value is invalid.
type EvidenceMaturity string

const (
	DocumentedMechanism EvidenceMaturity = "DOCUMENTED_MECHANISM"
	PublicPOC           EvidenceMaturity = "PUBLIC_POC"
	VendorDemo          EvidenceMaturity = "VENDOR_DEMO"
	DesignOnly          EvidenceMaturity = "DESIGN_ONLY"
	EvidenceUnknown     EvidenceMaturity = "UNKNOWN"
)

func (v EvidenceMaturity) Validate() error {
	switch v {
	case DocumentedMechanism, PublicPOC, VendorDemo, DesignOnly, EvidenceUnknown:
		return nil
	default:
		return fmt.Errorf("invalid EvidenceMaturity: %q", v)
	}
}

func (v EvidenceMaturity) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *EvidenceMaturity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := EvidenceMaturity(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// LocalValidation has a closed set of values. Its zero value is invalid.
type LocalValidation string

const (
	Untested      LocalValidation = "UNTESTED"
	Passed        LocalValidation = "PASSED"
	Failed        LocalValidation = "FAILED"
	NotApplicable LocalValidation = "NOT_APPLICABLE"
)

func (v LocalValidation) Validate() error {
	switch v {
	case Untested, Passed, Failed, NotApplicable:
		return nil
	default:
		return fmt.Errorf("invalid LocalValidation: %q", v)
	}
}

func (v LocalValidation) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *LocalValidation) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := LocalValidation(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// ApplicabilityStatus has a closed set of values. Its zero value is invalid.
type ApplicabilityStatus string

const (
	Affected             ApplicabilityStatus = "AFFECTED"
	NotAffected          ApplicabilityStatus = "NOT_AFFECTED"
	Fixed                ApplicabilityStatus = "FIXED"
	ApplicabilityUnknown ApplicabilityStatus = "UNKNOWN"
)

func (v ApplicabilityStatus) Validate() error {
	switch v {
	case Affected, NotAffected, Fixed, ApplicabilityUnknown:
		return nil
	default:
		return fmt.Errorf("invalid ApplicabilityStatus: %q", v)
	}
}

func (v ApplicabilityStatus) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *ApplicabilityStatus) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := ApplicabilityStatus(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// Mode has a closed set of values. Its zero value is invalid.
type Mode string

const (
	Disabled Mode = "DISABLED"
	Audit    Mode = "AUDIT"
	Enforce  Mode = "ENFORCE"
)

func (v Mode) Validate() error {
	switch v {
	case Disabled, Audit, Enforce:
		return nil
	default:
		return fmt.Errorf("invalid Mode: %q", v)
	}
}

func (v Mode) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *Mode) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := Mode(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// ErrorCode has a closed set of values. Its zero value is invalid.
type ErrorCode string

const (
	CodeInvalidArgument      ErrorCode = "INVALID_ARGUMENT"
	CodeUnsupportedVersion   ErrorCode = "UNSUPPORTED_VERSION"
	CodeUnsupported          ErrorCode = "UNSUPPORTED"
	CodePermissionDenied     ErrorCode = "PERMISSION_DENIED"
	CodeIntegrityFailed      ErrorCode = "INTEGRITY_FAILED"
	CodeApplicabilityUnknown ErrorCode = "APPLICABILITY_UNKNOWN"
	CodeValidationRequired   ErrorCode = "VALIDATION_REQUIRED"
	CodeValidationFailed     ErrorCode = "VALIDATION_FAILED"
	CodeCoverageMismatch     ErrorCode = "COVERAGE_MISMATCH"
	CodeConflict             ErrorCode = "CONFLICT"
	CodeGenerationConflict   ErrorCode = "GENERATION_CONFLICT"
	CodeStaleFence           ErrorCode = "STALE_FENCE"
	CodeRecoverySuppressed   ErrorCode = "RECOVERY_SUPPRESSED"
	CodePreconditionFailed   ErrorCode = "PRECONDITION_FAILED"
	CodeBudgetExceeded       ErrorCode = "BUDGET_EXCEEDED"
	CodeExpired              ErrorCode = "EXPIRED"
	CodeClockUntrusted       ErrorCode = "CLOCK_UNTRUSTED"
	CodePartialCommit        ErrorCode = "PARTIAL_COMMIT"
	CodeRollbackIncomplete   ErrorCode = "ROLLBACK_INCOMPLETE"
	CodeUnavailable          ErrorCode = "UNAVAILABLE"
)

func (v ErrorCode) Validate() error {
	switch v {
	case CodeInvalidArgument, CodeUnsupportedVersion, CodeUnsupported, CodePermissionDenied, CodeIntegrityFailed, CodeApplicabilityUnknown, CodeValidationRequired, CodeValidationFailed, CodeCoverageMismatch, CodeConflict, CodeGenerationConflict, CodeStaleFence, CodeRecoverySuppressed, CodePreconditionFailed, CodeBudgetExceeded, CodeExpired, CodeClockUntrusted, CodePartialCommit, CodeRollbackIncomplete, CodeUnavailable:
		return nil
	default:
		return fmt.Errorf("invalid ErrorCode: %q", v)
	}
}

func (v ErrorCode) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func (v *ErrorCode) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := ErrorCode(raw)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}

// Identifier and UUID retain their wire representation. Validate them at the receiving boundary.
type Identifier = string
type UUID = string
type Digest = string
type Token = string
type OpaqueHandle = string

type Violation struct {
	Code              ErrorCode    `json:"code"`
	FieldPath         string       `json:"field_path"`
	Reason            string       `json:"reason"`
	AffectedTargetIDs []Identifier `json:"affected_target_ids"`
}

type Error struct {
	Code              ErrorCode   `json:"code"`
	Message           string      `json:"message"`
	Retryable         bool        `json:"retryable"`
	Violations        []Violation `json:"violations"`
	CurrentGeneration *UInt64     `json:"current_generation"`
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Shared transport records retain one canonical generated ABI. Use pkg/plugin for closed codecs.
type BundleReference = pb.BundleReference
type BundleRef = pb.BundleReference
type ArtifactReference = pb.ArtifactReference
type Identity = pb.Identity
type NodeIdentity = pb.NodeIdentity
type WorkloadIdentity = pb.WorkloadIdentity
type ProcessIdentity = pb.ProcessIdentity
type TargetSnapshot = pb.TargetSnapshot
type CapabilitySnapshot = pb.CapabilitySnapshot
type CandidatePlan = pb.CandidatePlan
type StageReceipt = pb.StageReceipt
type ValidationReceipt = pb.ValidationReceipt
type OperationStatus = pb.OperationStatus
type NativeEnvelope = pb.NativeEnvelope
type DurableReceipt = pb.DurableReceipt
type LocalDeadline = pb.LocalDeadline

// VerifiedBundle carries the verified OCI release and external evidence.
type VerifiedBundle = receipt.VerifiedBundle

type ApplicabilityRecord struct {
	TargetID             Identifier
	TargetSnapshotDigest Digest
	Status               ApplicabilityStatus
	Reasons              []string
	Conditions           []*pb.ConditionAssessment
	Evidence             []*pb.ContentReference
	AssessedAt           UtcTimestamp
	ExpiresAt            UtcTimestamp
}

// A/U/E/F retain target identities. Their sizes and ratios are computed in T03 per requested effect.
type CoverageSnapshot struct {
	Targets         *TargetSnapshot
	RequestedEffect Effect
	A               []Identifier
	U               []Identifier
	E               []Identifier
	F               []Identifier
	Reasons         []Violation
	ObservedAt      UtcTimestamp
	ExpiresAt       UtcTimestamp
}

// LeaseDecision describes the requested expiry behavior and the observed state separately.
type LeaseDecision struct {
	RequiredChange     *pb.LeaseOnExpiry_Value
	Observed           *OperationStatus
	EnforcementExpired bool
	Reason             string
}

// RecoveryDecision records suppression and an optional authorized replacement plan.
type RecoveryDecision struct {
	RecoveryEpoch     UInt64
	SuppressedDigests []Digest
	RequiredChange    *CandidatePlan
	Observed          *OperationStatus
	Reason            string
}

type RolloutPhase string

const (
	RolloutVerified  RolloutPhase = "Verified"
	RolloutStaged    RolloutPhase = "Staged"
	RolloutAudit     RolloutPhase = "Audit"
	RolloutCanary    RolloutPhase = "Canary"
	RolloutEnforcing RolloutPhase = "Enforcing"
	RolloutDegraded  RolloutPhase = "Degraded"
	RolloutRetiring  RolloutPhase = "Retiring"
	RolloutRetired   RolloutPhase = "Retired"
	RolloutRejected  RolloutPhase = "Rejected"
)

func (p RolloutPhase) Validate() error {
	switch p {
	case RolloutVerified, RolloutStaged, RolloutAudit, RolloutCanary, RolloutEnforcing, RolloutDegraded, RolloutRetiring, RolloutRetired, RolloutRejected:
		return nil
	default:
		return fmt.Errorf("unknown rollout phase %q", p)
	}
}
func (p RolloutPhase) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(p))
}
func (p *RolloutPhase) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	candidate := RolloutPhase(value)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*p = candidate
	return nil
}

type RolloutDecision struct {
	NextPhase     *RolloutPhase
	ObservedPhase RolloutPhase
	Reason        string
}

// InterfaceName preserves the names in plugin-api section 3.
type InterfaceName string

const (
	InterfaceFeed            InterfaceName = "Feed"
	InterfaceInventory       InterfaceName = "Inventory"
	InterfaceAnalyzer        InterfaceName = "Analyzer"
	InterfaceDetector        InterfaceName = "Detector"
	InterfaceEnforcer        InterfaceName = "Enforcer"
	InterfaceValidator       InterfaceName = "Validator"
	InterfaceEnricher        InterfaceName = "Enricher"
	InterfaceExporter        InterfaceName = "Exporter"
	InterfaceResponder       InterfaceName = "Responder"
	InterfaceProgramProvider InterfaceName = "ProgramProvider"
)

func (v InterfaceName) Validate() error {
	switch v {
	case InterfaceFeed, InterfaceInventory, InterfaceAnalyzer, InterfaceDetector, InterfaceEnforcer, InterfaceValidator, InterfaceEnricher, InterfaceExporter, InterfaceResponder, InterfaceProgramProvider:
		return nil
	default:
		return fmt.Errorf("unknown interface %q", v)
	}
}
func (v InterfaceName) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}
func (v *InterfaceName) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	candidate := InterfaceName(value)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*v = candidate
	return nil
}
