// Package replacement authenticates one observed Kubernetes workload replacement.
package replacement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

const MaxFrame = 16 << 10

const signingDomain = "vetomesh-observed-replacement-v1\x00"

type Kind string

const (
	Original  Kind = "ORIGINAL"
	Terminal  Kind = "TERMINAL"
	Successor Kind = "SUCCESSOR"
)

var (
	ErrScope          = errors.New("replacement enrollment or evidence scope does not match")
	ErrAuthentication = errors.New("replacement evidence authentication failed")
	ErrStale          = errors.New("replacement evidence is outside its original recording window")
	ErrOverlap        = errors.New("original and successor process lifetimes overlap or cannot be ordered")
	ErrIdentity       = errors.New("replacement process identities conflict")
	uuid              = regexp.MustCompile("^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
	digest            = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	tenant            = regexp.MustCompile("^[a-z][a-z0-9]*([._-][a-z0-9]+)*$")
	runtimeID         = regexp.MustCompile("^[a-f0-9]{64}$")
)

type Image struct {
	Reference    string
	ConfigDigest string
	VendorDigest string
	SourceKey    []byte
}

// Scope is pinned by an independent administrator before the original acquisition.
// Generation is the fleet deployment generation. WorkloadGeneration is the
// original Kubernetes apps/v1 Deployment generation.
type Scope struct {
	TenantID, ClusterUID, DeploymentUID, WorkloadUID, TransitionID string
	Namespace, Workload, Slot, NodeUID, BootID, APIKeyDigest       string
	Generation, WorkloadGeneration, ControllerEpoch, RecoveryEpoch int64
	ClockSkewMillis                                                int64
	VendorScope                                                    inventory.ComponentVendorScope
	VendorKey, CensusKey                                           []byte
	Original, Successor                                            Image
}

func (s Scope) Digest() (string, error) {
	for _, value := range []string{s.ClusterUID, s.DeploymentUID, s.WorkloadUID, s.TransitionID, s.NodeUID, s.BootID} {
		if !uuid.MatchString(value) {
			return "", ErrScope
		}
	}
	if !tenant.MatchString(s.TenantID) || len(s.TenantID) > 128 ||
		len(validation.IsDNS1123Label(s.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(s.Workload)) != 0 ||
		len(validation.IsDNS1123Label(s.Slot)) != 0 || !digest.MatchString(s.APIKeyDigest) ||
		s.Generation <= 0 || s.WorkloadGeneration <= 0 || s.WorkloadGeneration == math.MaxInt64 || s.ControllerEpoch <= 0 || s.RecoveryEpoch < 0 ||
		s.ClockSkewMillis < 0 || s.ClockSkewMillis > 1000 || !s.VendorScope.Valid() || s.VendorScope.Architecture != "amd64" ||
		!signatures.ValidEd25519Key(s.VendorKey) || !signatures.ValidEd25519Key(s.CensusKey) || !s.Original.valid() || !s.Successor.valid() ||
		s.Original.Reference == s.Successor.Reference || s.Original.VendorDigest == s.Successor.VendorDigest ||
		bytes.Equal(s.Original.SourceKey, s.Successor.SourceKey) || bytes.Equal(s.Original.SourceKey, s.VendorKey) ||
		bytes.Equal(s.Successor.SourceKey, s.VendorKey) || bytes.Equal(s.CensusKey, s.VendorKey) ||
		bytes.Equal(s.CensusKey, s.Original.SourceKey) || bytes.Equal(s.CensusKey, s.Successor.SourceKey) {
		return "", ErrScope
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return Digest(raw), nil
}

func (i Image) valid() bool {
	name, image, ok := strings.Cut(i.Reference, "@")
	// The installed direct-image verifier checks the complete repository and
	// descriptor. Intake additionally requires an exact enrolled immutable ref.
	return ok && len(name) > 0 && len(name) <= 255 && strings.Contains(name, "/") &&
		len(strings.Fields(name)) == 1 && !strings.Contains(name, "\\") && digest.MatchString(image) &&
		digest.MatchString(i.ConfigDigest) && digest.MatchString(i.VendorDigest) && signatures.ValidEd25519Key(i.SourceKey)
}

func (s Scope) Image(kind Kind) Image {
	if kind == Successor {
		return s.Successor
	}
	return s.Original
}

// Evidence is a source-authenticated measurement or exit of the exact pidfd
// retained from the original measurement. Exit timing is a conservative upper
// bound, using the same node boot clock as the successor's start.
type Evidence struct {
	Version          string
	ScopeDigest      string
	Kind             Kind
	AcquiredAt       time.Time
	PodName          string                              `json:",omitempty"`
	RuntimeStartedAt time.Time                           `json:",omitzero"`
	StartLowerBootNS int64                               `json:",omitempty"`
	Result           *observation.RunningComponentResult `json:",omitempty"`
	OriginalDigest   string                              `json:",omitempty"`
	ExitUpperBootNS  int64                               `json:",omitempty"`
}

type signedEvidence struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func Digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func signatureInput(raw []byte) []byte {
	return append([]byte(signingDomain), raw...)
}

// Seal is called by the installed measurement command after actual acquisition.
func Seal(e Evidence, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrAuthentication
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > MaxFrame/2 {
		return nil, ErrScope
	}
	return json.Marshal(signedEvidence{raw, ed25519.Sign(key, signatureInput(raw))})
}

type Verified struct {
	evidence Evidence
	raw      []byte
}

func (v Verified) Evidence() Evidence { return v.evidence }
func (v Verified) Digest() string     { return Digest(v.raw) }
func (v Verified) Raw() []byte        { return bytes.Clone(v.raw) }

func strict(raw []byte, out any) bool {
	err1, err2 := kjson.UnmarshalStrict(raw, out)
	return err2 == nil && len(err1) == 0
}

// Open takes all verification keys from the pinned scope. The frame carries none.
func Open(raw []byte, scope Scope, kind Kind) (Verified, error) {
	pin, err := scope.Digest()
	if err != nil {
		return Verified{}, err
	}
	if kind != Original && kind != Terminal && kind != Successor {
		return Verified{}, ErrScope
	}
	var signed signedEvidence
	if len(raw) == 0 || len(raw) > MaxFrame || !strict(raw, &signed) || !ed25519.Verify(scope.Image(kind).SourceKey, signatureInput(signed.Payload), signed.Signature) {
		return Verified{}, ErrAuthentication
	}
	var e Evidence
	if !strict(signed.Payload, &e) || e.Version != "v1" || e.Kind != kind || e.ScopeDigest != pin || !utc(e.AcquiredAt) {
		return Verified{}, ErrScope
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, signed.Payload) {
		return Verified{}, ErrScope
	}
	if kind == Terminal {
		if e.Result != nil || e.PodName != "" || !e.RuntimeStartedAt.IsZero() || e.StartLowerBootNS != 0 ||
			!digest.MatchString(e.OriginalDigest) || e.ExitUpperBootNS <= 0 {
			return Verified{}, ErrScope
		}
	} else if !e.matchesMeasurement(scope) {
		return Verified{}, ErrScope
	}
	frame, err := json.Marshal(signed)
	if err != nil {
		return Verified{}, ErrScope
	}
	return Verified{e, frame}, nil
}

func utc(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

func (e Evidence) matchesMeasurement(scope Scope) bool {
	r := e.Result
	if e.OriginalDigest != "" || e.ExitUpperBootNS != 0 || e.StartLowerBootNS <= 0 || !utc(e.RuntimeStartedAt) ||
		len(validation.IsDNS1123Subdomain(e.PodName)) != 0 || r == nil || r.Target == nil || r.ImageEvidence == nil ||
		r.VendorScope == nil || r.ObservedAt == nil || r.ExpiresAt == nil || r.Build == nil {
		return false
	}
	pin := scope.Image(e.Kind)
	target := r.Target
	state := domain.Affected
	if e.Kind == Successor {
		state = domain.Fixed
	}
	cid, ok := strings.CutPrefix(target.ContainerID, "containerd://")
	if r.Scope != "RUNNING_EXECUTABLE_BACKING_ARTIFACT" || r.Reason != "VERIFIED_RUNNING_COMPONENT" || r.State != state ||
		r.ActivationAuthorized || r.RetirementAuthorized || r.ReplacementLineageVerified || r.SharedObjectDigest != "" || r.MountEvidence != nil ||
		*r.VendorScope != scope.VendorScope || r.VendorStatementDigest != pin.VendorDigest ||
		r.Build.State != state || !digest.MatchString(r.ExecutableDigest) || r.Build.Digest != r.ExecutableDigest ||
		target.TenantID != scope.TenantID || target.ClusterUID != scope.ClusterUID || target.APIServerKey != scope.APIKeyDigest ||
		target.NodeUID != scope.NodeUID || target.BootID != scope.BootID || target.Slot != scope.Slot ||
		!uuid.MatchString(target.PodUID) || !ok || !runtimeID.MatchString(cid) || !runtimeID.MatchString(target.SandboxID) ||
		cid == target.SandboxID || target.PID <= 0 || target.StartTicks == 0 || target.ManifestDigest != "" ||
		!utc(*r.ObservedAt) || !utc(*r.ExpiresAt) || r.ExpiresAt.Sub(*r.ObservedAt) > 10*time.Second ||
		r.ObservedAt.Before(e.RuntimeStartedAt) || e.AcquiredAt.Before(*r.ObservedAt) || !e.AcquiredAt.Before(*r.ExpiresAt) {
		return false
	}
	return *r.ImageEvidence == (observation.ObservedDirectComponentImage{
		Binding: "DIRECT_REQUEST_AND_RUNTIME_CONFIG", RequestedImage: pin.Reference, RuntimeRequestedImage: pin.Reference,
		KubernetesImageID: pin.Reference, RuntimeImageRef: pin.Reference, RuntimeConfigDigest: pin.ConfigDigest, Platform: "linux/amd64",
	})
}

// Fresh uses a conservative known clock difference bound between recording and source.
func (v Verified) Fresh(now time.Time, scope Scope) bool {
	skew := time.Duration(scope.ClockSkewMillis) * time.Millisecond
	e := v.evidence
	return e.Result != nil && !now.Add(-skew).Before(e.AcquiredAt) && now.Add(skew).Before(*e.Result.ExpiresAt)
}

// VerifyVendor independently revalidates the signed declared build in the
// source's original acquisition window. It does not extend the local sample.
func (v Verified) VerifyVendor(raw []byte, scope Scope) error {
	e := v.evidence
	if e.Result == nil {
		return ErrScope
	}
	image := scope.Image(e.Kind)
	builds, ok := inventory.VerifyDirectComponentVendor(raw, scope.VendorKey, image.VendorDigest, image.Reference, image.ConfigDigest, scope.VendorScope, *e.Result.ObservedAt)
	if !ok || e.Result.ExpiresAt.After(builds.ExpiresAt()) {
		return ErrAuthentication
	}
	build, ok := builds.Evaluate(e.Result.ExecutableDigest, e.AcquiredAt)
	if !ok || build != *e.Result.Build {
		return ErrAuthentication
	}
	return nil
}

// VerifyTransition checks chronological ordering on the single enrolled boot.
// Equality is ambiguous at process-tick precision.
func VerifyTransition(original, terminal, successor Verified) error {
	o, t, s := original.evidence, terminal.evidence, successor.evidence
	if o.Kind != Original || t.Kind != Terminal || s.Kind != Successor || o.ScopeDigest != t.ScopeDigest ||
		o.ScopeDigest != s.ScopeDigest || t.OriginalDigest != original.Digest() || t.AcquiredAt.Before(o.AcquiredAt) || t.AcquiredAt.After(s.AcquiredAt) ||
		t.ExitUpperBootNS < o.StartLowerBootNS {
		return ErrScope
	}
	old, newTarget := o.Result.Target, s.Result.Target
	if old.PodUID == newTarget.PodUID || old.ContainerID == newTarget.ContainerID || old.SandboxID == newTarget.SandboxID ||
		o.Result.ExecutableDigest == s.Result.ExecutableDigest || old.StartTicks >= newTarget.StartTicks {
		return ErrIdentity
	}
	if s.StartLowerBootNS <= t.ExitUpperBootNS {
		return ErrOverlap
	}
	return nil
}
