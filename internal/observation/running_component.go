package observation

import (
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

type ObservedComponentTarget struct {
	TenantID       string `json:"tenantId"`
	ClusterUID     string `json:"enrolledClusterUid"`
	APIServerKey   string `json:"apiServerKeyDigest"`
	NodeUID        string `json:"nodeUid"`
	BootID         string `json:"bootId"`
	PodUID         string `json:"podUid"`
	Slot           string `json:"slot"`
	ContainerID    string `json:"containerId"`
	SandboxID      string `json:"sandboxId"`
	ManifestDigest string `json:"manifestDigest,omitempty"`
	PID            int32  `json:"pid"`
	StartTicks     uint64 `json:"startTicks"`
}

// RunningComponentResult reports one live file backing an executable or a mapped shared object. It is
// an unsigned local observation and has no independent replay authority.
type RunningComponentResult struct {
	Scope                      string                          `json:"scope"`
	State                      domain.ApplicabilityStatus      `json:"state"`
	Reason                     string                          `json:"reason"`
	Target                     *ObservedComponentTarget        `json:"target,omitempty"`
	VendorScope                *inventory.ComponentVendorScope `json:"vendorScope,omitempty"`
	ExecutableDigest           string                          `json:"executableDigest,omitempty"`
	SharedObjectDigest         string                          `json:"sharedObjectDigest,omitempty"`
	MountEvidence              *ObservedComponentMount         `json:"mountEvidence,omitempty"`
	ImageEvidence              *ObservedDirectComponentImage   `json:"imageEvidence,omitempty"`
	VendorStatementDigest      string                          `json:"vendorStatementDigest,omitempty"`
	Build                      *inventory.ComponentBuild       `json:"build,omitempty"`
	ObservedAt                 *time.Time                      `json:"observedAt,omitempty"`
	ExpiresAt                  *time.Time                      `json:"expiresAt,omitempty"`
	AgeMillis                  *int64                          `json:"ageMillis,omitempty"`
	ReplacementLineageVerified bool                            `json:"replacementLineageVerified"`
	RetirementAuthorized       bool                            `json:"retirementAuthorized"`
	ActivationAuthorized       bool                            `json:"activationAuthorized"`
}

// ObservedDirectComponentImage records the requested descriptor, qualified
// current views and runtime-observed config for the measured executable.
type ObservedDirectComponentImage struct {
	Binding               string `json:"binding"`
	RequestedImage        string `json:"requestedImage"`
	RuntimeRequestedImage string `json:"runtimeRequestedImage"`
	KubernetesImageID     string `json:"kubernetesImageId"`
	RuntimeImageRef       string `json:"runtimeImageRef"`
	RuntimeConfigDigest   string `json:"runtimeConfigDigest"`
	Platform              string `json:"platform"`
}

type ObservedComponentMount struct {
	Filesystem   string    `json:"filesystem"`
	ImageDigest  string    `json:"imageDigest"`
	Device       uint64    `json:"device"`
	MountID      uint64    `json:"mountId"`
	RootInode    uint64    `json:"rootInode"`
	MemberInode  uint64    `json:"memberInode"`
	DiskSequence uint64    `json:"diskSequence"`
	ObservedAt   time.Time `json:"observedAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

func UnknownRunningComponent(reason string) RunningComponentResult {
	return RunningComponentResult{Scope: "RUNNING_EXECUTABLE_BACKING_ARTIFACT", State: domain.ApplicabilityUnknown, Reason: reason}
}

func unknownMappedComponent(reason string) RunningComponentResult {
	r := UnknownRunningComponent(reason)
	r.Scope = "RUNNING_SHARED_OBJECT_BACKING_ARTIFACT"
	return r
}
