package observation

import (
	"k8s.io/apimachinery/pkg/util/validation"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

// RegistryMeasurements records partial observations. Each field has a fixed
// measurement source. The signed release selection supplies none of the values.
type RegistryMeasurements struct {
	KernelBuildID, KernelConfigDigest, CgroupVersion capabilities.HostFact[string]
	KubernetesStatus                                 string
	Kubernetes                                       *RegistryKubernetes `json:",omitempty"`
}

type RegistryKubernetes struct {
	APIServerVersion, NodeRevision, PodRevision, LeaseRevision string
	ServerKeyDigest, WorkloadImageDigest                       string
	LeaseUntil                                                 time.Time
	Sensor                                                     *RegistrySensor `json:",omitempty"`
}

// RegistrySensor identifies the scoped peer that answered the version RPC.
// Its reported version and image enrollment do not qualify a hook or artifact.
type RegistrySensor struct {
	Name, Version, PodName, PodUID, ContainerID, PodRevision string
}

var sensorContainerID = regexp.MustCompile("^containerd://[a-f0-9]{64}$")
var repoImage = regexp.MustCompile(`^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/)?(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*@(sha256:[0-9a-f]{64})$`)

func imageManifest(ref string) string {
	// CRI and kubelet may return a raw content ID. Its media type is ambiguous.
	if len(ref) > 384 {
		return ""
	}
	parts := repoImage.FindStringSubmatch(strings.TrimPrefix(ref, "docker-pullable://"))
	if len(parts) != 2 {
		return ""
	}
	return parts[1]
}

func validSensorIdentity(name, uid, cid string) bool {
	return len(validation.IsDNS1123Subdomain(name)) == 0 && presenceBoot.MatchString(uid) && sensorContainerID.MatchString(cid)
}

func approvedSensorVersion(v string) bool { return v == "v1.8.0" || v == "1.8.0" }

func (s *RegistrySensor) valid() bool {
	return s == nil || s.Name == "tetragon" && approvedSensorVersion(s.Version) && validSensorIdentity(s.PodName, s.PodUID, s.ContainerID) && exactToken(s.PodRevision)
}

var (
	kernelIDPattern   = regexp.MustCompile("^(?:[a-f0-9]{2}){16,64}$")
	apiVersionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$`)
)

func (m *RegistryMeasurements) missing() []string {
	if m == nil {
		return slices.Clone(platformDimensions)
	}
	return slices.DeleteFunc(slices.Clone(platformDimensions), func(s string) bool {
		switch s {
		case "kernelBuildId":
			return m.KernelBuildID.State == "OBSERVED"
		case "kernelConfigDigest":
			return m.KernelConfigDigest.State == "OBSERVED"
		case "cgroupVersion":
			return m.CgroupVersion.State == "OBSERVED"
		case "kubernetesVersion":
			return m.Kubernetes != nil
		case "backendName", "backendVersion":
			return m.Kubernetes != nil && m.Kubernetes.Sensor != nil
		case "workloadImageDigest":
			return m.Kubernetes != nil && m.Kubernetes.WorkloadImageDigest != ""
		}
		return false
	})
}

func validMeasured(f capabilities.HostFact[string], matches func(string) bool) bool {
	if f.State == "OBSERVED" {
		return f.Reason == "" && matches(f.Value)
	}
	return f.State == "UNKNOWN" && f.Value == "" && slices.Contains([]string{"UNAVAILABLE", "DENIED", "TOO_LARGE", "UNEXPECTED_FILESYSTEM", "UNSUPPORTED_FORMAT", "MALFORMED", "READ_ERROR"}, f.Reason)
}

func (m *RegistryMeasurements) valid(w window) bool {
	if m == nil {
		return true
	}
	if !validMeasured(m.KernelBuildID, kernelIDPattern.MatchString) || !validMeasured(m.KernelConfigDigest, capabilityDigest.MatchString) || !validMeasured(m.CgroupVersion, func(s string) bool { return s == "v1" || s == "v2" }) {
		return false
	}
	k := m.Kubernetes
	if k == nil {
		return m.KubernetesStatus == "UNENROLLED" || m.KubernetesStatus == "UNVERIFIED"
	}
	return m.KubernetesStatus == "OBSERVED" && k.Sensor.valid() && (len(k.APIServerVersion) <= 128 && apiVersionPattern.MatchString(k.APIServerVersion) && exactToken(k.NodeRevision) && exactToken(k.PodRevision) && exactToken(k.LeaseRevision) && capabilityDigest.MatchString(k.ServerKeyDigest) && (k.WorkloadImageDigest == "" || capabilityDigest.MatchString(k.WorkloadImageDigest)) && w.observedAt.Before(k.LeaseUntil) && !w.expiresAt.After(k.LeaseUntil))
}
