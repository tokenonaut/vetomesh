package observation

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

// ProbeGap reports measured local facts plus dimensions without a measured
// Registry B issuer. A negative frame cannot issue a capability receipt.
type ProbeGap struct {
	Status                              string
	Host                                capabilities.HostFacts
	Runtime, CompilerDigest, Tracepoint string
	Missing                             []string
	Measurements                        *RegistryMeasurements `json:",omitempty"`
}

var platformDimensions = []string{
	"provider", "providerMode", "nodeOsImage", "kernelBuildId", "kernelConfigDigest",
	"cgroupVersion", "cniName", "cniVersion", "cniDataplaneMode", "kubernetesVersion",
	"backendName", "backendVersion", "backendBuildDigest", "adapterVersion", "adapterDigest",
	"workloadImageDigest", "applicationBuildId", "startupGate", "persistentPolicyCapabilities",
	"qualifiedHookSupport",
}

type negativeCapability struct {
	Release capabilityRelease
	Gap     ProbeGap
}
type ProbeUnavailable struct {
	Gap     ProbeGap
	started time.Time
}

func (e *ProbeUnavailable) Error() string { return "incomplete measured node capabilities" }

func decodeNegative(data []byte, f runtimeBoundFrame, selection capabilityRelease) (*ProbeUnavailable, bool) {
	var n negativeCapability
	if json.Unmarshal(data, &n) != nil || n.Release != selection || n.Gap.Status != "UNKNOWN" ||
		!n.Gap.Measurements.valid(f.window) || !slices.Equal(n.Gap.Missing, n.Gap.Measurements.missing()) || n.Gap.Host.Scope != "LOCAL_HOST_FACTS" ||
		n.Gap.Host.Status != "PARTIAL" && n.Gap.Host.Status != "COMPLETE" ||
		n.Gap.Host.BootID.State != "OBSERVED" || n.Gap.Host.BootID.Value != f.claim.scope.bootID ||
		n.Gap.Host.StartedAt.Truncate(time.Millisecond).Before(f.window.startedAt) ||
		n.Gap.Host.FinishedAt.Before(n.Gap.Host.StartedAt) || n.Gap.Host.FinishedAt.Truncate(time.Millisecond).After(f.window.observedAt) ||
		!exactToken(n.Gap.Runtime) || !capabilityDigest.MatchString(n.Gap.CompilerDigest) ||
		n.Gap.Tracepoint != "VISIBLE" && n.Gap.Tracepoint != "UNAVAILABLE" {
		return nil, false
	}
	body, err := json.Marshal(n)
	if err != nil || !bytes.Equal(body, data) {
		return nil, false
	}
	return &ProbeUnavailable{Gap: n.Gap, started: f.window.startedAt}, true
}
