package capabilities

import "slices"

// CompatibilityDimensions completes the measured workload tuple alongside
// BuildFingerprint. The values alone do not authenticate the measurement.
type CompatibilityDimensions struct {
	KubernetesVersion, BackendName, BackendVersion, AdapterVersion string
	WorkloadImageDigest, ApplicationBuildID, StartupGate           string
	ActiveLSMChain, PersistentPolicyCapabilities                   []string
}

// Equal compares strings exactly and preserves the order of both lists.
func (d CompatibilityDimensions) Equal(other CompatibilityDimensions) bool {
	return d.KubernetesVersion == other.KubernetesVersion && d.BackendName == other.BackendName &&
		d.BackendVersion == other.BackendVersion && d.AdapterVersion == other.AdapterVersion &&
		d.WorkloadImageDigest == other.WorkloadImageDigest && d.ApplicationBuildID == other.ApplicationBuildID &&
		d.StartupGate == other.StartupGate && slices.Equal(d.ActiveLSMChain, other.ActiveLSMChain) &&
		slices.Equal(d.PersistentPolicyCapabilities, other.PersistentPolicyCapabilities)
}

// MatchesListFacts checks definite membership claims against the complete
// measured lists. Configured LSMs make no assertion about the active chain.
func (d CompatibilityDimensions) MatchesListFacts(facts []CapabilityFact) bool {
	for _, f := range facts {
		var values []string
		switch f.ID.Kind {
		case ActiveLSM:
			values = d.ActiveLSMChain
		case Persistence:
			values = d.PersistentPolicyCapabilities
		default:
			continue
		}
		present := slices.Contains(values, f.ID.Name)
		if f.State == Supported && !present || f.State == Unsupported && present {
			return false
		}
	}
	return true
}
