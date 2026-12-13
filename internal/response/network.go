package response

import (
	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

// PayloadObservation describes one controlled, in-scope traffic check.
type PayloadObservation uint8

const (
	Unmeasured PayloadObservation = iota
	NoPayloadObserved
	PayloadDelivered
)

// Direction is relative to the selected workload. Established flows were
// open before the quarantine request.
type NetworkFlows struct {
	NewIngress, NewEgress, EstablishedIngress, EstablishedEgress PayloadObservation
}

// NetworkPaths describes traffic between the selected workload and pod or
// host peers. The zero value leaves every path unmeasured.
type NetworkPaths struct {
	PodIPv4, PodIPv6, HostIPv4, HostIPv6 NetworkFlows
}

// Verification checks for a counterexample to isolation. Policy manifests
// and unsuccessful probes cannot establish a verified dataplane outcome.
func (paths NetworkPaths) Verification() pb.ResponseVerification_Value {
	for _, flows := range [...]NetworkFlows{paths.PodIPv4, paths.PodIPv6, paths.HostIPv4, paths.HostIPv6} {
		if flows.NewIngress == PayloadDelivered || flows.NewEgress == PayloadDelivered ||
			flows.EstablishedIngress == PayloadDelivered || flows.EstablishedEgress == PayloadDelivered {
			return pb.ResponseVerification_FAILED
		}
	}
	return pb.ResponseVerification_UNKNOWN
}

// AdapterCapability reports support in this VetoMesh build.
type AdapterCapability struct {
	Name  string
	State capabilities.State
}

// NetworkAdapterCapability reports the two optional response integrations.
// It does not discover software or permissions on a target.
func NetworkAdapterCapability(name string) AdapterCapability {
	switch name {
	case "cilium-explicit-deny", "falco-talon":
		return AdapterCapability{name, capabilities.Unsupported}
	default:
		return AdapterCapability{name, capabilities.Unknown}
	}
}
