package qualification

import (
	"errors"
	"fmt"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/response"
)

const maxNetworkReportBytes = 4 << 10

type networkReport struct {
	Version        string `json:"version"`
	NetworkAdapter string `json:"networkAdapter"`
	Paths          struct {
		PodIPv4  *networkFlowReport `json:"podIPv4,omitempty"`
		PodIPv6  *networkFlowReport `json:"podIPv6,omitempty"`
		HostIPv4 *networkFlowReport `json:"hostIPv4,omitempty"`
		HostIPv6 *networkFlowReport `json:"hostIPv6,omitempty"`
	} `json:"paths"`
}

type networkFlowReport struct {
	NewIngress         string `json:"newIngress,omitempty"`
	NewEgress          string `json:"newEgress,omitempty"`
	EstablishedIngress string `json:"establishedIngress,omitempty"`
	EstablishedEgress  string `json:"establishedEgress,omitempty"`
}

func checkNetworkCase(adapter string, raw []byte, result CaseResult) (CaseResult, error) {
	if adapter == "" {
		return CaseResult{}, errors.New("executed P0-13 requires a network adapter in the qualification scope")
	}
	if len(raw) > maxNetworkReportBytes {
		return CaseResult{}, errors.New("P0-13 network report exceeds 4 KiB")
	}
	report, err := Decode[networkReport](raw)
	if err != nil {
		return CaseResult{}, fmt.Errorf("invalid P0-13 network report: %w", err)
	}
	if report.Version != Version || report.NetworkAdapter != adapter {
		return CaseResult{}, errors.New("P0-13 network report version or adapter does not match the qualification scope")
	}
	var paths response.NetworkPaths
	for _, path := range [...]struct {
		report *networkFlowReport
		target *response.NetworkFlows
	}{
		{report.Paths.PodIPv4, &paths.PodIPv4}, {report.Paths.PodIPv6, &paths.PodIPv6},
		{report.Paths.HostIPv4, &paths.HostIPv4}, {report.Paths.HostIPv6, &paths.HostIPv6},
	} {
		if err := path.report.read(path.target); err != nil {
			return CaseResult{}, err
		}
	}
	if paths.Verification() == pb.ResponseVerification_FAILED {
		result.Status, result.Reason = Fail, "observed payload delivery disproves isolation"
		return result, nil
	}
	for _, assertion := range result.Assertions {
		if assertion.Finding == "VIOLATED" {
			result.Status, result.Reason = Fail, "required network assertion "+assertion.ID+" was violated"
			return result, nil
		}
	}
	result.Status = Blocked
	switch response.NetworkAdapterCapability(adapter).State {
	case capabilities.Unsupported:
		result.Reason = "network adapter capability is UNSUPPORTED in this build"
	case capabilities.Unknown:
		result.Reason = "network adapter capability is UNKNOWN and observations do not verify isolation"
	default:
		result.Reason = "network observations do not verify isolation"
	}
	return result, nil
}

func (flow *networkFlowReport) read(target *response.NetworkFlows) error {
	if flow == nil {
		return nil
	}
	for _, probe := range [...]struct {
		state  string
		target *response.PayloadObservation
	}{
		{flow.NewIngress, &target.NewIngress}, {flow.NewEgress, &target.NewEgress},
		{flow.EstablishedIngress, &target.EstablishedIngress}, {flow.EstablishedEgress, &target.EstablishedEgress},
	} {
		switch probe.state {
		case "", "UNMEASURED":
			*probe.target = response.Unmeasured
		case "NO_PAYLOAD_OBSERVED":
			*probe.target = response.NoPayloadObserved
		case "PAYLOAD_DELIVERED":
			*probe.target = response.PayloadDelivered
		default:
			return errors.New("unknown probe outcome in P0-13 network report")
		}
	}
	return nil
}
