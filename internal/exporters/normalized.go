package exporters

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
)

const (
	ECSProfile  = "ecs-9.5-v1"
	OCSFProfile = "ocsf-1.10-v1"
	ecsVersion  = "9.5.0"
	ocsfVersion = "1.10.0"
)

// NativeReference identifies exact input bytes in the administrator's local
// content store. The digest is shared across mappings of the same encoding.
type NativeReference struct {
	Digest    string `json:"digest"`
	Encoding  string `json:"encoding"`
	SizeBytes int    `json:"size_bytes"`
}

func Reference(source []byte, encoding string) NativeReference {
	return NativeReference{Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(source)), Encoding: encoding, SizeBytes: len(source)}
}

type streamIdentity struct {
	TenantID        string `json:"tenant_id"`
	ClusterUID      string `json:"cluster_uid"`
	NodeUID         string `json:"node_uid"`
	BootID          string `json:"boot_id"`
	AgentInstanceID string `json:"agent_instance_id"`
	Sequence        string `json:"sequence"`
}

type workloadIdentity struct {
	podIdentity
	Namespace string `json:"namespace"`
	OwnerUID  string `json:"owner_uid,omitempty"`
}

type podIdentity struct {
	PodUID      string `json:"pod_uid"`
	ContainerID string `json:"container_id"`
	ImageDigest string `json:"image_digest"`
	CgroupID    string `json:"cgroup_id"`
}

type processIdentity struct {
	Scope          string       `json:"scope"`
	HostPID        uint32       `json:"host_pid"`
	NamespacePID   uint32       `json:"namespace_pid"`
	PIDNamespaceID string       `json:"pid_namespace_id"`
	StartTimeNS    string       `json:"start_time_ns"`
	ParentEntityID string       `json:"parent_entity_id,omitempty"`
	Workload       *podIdentity `json:"workload,omitempty"`
}

type factQualification struct {
	ObservedFact       string `json:"observed_fact"`
	CorrelationQuality string `json:"correlation_quality"`
	Phase              string `json:"phase"`
	EffectiveMode      string `json:"effective_mode"`
	Outcome            string `json:"outcome"`
}

type deliveryObservation struct {
	ReceiptStage    string `json:"receipt_stage"`
	RetryCount      uint32 `json:"retry_count"`
	GapCount        int    `json:"gap_count"`
	SourceLossTotal string `json:"source_loss_total"`
	BufferDropTotal string `json:"buffer_drop_total"`
	WALDropTotal    string `json:"wal_drop_total"`
}

type nativeProjection struct {
	Profile            string              `json:"profile"`
	NativeVersion      string              `json:"native_version"`
	Source             NativeReference     `json:"source"`
	Stream             streamIdentity      `json:"stream"`
	ObservedAt         string              `json:"observed_at"`
	KernelMonotonicNS  string              `json:"kernel_monotonic_ns"`
	ClockUncertaintyNS string              `json:"clock_uncertainty_ns"`
	Fact               factQualification   `json:"fact"`
	Delivery           deliveryObservation `json:"source_delivery"`
	Workload           *workloadIdentity   `json:"workload,omitempty"`
	Process            *processIdentity    `json:"process,omitempty"`
	Collector          *collectorEvidence  `json:"collector,omitempty"`
}

func projectNative(event *pb.NativeEnvelope, profile string, source NativeReference) nativeProjection {
	node, timing, evidence := event.GetNode(), event.GetTime(), event.GetEvidence()
	delivery, policy := event.GetDelivery(), event.GetPolicy()
	loss := delivery.GetLossCounters()
	decimal := func(value uint64) string { return strconv.FormatUint(value, 10) }
	out := nativeProjection{
		Profile: profile, NativeVersion: event.GetSchemaVersion(), Source: source,
		Stream: streamIdentity{
			TenantID: event.GetTenantId(), ClusterUID: node.GetClusterUid(), NodeUID: node.GetNodeUid(),
			BootID: node.GetBootId(), AgentInstanceID: event.GetAgentInstanceId(), Sequence: decimal(event.GetSequence()),
		},
		ObservedAt: timing.GetObservedAt(), KernelMonotonicNS: decimal(timing.GetKernelMonotonicNs()),
		ClockUncertaintyNS: decimal(timing.GetClockUncertaintyNs()),
		Fact: factQualification{
			ObservedFact: evidence.GetObservedFact().String(), CorrelationQuality: evidence.GetCorrelationQuality().String(),
			Phase: evidence.GetPhase().String(), EffectiveMode: policy.GetEffectiveMode().String(),
			Outcome: "unknown",
		},
		Delivery: deliveryObservation{
			ReceiptStage: delivery.GetReceiptStage().String(), RetryCount: delivery.GetRetryCount(), GapCount: len(delivery.GetGaps()),
			SourceLossTotal: decimal(loss.GetSourceLossTotal()), BufferDropTotal: decimal(loss.GetBufferDropTotal()), WALDropTotal: decimal(loss.GetWalDropTotal()),
		},
	}
	if workload := event.GetWorkload(); workload != nil {
		identity := workload.GetIdentity()
		out.Workload = &workloadIdentity{
			podIdentity: projectPod(identity), Namespace: workload.GetNamespace(), OwnerUID: workload.GetOwnerUid(),
		}
	}
	if process := event.GetProcess(); process != nil {
		identity := process.GetIdentity()
		out.Process = &processIdentity{
			Scope: identity.GetProcessScope().String(), HostPID: identity.GetHostPid(), NamespacePID: process.GetNamespacePid(),
			PIDNamespaceID: decimal(identity.GetPidNamespaceId()), StartTimeNS: decimal(identity.GetStartTimeNs()),
			ParentEntityID: process.GetParentEntityId(),
		}
		if workload := identity.GetWorkload(); workload != nil {
			identity := projectPod(workload)
			out.Process.Workload = &identity
		}
	}
	return out
}

func projectPod(workload *pb.WorkloadIdentity) podIdentity {
	return podIdentity{
		PodUID: workload.GetPodUid(), ContainerID: workload.GetContainerId(),
		ImageDigest: workload.GetImageDigest(), CgroupID: strconv.FormatUint(workload.GetCgroupId(), 10),
	}
}

// MapNormalized maps one native finding to the named local destination profile.
// The original bytes remain in the administrator's native content store.
func MapNormalized(profile string, source []byte, encoding string) ([]byte, NativeReference, error) {
	if profile != ECSProfile && profile != OCSFProfile {
		return nil, NativeReference{}, errors.New("unsupported normalized export profile")
	}
	event, err := decodeNative(source, encoding)
	if err != nil {
		return nil, NativeReference{}, err
	}
	ref := Reference(source, encoding)
	raw, err := mapNormalized(event, projectNative(event, profile, ref))
	if err != nil {
		return nil, NativeReference{}, err
	}
	return raw, ref, nil
}

func mapNormalized(event *pb.NativeEnvelope, projection nativeProjection) ([]byte, error) {
	var output map[string]any
	switch projection.Profile {
	case ECSProfile:
		output = ecsObservation(event.GetEventId(), projection)
	case OCSFProfile:
		var err error
		output, err = ocsfObservation(event.GetEventId(), projection)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported normalized export profile")
	}
	return json.Marshal(output)
}

func ecsObservation(id string, data nativeProjection) map[string]any {
	out := map[string]any{
		"@timestamp": data.ObservedAt,
		"ecs":        map[string]string{"version": ecsVersion},
		"event": map[string]string{
			"id": id, "kind": "event", "module": "vetomesh",
			"action": data.Fact.ObservedFact, "outcome": "unknown",
		},
		"host": map[string]any{
			"id": data.Stream.NodeUID, "boot": map[string]string{"id": data.Stream.BootID},
		},
		"vetomesh": data,
	}
	if data.Process != nil {
		out["process"] = map[string]uint32{"pid": data.Process.HostPID}
	}
	if data.Workload != nil {
		out["container"] = map[string]string{"id": data.Workload.ContainerID}
	} else if data.Process != nil && data.Process.Workload != nil {
		out["container"] = map[string]string{"id": data.Process.Workload.ContainerID}
	}
	return out
}

func ocsfObservation(id string, data nativeProjection) (map[string]any, error) {
	observed, err := time.Parse(time.RFC3339Nano, data.ObservedAt)
	if err != nil {
		return nil, errors.New("invalid native observation timestamp")
	}
	return map[string]any{
		"category_uid": 2, "class_uid": 2004, "activity_id": 1, "type_uid": 200401,
		"severity_id": 0, "time": observed.UnixMilli(),
		"metadata": map[string]any{
			"version": ocsfVersion, "original_event_uid": id, "tenant_uid": data.Stream.TenantID,
			"product": map[string]string{"name": "VetoMesh"},
		},
		"finding_info": map[string]any{"uid": id, "created_time": observed.UnixMilli()},
		"unmapped":     map[string]any{"vetomesh": data},
	}, nil
}
