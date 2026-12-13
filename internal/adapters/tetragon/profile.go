// Package tetragon provides fixed policies for enrolled observation targets.
package tetragon

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"k8s.io/apimachinery/pkg/util/validation"
)

var uuid = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var fullID = regexp.MustCompile(`^containerd://[a-f0-9]{64}$`)
var ownerID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var hash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var podName = regexp.MustCompile(`^tetragon-[a-z0-9-]{1,48}$`)

const (
	namespace       = "vm37"
	nodeName        = "vm37-node"
	workload        = "vm37-observer"
	kind            = "TracingPolicyNamespaced"
	apiVersion      = "cilium.io/v1alpha1"
	ownerAnnotation = "vetomesh.security.example/observation-owner"
	policies        = "/apis/cilium.io/v1alpha1/namespaces/vm37/tracingpoliciesnamespaced"
	nodeLabel       = "kubernetes.io/hostname"
	workloadLabel   = "vetomesh-observe"
	workloadSlot    = "target"
	sensorSlot      = "tetragon"
	// No actions or syscall arguments. Tetragon reports this tracepoint in monitor_only mode.
	specJSON = `{"nodeSelector":{"matchLabels":{"kubernetes.io/hostname":"vm37-node"}},"podSelector":{"matchLabels":{"vetomesh-observe":"vm37"}},"containerSelector":{"matchLabels":{"name":"target"}},"tracepoints":[{"subsystem":"syscalls","event":"sys_enter_getpid"}]}`
)

// Enrollment is provisioned by the administrator before the operation starts.
type Enrollment struct {
	Owner, NodeUID, BootID, PodUID, ContainerID                 string
	SensorPodName, SensorPodUID, SensorContainerID, TetraSHA256 string
	Worker                                                      *WorkerProfile     `json:",omitempty"`
	WorkerGuards                                                *WorkerScopeGuards `json:",omitempty"`
	WorkerSensor                                                *WorkerSensorPins  `json:",omitempty"`
}

// WorkerSensorPins identifies the original daemon process image and Unix socket.
type WorkerSensorPins struct {
	ExecutableDigest          string
	SocketDevice, SocketInode uint64
}

func (p *WorkerSensorPins) Valid() bool {
	return p != nil && p.SocketInode != 0 && validSHA256(p.ExecutableDigest)
}

// PolicyName is a public registration tag, independent of the Kubernetes create receipt.
func (e Enrollment) PolicyName() string {
	if e.Worker != nil {
		tag := sha256.Sum256([]byte("vetomesh/enrolled-worker/policy/v1\n" + e.Worker.WorkloadNamespace + "\n" + e.Owner))
		return fmt.Sprintf("vetomesh-observe-%x", tag[:12])
	}
	tag := sha256.Sum256([]byte("vm37/policy/v1\n" + e.Owner))
	return fmt.Sprintf("vm37-observe-%x", tag[:12])
}

func (e Enrollment) policyNamespace() string {
	if e.Worker != nil {
		return e.Worker.WorkloadNamespace
	}
	return namespace
}

func (e Enrollment) policyCollection() string {
	if e.Worker != nil {
		return "/apis/cilium.io/v1alpha1/namespaces/" + e.Worker.WorkloadNamespace + "/tracingpoliciesnamespaced"
	}
	return policies
}

type metadata struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	DeletionTimestamp *string           `json:"deletionTimestamp,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
}

type policy struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   metadata       `json:"metadata"`
	Spec       map[string]any `json:"spec"`
}

func manifest(e Enrollment) *policy {
	p := &policy{APIVersion: apiVersion, Kind: kind, Metadata: metadata{Name: e.PolicyName(), Namespace: e.policyNamespace(), Annotations: map[string]string{ownerAnnotation: e.Owner}}}
	if err := json.Unmarshal([]byte(specJSON), &p.Spec); err != nil {
		panic(err)
	}
	if e.Worker != nil {
		p.Spec["nodeSelector"] = map[string]any{"matchLabels": map[string]any{nodeLabel: e.Worker.NodeHostnameLabel, WorkerNodeReservationLabel: e.Owner}}
		p.Spec["podSelector"] = map[string]any{"matchLabels": map[string]any{workloadLabel: e.Worker.WorkloadLabel, WorkerPodReservationLabel: e.Owner}}
	}
	return p
}

// CompilePolicy emits the fixed action-free observation for this enrollment.
func (e Enrollment) CompilePolicy() ([]byte, error) {
	if !ownerID.MatchString(e.Owner) {
		return nil, errors.New("invalid enrolled observation owner")
	}
	if e.Worker != nil {
		if err := e.Worker.Validate(); err != nil {
			return nil, err
		}
	}
	return json.Marshal(manifest(e))
}

// CompileObservationPolicy serializes the same action-free namespaced object
// used by the vm37 owner. Compiling never contacts Kubernetes or the backend.
func CompileObservationPolicy(owner string) ([]byte, error) {
	return Enrollment{Owner: owner}.CompilePolicy()
}

// ValidObservationTarget checks the identifiers accepted by the vm37 owner.
func ValidObservationTarget(owner, node, boot, pod, container string) bool {
	return ownerID.MatchString(owner) && uuid.MatchString(node) && uuid.MatchString(boot) && uuid.MatchString(pod) && fullID.MatchString(container)
}

func (e Enrollment) Validate() error {
	if !ValidObservationTarget(e.Owner, e.NodeUID, e.BootID, e.PodUID, e.ContainerID) ||
		!uuid.MatchString(e.SensorPodUID) || !fullID.MatchString(e.SensorContainerID) {
		return errors.New("invalid or incomplete observation enrollment")
	}
	if e.Worker == nil {
		if !podName.MatchString(e.SensorPodName) || !hash.MatchString(e.TetraSHA256) || e.WorkerGuards != nil || e.WorkerSensor != nil {
			return errors.New("invalid or incomplete observation enrollment")
		}
		return nil
	}
	if len(validation.IsDNS1123Subdomain(e.SensorPodName)) != 0 || e.SensorPodUID == e.PodUID || e.SensorContainerID == e.ContainerID || !e.WorkerSensor.Valid() {
		return errors.New("invalid worker sensor enrollment")
	}
	return e.validateGuards()
}

func (e Enrollment) SnapshotDigest() domain.Digest {
	if e.Worker != nil {
		if e.WorkerGuards != nil {
			g := *e.WorkerGuards
			g.NotBefore, g.ValidUntil, g.Signature = time.Time{}, time.Time{}, nil
			e.WorkerGuards = &g
		}
		encoded, _ := json.Marshal(e)
		native, _ := json.Marshal(manifest(e))
		guards := e.scopeGuards()
		guardManifest, _ := marshalScopeGuards(guards)
		return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("vetomesh/observe/worker/crd/v2\n"+string(native)+"\n"+string(encoded)+"\n"+string(guardManifest))))
	}
	encoded, _ := json.Marshal(e)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("vm37/observe/crd/v1\n"+specJSON+"\n"), encoded...)))
}
