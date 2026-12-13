package v1alpha1_test

import (
	"encoding/json"
	"strings"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestDeploymentDeepCopySeparatesIntentAndStatus(t *testing.T) {
	original := &api.MitigationDeployment{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"tenant": "a"}},
		Spec: api.MitigationDeploymentSpec{
			Targets: api.TargetSelector{Namespaces: []string{"workloads"}, Workloads: metav1.LabelSelector{MatchLabels: map[string]string{"app": "service"}}},
			Restart: api.RestartPolicy{AllowedActions: []string{"rollout"}},
			Failure: api.FailurePolicy{ActiveLease: &api.ABIRecord[*pb.Lease]{Message: &pb.Lease{DurationMs: proto.Uint32(60000)}}},
		},
		Status: api.MitigationDeploymentStatus{Conditions: []metav1.Condition{{Type: "Ready", Reason: "Pending"}}},
	}
	copy := original.DeepCopyObject().(*api.MitigationDeployment)
	copy.Labels["tenant"] = "b"
	copy.Spec.Targets.Namespaces[0] = "other"
	copy.Spec.Targets.Workloads.MatchLabels["app"] = "other"
	copy.Spec.Restart.AllowedActions[0] = "other"
	*copy.Spec.Failure.ActiveLease.Message.DurationMs = 1
	copy.Status.Conditions[0].Reason = "Changed"
	if original.Labels["tenant"] != "a" || original.Spec.Targets.Namespaces[0] != "workloads" || original.Spec.Targets.Workloads.MatchLabels["app"] != "service" || original.Spec.Restart.AllowedActions[0] != "rollout" || original.Spec.Failure.ActiveLease.Message.GetDurationMs() != 60000 || original.Status.Conditions[0].Reason != "Pending" {
		t.Fatal("DeepCopy aliases original intent or status")
	}
}

func TestBindingAndResourceListsDeepCopy(t *testing.T) {
	original := &api.MitigationBindingList{Items: []api.MitigationBinding{{Spec: api.MitigationBindingSpec{Node: &api.ABIRecord[*pb.NodeIdentity]{Message: &pb.NodeIdentity{BootId: proto.String("boot-a")}}}, Status: api.MitigationBindingStatus{Operation: &api.ABIRecord[*pb.OperationStatus]{Message: &pb.OperationStatus{OwnedHandles: []string{"owned-a"}}}}}}}
	copy := original.DeepCopyObject().(*api.MitigationBindingList)
	*copy.Items[0].Spec.Node.Message.BootId = "boot-b"
	copy.Items[0].Status.Operation.Message.OwnedHandles[0] = "owned-b"
	if original.Items[0].Spec.Node.Message.GetBootId() != "boot-a" || original.Items[0].Status.Operation.Message.OwnedHandles[0] != "owned-a" {
		t.Fatal("nested binding list aliases original")
	}
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"MitigationDeployment", "MitigationDeploymentList", "MitigationBinding", "MitigationBindingList", "NodeCapability", "NodeCapabilityList", "PluginRegistration", "PluginRegistrationList"} {
		if _, err := scheme.New(api.SchemeGroupVersion.WithKind(kind)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScenarioReferenceRequiresOneSource(t *testing.T) {
	pinned := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	channel := &api.SignedChannelReference{ID: "stable", SignerPolicyID: "release-signers"}
	for _, reference := range []api.ScenarioReference{{}, {PinnedDigest: &pinned, SignedChannel: channel}} {
		if reference.Validate() == nil {
			t.Fatal("accepted ambiguous scenario ownership")
		}
	}
	if err := (api.ScenarioReference{PinnedDigest: &pinned}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesJSONPreservesABIUint64AndEnums(t *testing.T) {
	id := "b159ad8e-6c8c-4e8a-b57e-ed4455d7ed94"
	original := api.MitigationBinding{
		Spec: api.MitigationBindingSpec{AdaptationScope: domain.NodeRuntime, RequiredEffect: domain.Observe},
		Status: api.MitigationBindingStatus{Operation: &api.ABIRecord[*pb.OperationStatus]{Message: &pb.OperationStatus{
			TransactionId: proto.String(id), BindingId: proto.String(id), State: pb.OperationState_UNKNOWN.Enum(),
			DesiredGeneration: proto.Uint64(18446744073709551615), ObservedGeneration: proto.Uint64(0), FencingEpoch: proto.Uint64(0), RecoveryEpoch: proto.Uint64(0),
			Node:       &pb.NodeIdentity{ClusterUid: proto.String(id), NodeUid: proto.String(id), BootId: proto.String(id)},
			ObservedAt: proto.String("2026-12-03T10:00:00Z"), CoverageState: pb.CoverageState_UNKNOWN.Enum(), LeaseState: pb.LeaseState_UNKNOWN.Enum(),
		}}},
	}
	data, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"desired_generation":"18446744073709551615"`) || !strings.Contains(string(data), `"state":"UNKNOWN"`) {
		t.Fatalf("resource changed ABI JSON: %s", data)
	}
	var decoded api.MitigationBinding
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Status.Operation.Message.GetDesiredGeneration() != 18446744073709551615 {
		t.Fatal("resource lost uint64 precision")
	}
}

func TestCapabilityAndRegistrationDeepCopy(t *testing.T) {
	capability := &api.NodeCapability{Status: api.NodeCapabilityStatus{Snapshot: &api.ABIRecord[*pb.CapabilitySnapshot]{Message: &pb.CapabilitySnapshot{Facts: []*pb.CapabilityFact{{Reason: proto.String("missing hook")}}}}}}
	copy := capability.DeepCopy()
	*copy.Status.Snapshot.Message.Facts[0].Reason = "changed"
	if capability.Status.Snapshot.Message.Facts[0].GetReason() != "missing hook" {
		t.Fatal("capability copy aliases facts")
	}
	registration := &api.PluginRegistration{Spec: api.PluginRegistrationSpec{Interfaces: []domain.InterfaceName{domain.InterfaceFeed}}, Status: api.PluginRegistrationStatus{LastProbe: &api.ABIRecord[*pb.CapabilitySnapshot]{Message: &pb.CapabilitySnapshot{Identity: &pb.Identity{PluginId: proto.String("feed")}}}}}
	registeredCopy := registration.DeepCopy()
	registeredCopy.Spec.Interfaces[0] = domain.InterfaceEnforcer
	*registeredCopy.Status.LastProbe.Message.Identity.PluginId = "other"
	if registration.Spec.Interfaces[0] != domain.InterfaceFeed || registration.Status.LastProbe.Message.Identity.GetPluginId() != "feed" {
		t.Fatal("registration copy aliases permissions or identity")
	}
}
