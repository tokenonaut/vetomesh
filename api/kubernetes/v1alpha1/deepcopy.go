package v1alpha1

import (
	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	"slices"
)

func (in *MitigationDeployment) DeepCopyInto(out *MitigationDeployment) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	if in.Spec.Scenario.PinnedDigest != nil {
		value := *in.Spec.Scenario.PinnedDigest
		out.Spec.Scenario.PinnedDigest = &value
	}
	if in.Spec.Scenario.SignedChannel != nil {
		value := *in.Spec.Scenario.SignedChannel
		out.Spec.Scenario.SignedChannel = &value
	}
	out.Spec.Targets.ClusterUIDs = slices.Clone(in.Spec.Targets.ClusterUIDs)
	out.Spec.Targets.Pools = slices.Clone(in.Spec.Targets.Pools)
	out.Spec.Targets.Namespaces = slices.Clone(in.Spec.Targets.Namespaces)
	in.Spec.Targets.Workloads.DeepCopyInto(&out.Spec.Targets.Workloads)
	out.Spec.Security.Constraints = slices.Clone(in.Spec.Security.Constraints)
	out.Spec.Restart.AllowedActions = slices.Clone(in.Spec.Restart.AllowedActions)
	if in.Spec.Restart.Window != nil {
		value := *in.Spec.Restart.Window
		out.Spec.Restart.Window = &value
	}
	out.Spec.Rollout.Waves = slices.Clone(in.Spec.Rollout.Waves)
	out.Spec.Rollout.StopCriteria = slices.Clone(in.Spec.Rollout.StopCriteria)
	if in.Spec.Failure.ActiveLease != nil {
		out.Spec.Failure.ActiveLease = in.Spec.Failure.ActiveLease.DeepCopy()
	}
	if in.Spec.Failure.OfflineBaseline != nil {
		out.Spec.Failure.OfflineBaseline = in.Spec.Failure.OfflineBaseline.DeepCopy()
	}
	out.Spec.Admission.RequiredEvidence = slices.Clone(in.Spec.Admission.RequiredEvidence)
	out.Spec.Admission.SignerPolicyIDs = slices.Clone(in.Spec.Admission.SignerPolicyIDs)
	out.Spec.Admission.CompatibilityProfileIDs = slices.Clone(in.Spec.Admission.CompatibilityProfileIDs)
	out.Spec.Retire.Conditions = slices.Clone(in.Spec.Retire.Conditions)
	if in.Status.Phase != nil {
		value := *in.Status.Phase
		out.Status.Phase = &value
	}
	out.Status.Conditions = slices.Clone(in.Status.Conditions)
	out.Status.BindingUIDs = slices.Clone(in.Status.BindingUIDs)
}
func (in *MitigationBinding) DeepCopyInto(out *MitigationBinding) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	if in.Spec.Node != nil {
		out.Spec.Node = in.Spec.Node.DeepCopy()
	}
	if in.Spec.Authorization != nil {
		out.Spec.Authorization = in.Spec.Authorization.DeepCopy()
	}
	if in.Spec.Budgets != nil {
		out.Spec.Budgets = in.Spec.Budgets.DeepCopy()
	}
	out.Spec.DependencyBindingUIDs = slices.Clone(in.Spec.DependencyBindingUIDs)
	if in.Status.Operation != nil {
		out.Status.Operation = in.Status.Operation.DeepCopy()
	}
	if in.Status.SnapshotExpiresAt != nil {
		out.Status.SnapshotExpiresAt = in.Status.SnapshotExpiresAt.DeepCopy()
	}
	out.Status.Conditions = slices.Clone(in.Status.Conditions)
	out.Status.IncompatibilityReasons = slices.Clone(in.Status.IncompatibilityReasons)
	if in.Status.ReceiptReferences != nil {
		out.Status.ReceiptReferences = make([]*ABIRecord[*pb.ArtifactReference], len(in.Status.ReceiptReferences))
		for i, reference := range in.Status.ReceiptReferences {
			if reference != nil {
				out.Status.ReceiptReferences[i] = reference.DeepCopy()
			}
		}
	}
}
func (in *NodeCapability) DeepCopyInto(out *NodeCapability) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	if in.Spec.Node != nil {
		out.Spec.Node = in.Spec.Node.DeepCopy()
	}
	if in.Status.Snapshot != nil {
		out.Status.Snapshot = in.Status.Snapshot.DeepCopy()
	}
	out.Status.Conditions = slices.Clone(in.Status.Conditions)
}
func (in *PluginRegistration) DeepCopyInto(out *PluginRegistration) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	out.Spec.Interfaces = slices.Clone(in.Spec.Interfaces)
	out.Spec.Scopes = slices.Clone(in.Spec.Scopes)
	out.Status.Conditions = slices.Clone(in.Status.Conditions)
	if in.Status.LastProbe != nil {
		out.Status.LastProbe = in.Status.LastProbe.DeepCopy()
	}
}

func (in *MitigationDeployment) DeepCopy() *MitigationDeployment {
	if in == nil {
		return nil
	}
	out := new(MitigationDeployment)
	in.DeepCopyInto(out)
	return out
}
func (in *MitigationDeployment) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}
func (in *MitigationDeploymentList) DeepCopyInto(out *MitigationDeploymentList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]MitigationDeployment, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *MitigationDeploymentList) DeepCopy() *MitigationDeploymentList {
	if in == nil {
		return nil
	}
	out := new(MitigationDeploymentList)
	in.DeepCopyInto(out)
	return out
}
func (in *MitigationDeploymentList) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}

func (in *MitigationBinding) DeepCopy() *MitigationBinding {
	if in == nil {
		return nil
	}
	out := new(MitigationBinding)
	in.DeepCopyInto(out)
	return out
}
func (in *MitigationBinding) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}
func (in *MitigationBindingList) DeepCopyInto(out *MitigationBindingList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]MitigationBinding, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *MitigationBindingList) DeepCopy() *MitigationBindingList {
	if in == nil {
		return nil
	}
	out := new(MitigationBindingList)
	in.DeepCopyInto(out)
	return out
}
func (in *MitigationBindingList) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}

func (in *NodeCapability) DeepCopy() *NodeCapability {
	if in == nil {
		return nil
	}
	out := new(NodeCapability)
	in.DeepCopyInto(out)
	return out
}
func (in *NodeCapability) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}
func (in *NodeCapabilityList) DeepCopyInto(out *NodeCapabilityList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]NodeCapability, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *NodeCapabilityList) DeepCopy() *NodeCapabilityList {
	if in == nil {
		return nil
	}
	out := new(NodeCapabilityList)
	in.DeepCopyInto(out)
	return out
}
func (in *NodeCapabilityList) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}

func (in *PluginRegistration) DeepCopy() *PluginRegistration {
	if in == nil {
		return nil
	}
	out := new(PluginRegistration)
	in.DeepCopyInto(out)
	return out
}
func (in *PluginRegistration) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}
func (in *PluginRegistrationList) DeepCopyInto(out *PluginRegistrationList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]PluginRegistration, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *PluginRegistrationList) DeepCopy() *PluginRegistrationList {
	if in == nil {
		return nil
	}
	out := new(PluginRegistrationList)
	in.DeepCopyInto(out)
	return out
}
func (in *PluginRegistrationList) DeepCopyObject() runtime.Object {
	if copy := in.DeepCopy(); copy != nil {
		return copy
	}
	return nil
}
