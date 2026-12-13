package plugin_test

import (
	"encoding/json"
	"os"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const testUUID = "b159ad8e-6c8c-4e8a-b57e-ed4455d7ed94"
const testDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func nodeIdentity() *pb.NodeIdentity {
	return &pb.NodeIdentity{ClusterUid: proto.String(testUUID), NodeUid: proto.String(testUUID), BootId: proto.String(testUUID)}
}

func candidatePlan(t *testing.T) *pb.CandidatePlan {
	t.Helper()
	file, err := os.Open("../../docs/spec/contracts/scenario.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	document, err := scenario.Read(file, scenario.YAML)
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]any
	if err := json.Unmarshal(document.JSON(), &source); err != nil {
		t.Fatal(err)
	}
	spec := source["spec"].(map[string]any)
	variant := spec["variants"].([]any)[0].(map[string]any)
	plan := &pb.CandidatePlan{
		PlanDigest: proto.String(testDigest), BindingId: proto.String(testUUID),
		Bundle:    &pb.BundleReference{Registry: proto.String("https://registry.example"), Repository: proto.String("test/bundle"), Digest: proto.String(testDigest), MediaType: proto.String("application/vnd.oci.image.manifest.v1+json"), SizeBytes: proto.Uint64(1)},
		VariantId: proto.String("test-observation"), AdaptationScope: pb.AdaptationScope_NODE_RUNTIME.Enum(), RequiresRestart: proto.Bool(false),
		RequiredEffect: pb.Effect_OBSERVE.Enum(), DeliveredEffect: pb.Effect_OBSERVE.Enum(), Mode: pb.PlanMode_AUDIT.Enum(),
		Targets:                  &pb.TargetSnapshot{Digest: proto.String(testDigest), CapturedAt: proto.String("2026-12-03T10:00:00Z"), ExpiresAt: proto.String("2026-12-04T10:00:00Z"), Nodes: []*pb.NodeIdentity{nodeIdentity()}},
		CapabilitySnapshotDigest: proto.String(testDigest), CompatibilityRecordId: proto.String("test-compatibility"),
		Boundary: &pb.Boundary{}, Coverage: &pb.Coverage{}, Privileges: &pb.Privileges{}, Budgets: &pb.Budgets{}, ActiveLease: &pb.Lease{}, OfflineAction: &pb.OfflineAction{},
		StageMode: pb.StageMode_SERIALIZE_ONLY.Enum(), TransitionMode: pb.TransitionMode_GAPPED.Enum(), AtomicityScope: pb.AtomicityScope_NONE.Enum(),
		TransitionDescription: proto.String("Synthetic audit request for contract validation only."), RollbackPlanDigest: proto.String(testDigest), ExpiresAt: proto.String("2026-12-04T10:00:00Z"),
	}
	for _, part := range []struct {
		source      any
		destination proto.Message
	}{
		{spec["logicalIR"].(map[string]any)["boundary"], plan.Boundary}, {spec["coverage"], plan.Coverage},
		{variant["privileges"], plan.Privileges}, {variant["budgets"], plan.Budgets}, {spec["activeLease"], plan.ActiveLease}, {spec["offlineAction"], plan.OfflineAction},
	} {
		raw, err := json.Marshal(part.source)
		if err != nil {
			t.Fatal(err)
		}
		if err := protojson.Unmarshal(raw, part.destination); err != nil {
			t.Fatal(err)
		}
	}
	return plan
}

func writeContext() *pb.OperationContext {
	context := readContext()
	context.IntentDigest = proto.String(testDigest)
	context.PlanDigest = proto.String(testDigest)
	context.TargetSnapshotDigest = proto.String(testDigest)
	context.ExpectedGeneration = proto.Uint64(0)
	context.FencingEpoch = proto.Uint64(1)
	return context
}

func authorization() *pb.AuthorizationReference {
	return &pb.AuthorizationReference{PolicyId: proto.String("test-policy"), DecisionId: proto.String(testUUID), DecisionDigest: proto.String(testDigest), ExpiresAt: proto.String("2026-12-04T10:00:00Z")}
}

func planRequest(t *testing.T) *pb.PlanRequest {
	t.Helper()
	plan := candidatePlan(t)
	context := writeContext()
	context.PlanDigest = nil
	return &pb.PlanRequest{Context: context, Bundle: plan.Bundle, Targets: plan.Targets, RequiredEffect: plan.RequiredEffect, AdaptationScope: plan.AdaptationScope, RestartAllowed: proto.Bool(false), CapabilitySnapshotDigest: plan.CapabilitySnapshotDigest, Authorization: authorization()}
}

func advisoryRecord() *pb.AdvisoryRecord {
	content := &pb.ContentReference{Digest: proto.String(testDigest), MediaType: proto.String("application/json"), SizeBytes: proto.Uint64(1), StoreObjectId: proto.String("test-advisory")}
	return &pb.AdvisoryRecord{
		RecordId: proto.String(testUUID), SourceProfileId: proto.String("test-feed"), SourceRevision: proto.String("1"), RecordedAt: proto.String("2026-12-03T10:00:00Z"), CveIds: []string{"CVE-2026-1234"},
		RawDocument: content, NormalizedClaims: &pb.RecordReference{RecordId: proto.String(testUUID), SchemaId: proto.String("test-claims"), SchemaVersion: proto.String("v1alpha1"), Content: proto.Clone(content).(*pb.ContentReference)}, Authority: pb.EvidenceAuthority_UNTRUSTED_EVIDENCE.Enum(),
	}
}

func watchRequest() *pb.DetectorWatchRequest {
	return &pb.DetectorWatchRequest{Context: readContext(), DetectorProfileId: proto.String("test-detector"), TargetSnapshotDigest: proto.String(testDigest), MaxRecordsPerMessage: proto.Uint32(1)}
}
