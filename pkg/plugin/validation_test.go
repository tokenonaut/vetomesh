package plugin_test

import (
	"errors"
	"strings"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func readContext() *pb.OperationContext {
	return &pb.OperationContext{
		TransactionId: proto.String("b159ad8e-6c8c-4e8a-b57e-ed4455d7ed94"), IdempotencyKey: proto.String("read-1"),
		RequestDigest: proto.String("sha256:" + strings.Repeat("a", 64)), FencingEpoch: proto.Uint64(0), RecoveryEpoch: proto.Uint64(0),
		RequestedAt: proto.String("2026-12-03T10:00:00Z"), NotAfter: proto.String("2026-12-03T10:01:00Z"), MaxExecutionMs: proto.Uint32(1000),
	}
}

func statusRequest() *pb.StatusRequest {
	return &pb.StatusRequest{Context: readContext(), LookupKind: pb.LookupKind_TRANSACTION.Enum(), LookupId: proto.String("b159ad8e-6c8c-4e8a-b57e-ed4455d7ed94"), RequireFreshObservation: proto.Bool(false)}
}

func TestBoundaryRejectsUnknownNestedSemanticsAndAbsentScalars(t *testing.T) {
	if err := plugin.ValidateMessage(statusRequest()); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*pb.StatusRequest){
		func(r *pb.StatusRequest) { r.LookupKind = pb.LookupKind_Value(999).Enum() },
		func(r *pb.StatusRequest) { r.LookupKind = pb.LookupKind_UNSPECIFIED.Enum() },
		func(r *pb.StatusRequest) { r.RequireFreshObservation = nil },
		func(r *pb.StatusRequest) { r.Context.FencingEpoch = nil },
		func(r *pb.StatusRequest) {
			r.Context.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
		},
	} {
		request := statusRequest()
		mutate(request)
		if plugin.ValidateMessage(request) == nil {
			t.Fatalf("accepted invalid request %s", request)
		}
	}
}

func TestABIJSONPreservesUint64AndNull(t *testing.T) {
	request := statusRequest()
	request.Context.FencingEpoch = proto.Uint64(18446744073709551615)
	encoded, err := plugin.MarshalJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"fencing_epoch":"18446744073709551615"`) || !strings.Contains(string(encoded), `"expected_generation":null`) {
		t.Fatalf("incorrect ABI JSON: %s", encoded)
	}
	var decoded pb.StatusRequest
	if err := plugin.UnmarshalJSON(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(request, &decoded) {
		t.Fatal("round trip changed context")
	}
	for _, raw := range []string{
		strings.Replace(string(encoded), `"18446744073709551615"`, `18446744073709551615`, 1),
		strings.Replace(string(encoded), `"18446744073709551615"`, `"01"`, 1),
		strings.Replace(string(encoded), `"fencing_epoch":`, `"fencingEpoch":`, 1),
		strings.Replace(string(encoded), `"lookup_kind":"TRANSACTION"`, `"lookup_kind":1`, 1),
		strings.Replace(string(encoded), `"fencing_epoch":`, `"fencing_epoch":"1","fencing_epoch":`, 1),
	} {
		if err := plugin.UnmarshalJSON([]byte(raw), &decoded); err == nil {
			t.Errorf("accepted noncanonical JSON %s", raw)
		}
	}
}

func TestBinaryRejectsDuplicateSingularContextFields(t *testing.T) {
	context := readContext()
	data, err := proto.Marshal(context)
	if err != nil {
		t.Fatal(err)
	}
	data = protowire.AppendVarint(protowire.AppendTag(data, 7, protowire.VarintType), 9)
	var decoded pb.OperationContext
	if plugin.UnmarshalBinary(data, &decoded) == nil {
		t.Fatal("accepted duplicate fencing_epoch")
	}
}

func TestSchemaFragmentRejectsPrivilegeExpansion(t *testing.T) {
	p := &pb.Privileges{
		TrustTier: pb.PrivilegesTrustTier_T1_UNPRIVILEGED.Enum(), ExecutionModel: pb.PrivilegesExecutionModel_OUT_OF_PROCESS_GRPC.Enum(),
		PermissionProfileRef: proto.String("read-only"), HostAccess: pb.PrivilegesHostAccess_NONE.Enum(), NetworkAccess: proto.String("BROKER_ONLY"),
		ArbitraryShell: proto.Bool(false), ArbitraryHostPaths: proto.Bool(false),
	}
	if err := plugin.ValidateMessage(p); err != nil {
		t.Fatal(err)
	}
	p.ArbitraryShell = proto.Bool(true)
	if plugin.ValidateMessage(p) == nil {
		t.Fatal("schema fragment allowed arbitrary shell")
	}
}

func TestSDKRejectsUnregisteredMessageDescriptors(t *testing.T) {
	for _, name := range []string{"UnknownRequest", "StatusRequest"} {
		file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{Name: proto.String("vetomesh/v1alpha1/lifecycle.proto"), Package: proto.String("vetomesh.v1alpha1"), Syntax: proto.String("proto3"), MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String(name)}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = plugin.ValidateMessage(dynamicpb.NewMessage(file.Messages().Get(0)))
		var validation *plugin.ValidationError
		if !errors.As(err, &validation) || validation.Code != pb.ErrorCode_UNSUPPORTED_VERSION {
			t.Fatalf("unregistered descriptor did not fail closed: %v", err)
		}
	}
}

func TestSchemaStringLengthsCountUnicodeCharacters(t *testing.T) {
	boundary := &pb.Boundary{Phase: pb.BoundaryPhase_UNKNOWN.Enum(), ProtectedEffect: proto.String(strings.Repeat("\u00e9", 5000)), Mechanism: proto.String("No verified boundary is available.")}
	if err := plugin.ValidateMessage(boundary); err != nil {
		t.Fatalf("schema permits this 5000-character description: %v", err)
	}
}

func TestPlanInputsRejectCompletelyEmptyTargets(t *testing.T) {
	for _, scope := range []pb.AdaptationScope_Value{pb.AdaptationScope_NODE_RUNTIME, pb.AdaptationScope_WORKLOAD_RECREATE, pb.AdaptationScope_APPLICATION_CONFIG, pb.AdaptationScope_APPLICATION_RUNTIME, pb.AdaptationScope_HOST_KERNEL} {
		t.Run(scope.String(), func(t *testing.T) {
			request := planRequest(t)
			request.AdaptationScope = scope.Enum()
			request.Targets.Nodes = nil
			if err := plugin.ValidateMessage(request); err == nil {
				t.Fatal("PlanRequest accepted an empty selected target set")
			}
			plan := candidatePlan(t)
			plan.AdaptationScope = scope.Enum()
			plan.RequiresRestart = proto.Bool(true)
			plan.Targets.Nodes = nil
			if err := plugin.ValidateMessage(plan); err == nil {
				t.Fatal("CandidatePlan accepted an empty selected target set")
			}
		})
	}
}

func TestAdvisoryCVEIDsUseCanonicalSchemaFormat(t *testing.T) {
	for _, id := range []string{"CVE-2026-1234", "CVE-2026-1234567890123456789"} {
		record := advisoryRecord()
		record.CveIds = []string{id}
		if err := plugin.ValidateMessage(record); err != nil {
			t.Fatalf("valid schema CVE ID %q was rejected: %v", id, err)
		}
	}
	for _, id := range []string{"CVE-2026-1", "CVE-26-1234", "cve-2026-1234", "CVE-2026-12345678901234567890"} {
		t.Run(id, func(t *testing.T) {
			record := advisoryRecord()
			record.CveIds = []string{id}
			if _, err := plugin.MarshalJSON(record); err == nil {
				t.Fatal("JSON encoder accepted malformed CVE ID")
			}
			if _, err := plugin.MarshalBinary(record); err == nil {
				t.Fatal("binary encoder accepted malformed CVE ID")
			}
			jsonInput, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			binaryInput, err := proto.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if err := plugin.UnmarshalJSON(jsonInput, &pb.AdvisoryRecord{}); err == nil {
				t.Fatal("JSON decoder accepted malformed CVE ID")
			}
			if err := plugin.UnmarshalBinary(binaryInput, &pb.AdvisoryRecord{}); err == nil {
				t.Fatal("binary decoder accepted malformed CVE ID")
			}
		})
	}
}

func TestSelectedTargetsRequireUnambiguousScopeLevels(t *testing.T) {
	workload := &pb.WorkloadIdentity{PodUid: proto.String(testUUID), ContainerId: proto.String("test-container"), ImageDigest: proto.String(testDigest), Node: nodeIdentity(), CgroupId: proto.Uint64(1)}
	for _, test := range []struct {
		name      string
		scope     pb.AdaptationScope_Value
		nodes     []*pb.NodeIdentity
		workloads []*pb.WorkloadIdentity
		processes []*pb.ProcessIdentity
		endpoints []string
		valid     bool
	}{
		{name: "kernel nodes", scope: pb.AdaptationScope_HOST_KERNEL, nodes: []*pb.NodeIdentity{nodeIdentity()}, valid: true},
		{name: "kernel missing nodes", scope: pb.AdaptationScope_HOST_KERNEL, workloads: []*pb.WorkloadIdentity{workload}},
		{name: "workload recreation", scope: pb.AdaptationScope_WORKLOAD_RECREATE, workloads: []*pb.WorkloadIdentity{workload}, valid: true},
		{name: "recreation missing workloads", scope: pb.AdaptationScope_WORKLOAD_RECREATE, nodes: []*pb.NodeIdentity{nodeIdentity()}},
		{name: "host application process", scope: pb.AdaptationScope_APPLICATION_RUNTIME, processes: []*pb.ProcessIdentity{hostProcess()}, valid: true},
		{name: "configuration endpoint", scope: pb.AdaptationScope_APPLICATION_CONFIG, endpoints: []string{"test-endpoint"}, valid: true},
		{name: "runtime endpoint", scope: pb.AdaptationScope_NODE_RUNTIME, endpoints: []string{"test-endpoint"}, valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := candidatePlan(t)
			plan.AdaptationScope = test.scope.Enum()
			plan.RequiresRestart = proto.Bool(test.scope == pb.AdaptationScope_WORKLOAD_RECREATE)
			plan.Targets.Nodes = test.nodes
			plan.Targets.Workloads = test.workloads
			plan.Targets.Processes = test.processes
			plan.Targets.EndpointIds = test.endpoints
			request := planRequest(t)
			request.AdaptationScope = test.scope.Enum()
			request.Targets = plan.Targets
			request.RestartAllowed = proto.Bool(true)
			for _, message := range []proto.Message{plan, request} {
				if err := plugin.ValidateMessage(message); (err == nil) != test.valid {
					t.Fatalf("%T target result: %v, want valid=%v", message, err, test.valid)
				}
			}
		})
	}
}
