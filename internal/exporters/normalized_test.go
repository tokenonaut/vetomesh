package exporters_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/proto"
)

func TestNormalizedProfilesPreserveScopeAndFact(t *testing.T) {
	raw, err := os.ReadFile("testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	var native pb.NativeEnvelope
	if err := plugin.UnmarshalJSON(raw, &native); err != nil {
		t.Fatal(err)
	}
	const marker = "sensitive-free-text-stays-in-native-storage"
	native.Evidence.OwnVerdict = proto.String(marker)
	for _, tc := range []struct {
		name       string
		scope      pb.ProcessScope_Value
		cgroupID   *uint64
		wantCgroup string
	}{
		{name: "host", scope: pb.ProcessScope_HOST},
		{name: "workload", scope: pb.ProcessScope_WORKLOAD, cgroupID: proto.Uint64(9007199254740993), wantCgroup: "9007199254740993"},
		{name: "workload-zero", scope: pb.ProcessScope_WORKLOAD, cgroupID: proto.Uint64(0), wantCgroup: "0"},
		{name: "workload-missing-cgroup", scope: pb.ProcessScope_WORKLOAD},
	} {
		scope := tc.scope
		event := proto.CloneOf(&native)
		event.Process = &pb.NativeProcess{
			Identity: &pb.ProcessIdentity{
				Node: event.Node, ProcessScope: scope.Enum(), HostPid: proto.Uint32(1234),
				PidNamespaceId: proto.Uint64(9007199254740993), StartTimeNs: proto.Uint64(9007199254740995),
			},
			NamespacePid: proto.Uint32(42),
		}
		if scope == pb.ProcessScope_WORKLOAD {
			identity := &pb.WorkloadIdentity{Node: event.Node, PodUid: proto.String("11111111-2222-4333-8444-555555555560"),
				ContainerId: proto.String("container-id"), ImageDigest: proto.String("sha256:" + strings.Repeat("b", 64)), CgroupId: tc.cgroupID}
			event.Process.Identity.Workload = identity
			event.Workload = &pb.NativeWorkload{Identity: identity, Namespace: proto.String("example")}
		}
		for _, fact := range []pb.ObservedFact_Value{pb.ObservedFact_MATCHED, pb.ObservedFact_DENY_RETURNED, pb.ObservedFact_OPERATION_DENIED} {
			event.Evidence.ObservedFact = fact.Enum()
			source, err := proto.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			for _, profile := range []string{exporters.ECSProfile, exporters.OCSFProfile} {
				t.Run(profile+"/"+tc.name+"/"+fact.String(), func(t *testing.T) {
					output, ref, err := exporters.MapNormalized(profile, source, "protobuf")
					if scope == pb.ProcessScope_WORKLOAD && tc.cgroupID == nil {
						if err == nil || !strings.Contains(err.Error(), "cgroup_id") || len(output) != 0 {
							t.Fatalf("expected missing cgroup ID rejection, got %q, %v", output, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					again, _, err := exporters.MapNormalized(profile, source, "protobuf")
					if err != nil || !bytes.Equal(output, again) || bytes.Contains(output, []byte(marker)) {
						t.Fatal("duplicate delivery changed output or included a prohibited source field")
					}
					if ref != exporters.Reference(source, "protobuf") {
						t.Fatal("incorrect reference to immutable source bytes")
					}
					var doc struct {
						Event    struct{ ID, Action, Outcome string }
						Metadata struct {
							EventID string `json:"original_event_uid"`
							Version string
						}
						VetoMesh projection
						Unmapped struct{ VetoMesh projection }
					}
					if err := json.Unmarshal(output, &doc); err != nil {
						t.Fatal(err)
					}
					got := doc.VetoMesh
					if profile == exporters.OCSFProfile {
						got = doc.Unmapped.VetoMesh
						if doc.Metadata.EventID != event.GetEventId() || doc.Metadata.Version != "1.10.0" {
							t.Fatalf("OCSF metadata lost identity or version: %+v", doc.Metadata)
						}
					} else if doc.Event.ID != event.GetEventId() || doc.Event.Action != fact.String() || doc.Event.Outcome != "unknown" {
						t.Fatalf("ECS event changed identity or outcome: %+v", doc.Event)
					}
					if got.Source != ref || got.Stream.Sequence != "18446744073709551615" ||
						got.Fact.ObservedFact != fact.String() || got.Fact.Outcome != "unknown" ||
						got.Fact.CorrelationQuality != "PARTIAL" || got.Delivery.ReceiptStage != "NONE" ||
						got.Process.Scope != scope.String() || got.Process.StartTimeNS != "9007199254740995" {
						t.Fatalf("projection lost a native field: %+v", got)
					}
					if scope == pb.ProcessScope_HOST && (got.Workload != nil || got.Process.Workload != nil || bytes.Contains(output, []byte(`"cgroup_id"`))) {
						t.Fatal("introduced workload identity for host process")
					}
					if scope == pb.ProcessScope_WORKLOAD && (got.Workload == nil || got.Process.Workload == nil ||
						got.Workload.PodUID != event.Workload.Identity.GetPodUid() || got.Workload.OwnerUID != nil ||
						got.Process.Workload.PodUID != got.Workload.PodUID) {
						t.Fatal("lost Pod identity or invented optional owner")
					}
					if scope == pb.ProcessScope_WORKLOAD && (got.Workload.CgroupID != tc.wantCgroup || got.Process.Workload.CgroupID != tc.wantCgroup) {
						t.Fatalf("cgroup IDs lost precision or were omitted: workload %q, process workload %q", got.Workload.CgroupID, got.Process.Workload.CgroupID)
					}
				})
			}
		}
	}
}

type projection struct {
	Source exporters.NativeReference
	Stream struct{ Sequence string }
	Fact   struct {
		ObservedFact       string `json:"observed_fact"`
		CorrelationQuality string `json:"correlation_quality"`
		Outcome            string
	}
	Delivery struct {
		ReceiptStage string `json:"receipt_stage"`
	} `json:"source_delivery"`
	Process struct {
		Scope       string
		StartTimeNS string `json:"start_time_ns"`
		Workload    *struct {
			PodUID   string `json:"pod_uid"`
			CgroupID string `json:"cgroup_id"`
		}
	}
	Workload *struct {
		PodUID   string  `json:"pod_uid"`
		CgroupID string  `json:"cgroup_id"`
		OwnerUID *string `json:"owner_uid"`
	}
}

func TestNormalizedProfilesRejectUnknownNativeField(t *testing.T) {
	raw, err := os.ReadFile("testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte(`"schema_version"`), []byte(`"unknown_destination":"https://example.test","schema_version"`), 1)
	for _, profile := range []string{exporters.ECSProfile, exporters.OCSFProfile} {
		if got, _, err := exporters.MapNormalized(profile, changed, "json"); err == nil || len(got) != 0 {
			t.Fatalf("%s emitted a record with an unknown native field", profile)
		}
	}
}
