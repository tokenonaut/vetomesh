package exporters_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type result struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			Scope      struct{ Name, Version string }
			LogRecords []struct {
				TimeUnixNano, ObservedTimeUnixNano json.RawMessage
				Body                               struct{ BytesValue []byte }
				Attributes                         []struct {
					Key   string
					Value struct{ StringValue string }
				}
			}
		}
	}
}

func TestMapBothEncodingsPreservesFactsAndOriginal(t *testing.T) {
	raw, err := os.ReadFile("testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	var event pb.NativeEnvelope
	if err := plugin.UnmarshalJSON(raw, &event); err != nil {
		t.Fatal(err)
	}
	binary, err := plugin.MarshalBinary(&event)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{{"json", raw}, {"protobuf", binary}} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := exporters.MapOTLPLogs(tc.data, tc.name)
			if err != nil {
				t.Fatal(err)
			}
			again, err := exporters.MapOTLPLogs(tc.data, tc.name)
			if err != nil || !bytes.Equal(again, got) {
				t.Fatal("unstable mapping")
			}
			var r result
			if err := json.Unmarshal(got, &r); err != nil {
				t.Fatal(err)
			}
			if len(r.ResourceLogs) != 1 || len(r.ResourceLogs[0].ScopeLogs) != 1 {
				t.Fatal("expected one resource and scope")
			}
			scope := r.ResourceLogs[0].ScopeLogs[0]
			if scope.Scope.Name != "vetomesh.exporter" || scope.Scope.Version != "otlp-logs-v1" || len(scope.LogRecords) != 1 {
				t.Fatal("incorrect mapping version or count")
			}
			record := scope.LogRecords[0]
			if record.TimeUnixNano != nil || record.ObservedTimeUnixNano != nil || !bytes.Equal(record.Body.BytesValue, tc.data) {
				t.Fatal("incorrect times or source bytes")
			}
			attrs := map[string]string{}
			for _, a := range record.Attributes {
				if _, ok := attrs[a.Key]; ok {
					t.Fatalf("duplicate key %s", a.Key)
				}
				attrs[a.Key] = a.Value.StringValue
			}
			digest := sha256.Sum256(tc.data)
			for k, v := range map[string]string{
				"source.sha256": "sha256:" + hex.EncodeToString(digest[:]), "source.encoding": tc.name,
				"event_id": "11111111-2222-4333-8444-555555555559", "sequence": "18446744073709551615",
				"time.observed_at": "2023-11-14T22:13:20.123456789Z", "time.kernel_monotonic_ns": "1234567",
				"time.clock_uncertainty_ns": "123", "policy.generation": "9007199254740993",
				"evidence.observed_fact": "MATCHED", "evidence.correlation_quality": "PARTIAL",
				"delivery.receipt_stage": "NONE", "delivery.gaps.count": "1", "delivery.loss_counters.source_loss_total": "18446744073709551615",
			} {
				if attrs["vetomesh."+k] != v {
					t.Fatalf("%s = %q", k, attrs["vetomesh."+k])
				}
			}
			for _, k := range []string{"workload.namespace", "process.namespace_pid", "delivery.wal_position", "time.ingested_at"} {
				if _, ok := attrs["vetomesh."+k]; ok {
					t.Fatalf("invented %s", k)
				}
			}
		})
	}
}

func TestMapPreservesNativeTimePrecision(t *testing.T) {
	raw, err := os.ReadFile("testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, utc := range []string{"1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:00.000000001001Z", "2554-07-21T23:34:33.709551616Z"} {
		t.Run(utc, func(t *testing.T) {
			input := strings.Replace(string(raw), "2023-11-14T22:13:20.123456789Z", utc, 1)
			data, err := exporters.MapOTLPLogs([]byte(input), "json")
			if err != nil {
				t.Fatal(err)
			}
			var r result
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			record := r.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
			if record.TimeUnixNano != nil || record.ObservedTimeUnixNano != nil || !bytes.Equal(record.Body.BytesValue, []byte(input)) {
				t.Fatal("offline mapping invented an OTLP timestamp or changed input")
			}
			for _, a := range record.Attributes {
				if a.Key == "vetomesh.time.observed_at" && a.Value.StringValue == utc {
					return
				}
			}
			t.Fatal("source observing clock lost precision")
		})
	}
}

func TestMapNativeFactAndOptionalZero(t *testing.T) {
	raw, err := os.ReadFile("testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	var e pb.NativeEnvelope
	if err := plugin.UnmarshalJSON(raw, &e); err != nil {
		t.Fatal(err)
	}
	e.Delivery.WalPosition = proto.Uint64(0)
	e.Delivery.ReceiptStage = pb.ReceiptStage_PERSISTED_LOCAL.Enum()
	e.Process = &pb.NativeProcess{Identity: &pb.ProcessIdentity{Node: e.Node, ProcessScope: pb.ProcessScope_HOST.Enum(), HostPid: proto.Uint32(34), PidNamespaceId: proto.Uint64(704), StartTimeNs: proto.Uint64(1234)}, NamespacePid: proto.Uint32(7)}
	for _, fact := range []pb.ObservedFact_Value{pb.ObservedFact_MATCHED, pb.ObservedFact_DENY_RETURNED, pb.ObservedFact_OPERATION_DENIED} {
		e.Evidence.ObservedFact = fact.Enum()
		src, err := plugin.MarshalBinary(&e)
		if err != nil {
			t.Fatal(err)
		}
		data, err := exporters.MapOTLPLogs(src, "protobuf")
		if err != nil {
			t.Fatal(err)
		}
		var r result
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		attrs := map[string]string{}
		for _, a := range r.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Attributes {
			attrs[a.Key] = a.Value.StringValue
		}
		for k, want := range map[string]string{"evidence.observed_fact": fact.String(), "delivery.receipt_stage": "PERSISTED_LOCAL", "delivery.wal_position": "0", "process.identity.host_pid": "34", "process.namespace_pid": "7"} {
			if attrs["vetomesh."+k] != want {
				t.Fatalf("%s changed", k)
			}
		}
		if _, ok := attrs["vetomesh.workload.namespace"]; ok {
			t.Fatal("invented workload")
		}
		unknown := protowire.AppendVarint(protowire.AppendTag(src, 100, protowire.VarintType), 0)
		if output, err := exporters.MapOTLPLogs(unknown, "protobuf"); err == nil || len(output) != 0 {
			t.Fatal("accepted unknown binary semantics")
		}
	}
}
