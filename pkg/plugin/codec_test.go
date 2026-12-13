package plugin_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func hostProcess() *pb.ProcessIdentity {
	return &pb.ProcessIdentity{Node: nodeIdentity(), ProcessScope: pb.ProcessScope_HOST.Enum(), HostPid: proto.Uint32(17), PidNamespaceId: proto.Uint64(1), StartTimeNs: proto.Uint64(2)}
}

func TestBinaryRejectsNumericValuesBeforeLossyConversion(t *testing.T) {
	for _, test := range []struct {
		name    string
		message proto.Message
		field   protowire.Number
		raw     []byte
	}{
		{"uint32 overflow", func() proto.Message { m := hostProcess(); m.HostPid = nil; return m }(), 4, protowire.AppendVarint(nil, (uint64(1)<<32)+17)},
		{"enum overflow", func() proto.Message { m := hostProcess(); m.ProcessScope = nil; return m }(), 2, protowire.AppendVarint(nil, (uint64(1)<<32)+1)},
		{"bool outside domain", func() proto.Message { m := statusRequest(); m.RequireFreshObservation = nil; return m }(), 4, []byte{2}},
		{"noncanonical bool", func() proto.Message { m := statusRequest(); m.RequireFreshObservation = nil; return m }(), 4, []byte{0x81, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := proto.Marshal(test.message)
			if err != nil {
				t.Fatal(err)
			}
			data = protowire.AppendTag(data, test.field, protowire.VarintType)
			data = append(data, test.raw...)
			destination := test.message.ProtoReflect().New().Interface()
			if err := plugin.UnmarshalBinary(data, destination); err == nil {
				t.Fatalf("wire value was silently converted: %s", destination)
			}
		})
	}
	probe := &pb.ProbeRequest{Context: readContext(), AcceptedAbiVersions: []string{"v1alpha1"}}
	data, err := proto.Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	data = protowire.AppendBytes(protowire.AppendTag(data, 3, protowire.BytesType), protowire.AppendVarint(nil, (uint64(1)<<32)+1))
	if err := plugin.UnmarshalBinary(data, &pb.ProbeRequest{}); err == nil {
		t.Fatal("packed enum overflow became a known interface")
	}
}

func TestBinaryRepeatedMessagesAreBoundedBeforeAllocation(t *testing.T) {
	// This is below 4 MiB, but decoding it first creates hundreds of thousands of objects.
	const count = 1 << 18
	data := make([]byte, 0, 2*count)
	for i := 0; i < count; i++ {
		data = protowire.AppendBytes(protowire.AppendTag(data, 2, protowire.BytesType), nil)
	}
	allocations := testing.AllocsPerRun(1, func() {
		if err := plugin.UnmarshalBinary(data, &pb.DetectorData{}); err == nil {
			t.Fatal("accepted oversized repeated message list")
		}
	})
	const allocationLimit = 32768
	if allocations > allocationLimit {
		t.Fatalf("rejected envelope allocated %.0f objects; predecode budget is %d", allocations, allocationLimit)
	}
}

func TestBinaryPackedValuesAreBoundedBeforeAllocation(t *testing.T) {
	probe := &pb.ProbeRequest{Context: readContext(), AcceptedAbiVersions: []string{"v1alpha1"}}
	data, err := proto.Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	// Warm schema initialization outside the measured decode.
	if err := plugin.UnmarshalBinary(data, &pb.ProbeRequest{}); err != nil {
		t.Fatal(err)
	}
	data = protowire.AppendBytes(protowire.AppendTag(data, 3, protowire.BytesType), bytes.Repeat([]byte{1}, 1<<20))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = plugin.UnmarshalBinary(data, &pb.ProbeRequest{})
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("accepted oversized packed enum list")
	}
	const allocationLimit = 2 << 20
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > allocationLimit {
		t.Fatalf("rejected packed field allocated %d bytes; predecode budget is %d", allocated, allocationLimit)
	}
}

func TestBinaryAggregateMessageExpansionIsBounded(t *testing.T) {
	// Each list separately obeys the 4096-item limit; the combined graph still needs a bound.
	nested := make([]byte, 0, 2*4096)
	for i := 0; i < 4096; i++ {
		nested = protowire.AppendBytes(protowire.AppendTag(nested, 11, protowire.BytesType), nil)
	}
	var data []byte
	for i := 0; i < 17; i++ {
		data = protowire.AppendBytes(protowire.AppendTag(data, 2, protowire.BytesType), nested)
	}
	allocations := testing.AllocsPerRun(1, func() {
		if err := plugin.UnmarshalBinary(data, &pb.DetectorData{}); err == nil {
			t.Fatal("accepted aggregate message expansion")
		}
	})
	if allocations > 32768 {
		t.Fatalf("aggregate rejected envelope allocated %.0f objects", allocations)
	}
}

func TestBinaryRetainsFullUintRanges(t *testing.T) {
	process := hostProcess()
	process.HostPid = proto.Uint32(^uint32(0))
	process.StartTimeNs = proto.Uint64(^uint64(0))
	data, err := plugin.MarshalBinary(process)
	if err != nil {
		t.Fatal(err)
	}
	var decoded pb.ProcessIdentity
	if err := plugin.UnmarshalBinary(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(process, &decoded) {
		t.Fatal("valid maximum unsigned values changed during the round trip")
	}
}

func TestJSONRepeatedValuesAreBoundedBeforeAllocation(t *testing.T) {
	const count = 1 << 18
	data := append([]byte(`{"requested_interfaces":[`), bytes.Repeat([]byte(`"Feed",`), count-1)...)
	data = append(data, []byte(`"Feed"]}`)...)
	if len(data) > plugin.MaxEnvelopeBytes {
		t.Fatal("fixture must fit the ABI envelope limit")
	}
	allocations := testing.AllocsPerRun(1, func() {
		if err := plugin.UnmarshalJSON(data, &pb.ProbeRequest{}); err == nil {
			t.Fatal("accepted oversized JSON repeated field")
		}
	})
	const allocationLimit = 65536
	if allocations > allocationLimit {
		t.Fatalf("rejected JSON allocated %.0f objects; predecode budget is %d", allocations, allocationLimit)
	}
}

func TestJSONRepeatedFieldAcceptsExactLimit(t *testing.T) {
	probe := &pb.ProbeRequest{Context: readContext(), AcceptedAbiVersions: []string{"v1alpha1"}, RequestedInterfaces: make([]pb.InterfaceName_Value, 4096)}
	for i := range probe.RequestedInterfaces {
		probe.RequestedInterfaces[i] = pb.InterfaceName_Feed
	}
	data, err := plugin.MarshalJSON(probe)
	if err != nil {
		t.Fatal(err)
	}
	var decoded pb.ProbeRequest
	if err := plugin.UnmarshalJSON(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(probe, &decoded) {
		t.Fatal("exact-limit request changed during the round trip")
	}
	probe.RequestedInterfaces = append(probe.RequestedInterfaces, pb.InterfaceName_Feed)
	data, err = (protojson.MarshalOptions{UseProtoNames: true}).Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	if err := plugin.UnmarshalJSON(data, &decoded); err == nil {
		t.Fatal("accepted 4097 valid interface names")
	}
}

func TestJSONPreflightPreservesABISizeAllowance(t *testing.T) {
	values := make([]string, 1024)
	for i := range values {
		values[i] = strings.Repeat("a", 1024)
	}
	message := &pb.TypedValue{Kind: pb.ValueKind_STRING_LIST.Enum(), Value: &pb.TypedValue_StringListValue{StringListValue: &pb.StringList{Values: values}}}
	data, err := plugin.MarshalJSON(message)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) <= 1<<20 || len(data) > plugin.MaxEnvelopeBytes {
		t.Fatalf("fixture size %d must be above 1 MiB and within ABI limit", len(data))
	}
	var decoded pb.TypedValue
	if err := plugin.UnmarshalJSON(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(message, &decoded) {
		t.Fatal("large valid ABI message changed during the round trip")
	}
}
