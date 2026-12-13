package plugin_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type recordingLifecycle struct {
	plugin.UnimplementedLifecycleServer
	calls atomic.Int32
}

func (s *recordingLifecycle) Status(ctx context.Context, req *pb.StatusRequest) (*pb.StatusResult, error) {
	s.calls.Add(1)
	return s.UnimplementedLifecycleServer.Status(ctx, req)
}

func (s *recordingLifecycle) Probe(ctx context.Context, req *pb.ProbeRequest) (*pb.ProbeResult, error) {
	s.calls.Add(1)
	return s.UnimplementedLifecycleServer.Probe(ctx, req)
}

func TestRegistrationReturnsUnsupportedWithoutClaimingProtection(t *testing.T) {
	implementation := &recordingLifecycle{}
	connection := testConnection(t, plugin.Registration{Lifecycle: implementation})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := pb.NewLifecycleClient(connection)
	result, err := client.Status(ctx, statusRequest())
	if err != nil {
		t.Fatal(err)
	}
	if result.GetOk() || result.GetValue() != nil || result.GetError().GetCode() != pb.ErrorCode_UNSUPPORTED {
		t.Fatalf("unsupported method claimed success: %s", result)
	}
	invalid := statusRequest()
	invalid.RequireFreshObservation = nil
	if _, err := client.Status(ctx, invalid); err == nil {
		t.Fatal("registered handler accepted omitted required boolean")
	}
	_, versionErr := client.Probe(ctx, &pb.ProbeRequest{Context: readContext(), AcceptedAbiVersions: []string{"v9"}})
	if versionErr == nil {
		t.Fatal("unsupported ABI reached handler")
	}
	details := status.Convert(versionErr).Details()
	if len(details) != 1 {
		t.Fatalf("missing domain error details: %v", versionErr)
	}
	detail, ok := details[0].(*pb.Error)
	if !ok || detail.GetCode() != pb.ErrorCode_UNSUPPORTED_VERSION {
		t.Fatalf("lost version error mapping: %v", details)
	}
	if implementation.calls.Load() != 1 {
		t.Fatalf("invalid request reached handler: %d calls", implementation.calls.Load())
	}
}

func testConnection(t *testing.T, registration plugin.Registration) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := plugin.NewServer(registration)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	connection, err := grpc.NewClient("passthrough:///test", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func assertRPCError(t *testing.T, err error, transport codes.Code, domain pb.ErrorCode_Value) {
	t.Helper()
	if status.Code(err) != transport {
		t.Fatalf("transport error: got %v, want %s", err, transport)
	}
	details := status.Convert(err).Details()
	if len(details) != 1 {
		t.Fatalf("expected one domain error detail: %v", details)
	}
	detail, ok := details[0].(*pb.Error)
	if !ok || detail.GetCode() != domain {
		t.Fatalf("domain error: got %v, want %s", details, domain)
	}
}

func (s *recordingLifecycle) Stage(ctx context.Context, req *pb.StageRequest) (*pb.StageResult, error) {
	s.calls.Add(1)
	return s.UnimplementedLifecycleServer.Stage(ctx, req)
}
func (s *recordingLifecycle) Plan(ctx context.Context, req *pb.PlanRequest) (*pb.PlanResult, error) {
	s.calls.Add(1)
	return s.UnimplementedLifecycleServer.Plan(ctx, req)
}

func TestEmptyTargetsAreRejectedBeforeLifecycleHandlers(t *testing.T) {
	implementation := &recordingLifecycle{}
	connection := testConnection(t, plugin.Registration{Lifecycle: implementation})
	client := pb.NewLifecycleClient(connection)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	valid := &pb.StageRequest{Context: writeContext(), Plan: candidatePlan(t), Authorization: authorization()}
	if _, err := client.Stage(ctx, valid); err != nil {
		t.Fatal(err)
	}
	valid.Plan.Targets.Nodes = nil
	result, err := client.Stage(ctx, valid)
	if result != nil {
		t.Fatal("invalid Stage returned a result")
	}
	assertRPCError(t, err, codes.InvalidArgument, pb.ErrorCode_INVALID_ARGUMENT)
	planning := planRequest(t)
	if _, err := client.Plan(ctx, planning); err != nil {
		t.Fatal(err)
	}
	planning.Targets.Nodes = nil
	planned, err := client.Plan(ctx, planning)
	if planned != nil {
		t.Fatal("invalid Plan returned a result")
	}
	assertRPCError(t, err, codes.InvalidArgument, pb.ErrorCode_INVALID_ARGUMENT)
	if implementation.calls.Load() != 2 {
		t.Fatalf("empty target set reached handler: %d calls", implementation.calls.Load())
	}
}

type recordingDetector struct {
	plugin.UnimplementedDetectorServer
	calls     atomic.Int32
	malformed bool
}

func (s *recordingDetector) Watch(req *pb.DetectorWatchRequest, stream grpc.ServerStreamingServer[pb.DetectorWatchResult]) error {
	s.calls.Add(1)
	if s.malformed {
		return stream.Send(&pb.DetectorWatchResult{Ok: proto.Bool(true)})
	}
	return s.UnimplementedDetectorServer.Watch(req, stream)
}

func TestDetectorUnsupportedResultEndsWithEOF(t *testing.T) {
	implementation := &recordingDetector{}
	connection := testConnection(t, plugin.Registration{Detector: implementation})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := pb.NewDetectorClient(connection).Watch(ctx, watchRequest())
	if err != nil {
		t.Fatal(err)
	}
	result, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if result.GetOk() || result.GetValue() != nil || result.GetError().GetCode() != pb.ErrorCode_UNSUPPORTED {
		t.Fatalf("unsupported detector claimed a result: %v", result)
	}
	result, err = stream.Recv()
	if result != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after unsupported result: %v, %v", result, err)
	}
	if implementation.calls.Load() != 1 {
		t.Fatalf("unexpected calls: %d", implementation.calls.Load())
	}
}

func TestInvalidStreamingRequestDoesNotReachHandler(t *testing.T) {
	implementation := &recordingDetector{}
	connection := testConnection(t, plugin.Registration{Detector: implementation})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request := watchRequest()
	request.MaxRecordsPerMessage = nil
	stream, err := pb.NewDetectorClient(connection).Watch(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := stream.Recv()
	if result != nil {
		t.Fatal("invalid stream request returned a result")
	}
	assertRPCError(t, err, codes.InvalidArgument, pb.ErrorCode_INVALID_ARGUMENT)
	if implementation.calls.Load() != 0 {
		t.Fatal("invalid stream request reached the handler")
	}
}

type malformedLifecycle struct {
	plugin.UnimplementedLifecycleServer
	calls atomic.Int32
}

func (s *malformedLifecycle) Status(context.Context, *pb.StatusRequest) (*pb.StatusResult, error) {
	s.calls.Add(1)
	return &pb.StatusResult{Ok: proto.Bool(true)}, nil
}

func TestInvalidOutgoingUnaryResultIsNotDelivered(t *testing.T) {
	implementation := &malformedLifecycle{}
	connection := testConnection(t, plugin.Registration{Lifecycle: implementation})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := pb.NewLifecycleClient(connection).Status(ctx, statusRequest())
	if result != nil {
		t.Fatal("result without outcome reached the client")
	}
	assertRPCError(t, err, codes.Internal, pb.ErrorCode_VALIDATION_FAILED)
	if implementation.calls.Load() != 1 {
		t.Fatal("test did not exercise the outgoing boundary")
	}
}

func TestInvalidOutgoingStreamResultIsNotDelivered(t *testing.T) {
	implementation := &recordingDetector{malformed: true}
	connection := testConnection(t, plugin.Registration{Detector: implementation})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := pb.NewDetectorClient(connection).Watch(ctx, watchRequest())
	if err != nil {
		t.Fatal(err)
	}
	result, err := stream.Recv()
	if result != nil {
		t.Fatal("stream result without outcome reached the client")
	}
	assertRPCError(t, err, codes.Internal, pb.ErrorCode_VALIDATION_FAILED)
	if implementation.calls.Load() != 1 {
		t.Fatal("test did not exercise the outgoing stream boundary")
	}
}

type advisoryFeed struct {
	plugin.UnimplementedFeedServer
	record *pb.AdvisoryRecord
}

func (s advisoryFeed) Sync(context.Context, *pb.FeedSyncRequest) (*pb.FeedSyncResult, error) {
	return &pb.FeedSyncResult{Ok: proto.Bool(true), Outcome: &pb.FeedSyncResult_Value{Value: &pb.FeedBatch{
		Records: []*pb.AdvisoryRecord{s.record}, NextCursor: &pb.Cursor{ProducerId: proto.String("test-feed"), ProducerInstanceId: proto.String(testUUID), Epoch: proto.Uint64(0), Sequence: proto.Uint64(1)}, HasMore: proto.Bool(false),
	}}}, nil
}

func TestFeedResponseRejectsInvalidCVEID(t *testing.T) {
	for _, id := range []string{"CVE-2026-1234", "CVE-2026-1"} {
		t.Run(id, func(t *testing.T) {
			record := advisoryRecord()
			record.CveIds = []string{id}
			connection := testConnection(t, plugin.Registration{Feed: advisoryFeed{record: record}})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result, err := pb.NewFeedClient(connection).Sync(ctx, &pb.FeedSyncRequest{Context: readContext(), SourceProfileId: proto.String("test-feed"), MaxRecords: proto.Uint32(1)})
			if id == "CVE-2026-1" {
				if result != nil {
					t.Fatal("malformed advisory reached the client")
				}
				assertRPCError(t, err, codes.Internal, pb.ErrorCode_VALIDATION_FAILED)
			} else if err != nil || !result.GetOk() || result.GetValue().GetRecords()[0].GetCveIds()[0] != id {
				t.Fatalf("valid feed record failed: %v, %v", result, err)
			}
		})
	}
}
