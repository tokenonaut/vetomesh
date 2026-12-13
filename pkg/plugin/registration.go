package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Registration selects implementations, not privileges. Nil points return domain UNSUPPORTED.
type Registration struct {
	Lifecycle       pb.LifecycleServer
	Feed            pb.FeedServer
	Inventory       pb.InventoryServer
	Analyzer        pb.AnalyzerServer
	ProgramProvider pb.ProgramProviderServer
	Detector        pb.DetectorServer
	Validator       pb.ValidatorServer
	Enricher        pb.EnricherServer
	Exporter        pb.ExporterServer
	Responder       pb.ResponderServer
}

// NewServer installs the closed wire boundary. The caller supplies authenticated transport.
// This helper starts no listener and implements no mutation, trust verification or policy engine.
func NewServer(registration Registration, options ...grpc.ServerOption) *grpc.Server {
	options = append(options, grpc.MaxRecvMsgSize(MaxEnvelopeBytes), grpc.MaxSendMsgSize(MaxEnvelopeBytes), grpc.ForceServerCodec(wireCodec{}))
	server := grpc.NewServer(options...)
	if registration.Lifecycle == nil {
		registration.Lifecycle = UnimplementedLifecycleServer{}
	}
	pb.RegisterLifecycleServer(closedRegistrar{server}, registration.Lifecycle)
	if registration.Feed == nil {
		registration.Feed = UnimplementedFeedServer{}
	}
	pb.RegisterFeedServer(closedRegistrar{server}, registration.Feed)
	if registration.Inventory == nil {
		registration.Inventory = UnimplementedInventoryServer{}
	}
	pb.RegisterInventoryServer(closedRegistrar{server}, registration.Inventory)
	if registration.Analyzer == nil {
		registration.Analyzer = UnimplementedAnalyzerServer{}
	}
	pb.RegisterAnalyzerServer(closedRegistrar{server}, registration.Analyzer)
	if registration.ProgramProvider == nil {
		registration.ProgramProvider = UnimplementedProgramProviderServer{}
	}
	pb.RegisterProgramProviderServer(closedRegistrar{server}, registration.ProgramProvider)
	if registration.Detector == nil {
		registration.Detector = UnimplementedDetectorServer{}
	}
	pb.RegisterDetectorServer(closedRegistrar{server}, registration.Detector)
	if registration.Validator == nil {
		registration.Validator = UnimplementedValidatorServer{}
	}
	pb.RegisterValidatorServer(closedRegistrar{server}, registration.Validator)
	if registration.Enricher == nil {
		registration.Enricher = UnimplementedEnricherServer{}
	}
	pb.RegisterEnricherServer(closedRegistrar{server}, registration.Enricher)
	if registration.Exporter == nil {
		registration.Exporter = UnimplementedExporterServer{}
	}
	pb.RegisterExporterServer(closedRegistrar{server}, registration.Exporter)
	if registration.Responder == nil {
		registration.Responder = UnimplementedResponderServer{}
	}
	pb.RegisterResponderServer(closedRegistrar{server}, registration.Responder)
	return server
}

type wireCodec struct{}

func (wireCodec) Name() string { return "proto" }
func (wireCodec) Marshal(value any) ([]byte, error) {
	message, ok := value.(proto.Message)
	if !ok {
		return nil, status.Error(codes.Internal, "response is not a protobuf message")
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		return nil, boundaryError(codes.Internal, pb.ErrorCode_VALIDATION_FAILED, err)
	}
	return data, nil
}
func (wireCodec) Unmarshal(data []byte, value any) error {
	message, ok := value.(proto.Message)
	if !ok {
		return status.Error(codes.InvalidArgument, "request is not a protobuf message")
	}
	if len(data) > MaxEnvelopeBytes {
		return fmt.Errorf("envelope exceeds 4 MiB")
	}
	if err := checkBinary(data, message.ProtoReflect().Descriptor(), 0); err != nil {
		return err
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: false, RecursionLimit: MaxDepth}).Unmarshal(data, message); err != nil {
		return err
	}
	return nil
}
func boundaryError(transport codes.Code, code pb.ErrorCode_Value, err error) error {
	message := "ABI validation failed: " + err.Error()
	if len(message) > 2048 {
		message = message[:2045]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
		message += "..."
	}
	detail := &pb.Error{Code: code.Enum(), Message: proto.String(message), Retryable: proto.Bool(false)}
	state, detailErr := status.New(transport, detail.GetMessage()).WithDetails(detail)
	if detailErr != nil {
		return status.Error(transport, "ABI validation failed")
	}
	return state.Err()
}
func unsupported(method string) *pb.Error {
	return &pb.Error{Code: pb.ErrorCode_UNSUPPORTED.Enum(), Message: proto.String(fmt.Sprintf("%s is not implemented", method)), Retryable: proto.Bool(false)}
}

// UnimplementedLifecycleServer returns explicit domain errors without claiming any backend result.
type UnimplementedLifecycleServer struct {
	pb.UnimplementedLifecycleServer
}

func (UnimplementedLifecycleServer) Probe(context.Context, *pb.ProbeRequest) (*pb.ProbeResult, error) {
	return &pb.ProbeResult{Ok: proto.Bool(false), Outcome: &pb.ProbeResult_Error{Error: unsupported("Lifecycle.Probe")}}, nil
}

func (UnimplementedLifecycleServer) Plan(context.Context, *pb.PlanRequest) (*pb.PlanResult, error) {
	return &pb.PlanResult{Ok: proto.Bool(false), Outcome: &pb.PlanResult_Error{Error: unsupported("Lifecycle.Plan")}}, nil
}

func (UnimplementedLifecycleServer) Stage(context.Context, *pb.StageRequest) (*pb.StageResult, error) {
	return &pb.StageResult{Ok: proto.Bool(false), Outcome: &pb.StageResult_Error{Error: unsupported("Lifecycle.Stage")}}, nil
}

func (UnimplementedLifecycleServer) Validate(context.Context, *pb.ValidateRequest) (*pb.ValidateResult, error) {
	return &pb.ValidateResult{Ok: proto.Bool(false), Outcome: &pb.ValidateResult_Error{Error: unsupported("Lifecycle.Validate")}}, nil
}

func (UnimplementedLifecycleServer) Activate(context.Context, *pb.ActivateRequest) (*pb.ActivateResult, error) {
	return &pb.ActivateResult{Ok: proto.Bool(false), Outcome: &pb.ActivateResult_Error{Error: unsupported("Lifecycle.Activate")}}, nil
}

func (UnimplementedLifecycleServer) Status(context.Context, *pb.StatusRequest) (*pb.StatusResult, error) {
	return &pb.StatusResult{Ok: proto.Bool(false), Outcome: &pb.StatusResult_Error{Error: unsupported("Lifecycle.Status")}}, nil
}

func (UnimplementedLifecycleServer) Rollback(context.Context, *pb.RollbackRequest) (*pb.RollbackResult, error) {
	return &pb.RollbackResult{Ok: proto.Bool(false), Outcome: &pb.RollbackResult_Error{Error: unsupported("Lifecycle.Rollback")}}, nil
}

func (UnimplementedLifecycleServer) Unload(context.Context, *pb.UnloadRequest) (*pb.UnloadResult, error) {
	return &pb.UnloadResult{Ok: proto.Bool(false), Outcome: &pb.UnloadResult_Error{Error: unsupported("Lifecycle.Unload")}}, nil
}

// UnimplementedFeedServer returns explicit domain errors without claiming any backend result.
type UnimplementedFeedServer struct{ pb.UnimplementedFeedServer }

func (UnimplementedFeedServer) Sync(context.Context, *pb.FeedSyncRequest) (*pb.FeedSyncResult, error) {
	return &pb.FeedSyncResult{Ok: proto.Bool(false), Outcome: &pb.FeedSyncResult_Error{Error: unsupported("Feed.Sync")}}, nil
}

// UnimplementedInventoryServer returns explicit domain errors without claiming any backend result.
type UnimplementedInventoryServer struct {
	pb.UnimplementedInventoryServer
}

func (UnimplementedInventoryServer) Collect(context.Context, *pb.InventoryCollectRequest) (*pb.InventoryCollectResult, error) {
	return &pb.InventoryCollectResult{Ok: proto.Bool(false), Outcome: &pb.InventoryCollectResult_Error{Error: unsupported("Inventory.Collect")}}, nil
}

// UnimplementedAnalyzerServer returns explicit domain errors without claiming any backend result.
type UnimplementedAnalyzerServer struct{ pb.UnimplementedAnalyzerServer }

func (UnimplementedAnalyzerServer) Assess(context.Context, *pb.AnalyzerAssessRequest) (*pb.AnalyzerAssessResult, error) {
	return &pb.AnalyzerAssessResult{Ok: proto.Bool(false), Outcome: &pb.AnalyzerAssessResult_Error{Error: unsupported("Analyzer.Assess")}}, nil
}

// UnimplementedProgramProviderServer returns explicit domain errors without claiming any backend result.
type UnimplementedProgramProviderServer struct {
	pb.UnimplementedProgramProviderServer
}

func (UnimplementedProgramProviderServer) Resolve(context.Context, *pb.ProgramResolveRequest) (*pb.ProgramProviderResolveResult, error) {
	return &pb.ProgramProviderResolveResult{Ok: proto.Bool(false), Outcome: &pb.ProgramProviderResolveResult_Error{Error: unsupported("ProgramProvider.Resolve")}}, nil
}

// UnimplementedDetectorServer returns explicit domain errors without claiming any backend result.
type UnimplementedDetectorServer struct{ pb.UnimplementedDetectorServer }

func (UnimplementedDetectorServer) Watch(_ *pb.DetectorWatchRequest, stream grpc.ServerStreamingServer[pb.DetectorWatchResult]) error {
	return stream.Send(&pb.DetectorWatchResult{Ok: proto.Bool(false), Outcome: &pb.DetectorWatchResult_Error{Error: unsupported("Detector.Watch")}})
}

// UnimplementedValidatorServer returns explicit domain errors without claiming any backend result.
type UnimplementedValidatorServer struct {
	pb.UnimplementedValidatorServer
}

func (UnimplementedValidatorServer) Attest(context.Context, *pb.ValidatorAttestRequest) (*pb.ValidatorAttestResult, error) {
	return &pb.ValidatorAttestResult{Ok: proto.Bool(false), Outcome: &pb.ValidatorAttestResult_Error{Error: unsupported("Validator.Attest")}}, nil
}

// UnimplementedEnricherServer returns explicit domain errors without claiming any backend result.
type UnimplementedEnricherServer struct{ pb.UnimplementedEnricherServer }

func (UnimplementedEnricherServer) Enrich(context.Context, *pb.EnricherRequest) (*pb.EnricherEnrichResult, error) {
	return &pb.EnricherEnrichResult{Ok: proto.Bool(false), Outcome: &pb.EnricherEnrichResult_Error{Error: unsupported("Enricher.Enrich")}}, nil
}

// UnimplementedExporterServer returns explicit domain errors without claiming any backend result.
type UnimplementedExporterServer struct{ pb.UnimplementedExporterServer }

func (UnimplementedExporterServer) Export(context.Context, *pb.ExporterRequest) (*pb.ExporterExportResult, error) {
	return &pb.ExporterExportResult{Ok: proto.Bool(false), Outcome: &pb.ExporterExportResult_Error{Error: unsupported("Exporter.Export")}}, nil
}

// UnimplementedResponderServer returns explicit domain errors without claiming any backend result.
type UnimplementedResponderServer struct {
	pb.UnimplementedResponderServer
}

func (UnimplementedResponderServer) Respond(context.Context, *pb.ResponderRequest) (*pb.ResponderRespondResult, error) {
	return &pb.ResponderRespondResult{Ok: proto.Bool(false), Outcome: &pb.ResponderRespondResult_Error{Error: unsupported("Responder.Respond")}}, nil
}

// Generated registration runs its embedding checks before this registrar wraps dispatch.
type closedRegistrar struct{ server *grpc.Server }

func (r closedRegistrar) RegisterService(descriptor *grpc.ServiceDesc, implementation any) {
	closed := *descriptor
	closed.Methods = append([]grpc.MethodDesc(nil), descriptor.Methods...)
	for i := range closed.Methods {
		handler := closed.Methods[i].Handler
		closed.Methods[i].Handler = func(server any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			checkedDecode := func(value any) error {
				if err := decode(value); err != nil {
					return boundaryError(codes.InvalidArgument, pb.ErrorCode_INVALID_ARGUMENT, fmt.Errorf("invalid protobuf envelope"))
				}
				if err := ValidateMessage(value.(proto.Message)); err != nil {
					return boundaryError(codes.InvalidArgument, errorCode(err), err)
				}
				return nil
			}
			result, err := handler(server, ctx, checkedDecode, interceptor)
			if err != nil {
				return nil, err
			}
			message, ok := result.(proto.Message)
			if !ok {
				return nil, status.Error(codes.Internal, "handler returned no protobuf result")
			}
			if err := ValidateMessage(message); err != nil {
				return nil, boundaryError(codes.Internal, pb.ErrorCode_VALIDATION_FAILED, err)
			}
			return result, nil
		}
	}
	closed.Streams = append([]grpc.StreamDesc(nil), descriptor.Streams...)
	for i := range closed.Streams {
		handler := closed.Streams[i].Handler
		closed.Streams[i].Handler = func(server any, stream grpc.ServerStream) error { return handler(server, closedStream{stream}) }
	}
	r.server.RegisterService(&closed, implementation)
}

type closedStream struct{ grpc.ServerStream }

func (s closedStream) RecvMsg(value any) error {
	if err := s.ServerStream.RecvMsg(value); err != nil {
		if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled || status.Code(err) == codes.DeadlineExceeded {
			return err
		}
		return boundaryError(codes.InvalidArgument, pb.ErrorCode_INVALID_ARGUMENT, fmt.Errorf("invalid protobuf stream envelope"))
	}
	if err := ValidateMessage(value.(proto.Message)); err != nil {
		return boundaryError(codes.InvalidArgument, errorCode(err), err)
	}
	return nil
}
func (s closedStream) SendMsg(value any) error {
	if err := ValidateMessage(value.(proto.Message)); err != nil {
		return boundaryError(codes.Internal, pb.ErrorCode_VALIDATION_FAILED, err)
	}
	return s.ServerStream.SendMsg(value)
}
