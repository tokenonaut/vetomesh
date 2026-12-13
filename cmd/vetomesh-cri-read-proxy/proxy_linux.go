package main

import (
	"context"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var (
	denied            = status.Error(codes.PermissionDenied, "request outside enrolled read scope")
	unavailable       = status.Error(codes.FailedPrecondition, "enrolled runtime evidence unavailable")
	versionToken      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")
	imageToken        = regexp.MustCompile(`^[A-Za-z0-9\[][A-Za-z0-9./_:@+\[\]-]{0,383}$`)
	imageConfigDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func directImageReference(ref string) bool {
	repo, digest, ok := strings.Cut(ref, "@")
	return ok && repo != "" && imageToken.MatchString(ref) && imageConfigDigest.MatchString(digest)
}

type readService struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	cfg      enrollment
	upstream cri.RuntimeServiceClient
}

func (s *readService) Version(ctx context.Context, r *cri.VersionRequest) (*cri.VersionResponse, error) {
	if !proto.Equal(r, &cri.VersionRequest{Version: "v1"}) && (s.cfg.Role == markerRole || !proto.Equal(r, &cri.VersionRequest{})) {
		return nil, denied
	}
	v, err := s.upstream.Version(ctx, &cri.VersionRequest{Version: r.Version})
	if err != nil || v.GetRuntimeName() != "containerd" || !versionToken.MatchString(v.GetVersion()) || !versionToken.MatchString(v.GetRuntimeVersion()) || v.GetRuntimeApiVersion() != "v1" {
		return nil, unavailable
	}
	return &cri.VersionResponse{Version: v.Version, RuntimeName: v.RuntimeName, RuntimeVersion: v.RuntimeVersion, RuntimeApiVersion: v.RuntimeApiVersion}, nil
}

// The pinned image client requires a successful ImageFsInfo bootstrap. It
// consumes no filesystem data on this path and has no access to image methods.
func (s *readService) ImageFsInfo(_ context.Context, r *cri.ImageFsInfoRequest) (*cri.ImageFsInfoResponse, error) {
	if !proto.Equal(r, &cri.ImageFsInfoRequest{}) {
		return nil, denied
	}
	return &cri.ImageFsInfoResponse{}, nil
}

func (s *readService) podMetadata(m *cri.PodSandboxMetadata) (*cri.PodSandboxMetadata, error) {
	c := s.cfg
	if m == nil || m.Namespace != c.Namespace || m.Name != c.PodName || m.Uid != c.PodUID || m.Attempt != c.SandboxAttempt {
		return nil, unavailable
	}
	return &cri.PodSandboxMetadata{Namespace: m.Namespace, Name: m.Name, Uid: m.Uid, Attempt: m.Attempt}, nil
}

func (s *readService) pod(ctx context.Context) (*cri.PodSandbox, error) {
	r, err := s.upstream.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{
		Id: s.cfg.SandboxID, State: &cri.PodSandboxStateValue{State: cri.PodSandboxState_SANDBOX_READY},
	}})
	if err != nil || len(r.GetItems()) != 1 {
		return nil, unavailable
	}
	p := r.Items[0]
	if p.GetId() != s.cfg.SandboxID || p.GetState() != cri.PodSandboxState_SANDBOX_READY {
		return nil, unavailable
	}
	meta, err := s.podMetadata(p.Metadata)
	if err != nil {
		return nil, err
	}
	return &cri.PodSandbox{Id: p.Id, State: p.State, Metadata: meta}, nil
}

func (s *readService) ListPodSandbox(ctx context.Context, r *cri.ListPodSandboxRequest) (*cri.ListPodSandboxResponse, error) {
	if s.cfg.Role == markerRole || !proto.Equal(r, &cri.ListPodSandboxRequest{}) && !proto.Equal(r, &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{}}) {
		return nil, denied
	}
	p, err := s.pod(ctx)
	if err != nil {
		return nil, err
	}
	return &cri.ListPodSandboxResponse{Items: []*cri.PodSandbox{p}}, nil
}

func (s *readService) PodSandboxStatus(ctx context.Context, r *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if r.GetPodSandboxId() != s.cfg.SandboxID || !proto.Equal(r, &cri.PodSandboxStatusRequest{PodSandboxId: s.cfg.SandboxID, Verbose: s.cfg.Role != markerRole && r.GetVerbose()}) {
		return nil, denied
	}
	p, err := s.podStatus(ctx)
	if err != nil {
		return nil, err
	}
	return &cri.PodSandboxStatusResponse{Status: p}, nil
}

func (s *readService) podStatus(ctx context.Context) (*cri.PodSandboxStatus, error) {
	resp, err := s.upstream.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: s.cfg.SandboxID})
	p := resp.GetStatus()
	if err != nil || p.GetId() != s.cfg.SandboxID || p.GetState() != cri.PodSandboxState_SANDBOX_READY || p.GetCreatedAt() <= 0 {
		return nil, unavailable
	}
	meta, err := s.podMetadata(p.Metadata)
	if err != nil {
		return nil, err
	}
	return &cri.PodSandboxStatus{Id: p.Id, State: p.State, CreatedAt: p.CreatedAt, Metadata: meta}, nil
}

func (s *readService) container(ctx context.Context) (*cri.Container, error) {
	if s.cfg.Role == markerRole {
		if _, err := s.podStatus(ctx); err != nil {
			return nil, err
		}
	} else if _, err := s.pod(ctx); err != nil {
		return nil, err
	}
	r, err := s.upstream.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{
		Id: s.cfg.ContainerID, PodSandboxId: s.cfg.SandboxID, State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING},
	}})
	if err != nil || len(r.GetContainers()) != 1 {
		return nil, unavailable
	}
	c := r.Containers[0]
	if c.GetId() != s.cfg.ContainerID || c.GetPodSandboxId() != s.cfg.SandboxID || c.GetMetadata().GetName() != s.cfg.ContainerName ||
		c.GetMetadata().GetAttempt() != s.cfg.ContainerAttempt || c.GetState() != cri.ContainerState_CONTAINER_RUNNING {
		return nil, unavailable
	}
	row := &cri.Container{Id: c.Id, PodSandboxId: c.PodSandboxId, State: c.State, Metadata: &cri.ContainerMetadata{Name: c.Metadata.Name, Attempt: c.Metadata.Attempt}}
	if s.cfg.Role == markerRole {
		if c.GetCreatedAt() < 0 {
			return nil, unavailable
		}
		row.CreatedAt = c.GetCreatedAt()
		return row, nil
	}
	// List image metadata is optional. Withhold an unsafe token while
	// preserving the independently checked container identity.
	ref := c.GetImageRef()
	if !imageToken.MatchString(ref) {
		ref = ""
	}
	row.ImageRef = ref
	if s.cfg.ProjectDirectImage {
		create := c.GetImage().GetUserSpecifiedImage()
		if !directImageReference(create) || !imageConfigDigest.MatchString(c.GetImageId()) ||
			c.GetImageRef() != c.GetImageId() || c.GetCreatedAt() <= 0 {
			return nil, unavailable
		}
		row.CreatedAt = c.GetCreatedAt()
		row.ImageId = c.GetImageId()
		row.Image = &cri.ImageSpec{UserSpecifiedImage: create}
	}
	return row, nil
}

func (s *readService) ListContainers(ctx context.Context, r *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	want := &cri.ListContainersRequest{Filter: &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}}
	if !proto.Equal(r, want) {
		return nil, denied
	}
	c, err := s.container(ctx)
	if err != nil {
		return nil, err
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{c}}, nil
}

func (s *readService) ContainerStatus(ctx context.Context, r *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if r.GetContainerId() != s.cfg.ContainerID || !proto.Equal(r, &cri.ContainerStatusRequest{ContainerId: s.cfg.ContainerID, Verbose: s.cfg.Role != markerRole && r.GetVerbose()}) {
		return nil, denied
	}
	// ContainerStatus has no PodSandboxId. Obtain the association from a fresh,
	// scoped list before disclosing status for this immutable full container ID.
	c, err := s.container(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := s.upstream.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: s.cfg.ContainerID})
	v := resp.GetStatus()
	if err != nil || v.GetId() != c.Id || v.GetState() != c.State || v.GetCreatedAt() <= 0 ||
		v.GetMetadata().GetName() != c.Metadata.Name || v.GetMetadata().GetAttempt() != c.Metadata.Attempt {
		return nil, unavailable
	}
	result := &cri.ContainerStatus{Id: v.Id, Metadata: &cri.ContainerMetadata{Name: v.Metadata.Name, Attempt: v.Metadata.Attempt}, State: v.State, CreatedAt: v.CreatedAt}
	if s.cfg.Role == markerRole {
		if c.CreatedAt != 0 && c.CreatedAt != v.CreatedAt || v.StartedAt != 0 && v.StartedAt < v.CreatedAt || v.FinishedAt != 0 {
			return nil, unavailable
		}
		result.StartedAt = v.StartedAt
		return &cri.ContainerStatusResponse{Status: result}, nil
	}
	if !imageToken.MatchString(v.GetImage().GetImage()) || !imageToken.MatchString(v.GetImageRef()) {
		return nil, unavailable
	}
	// List and status report their own original image references. The enrolled
	// producer compares them before it emits a manifest digest.
	result.Image = &cri.ImageSpec{Image: v.Image.Image}
	result.ImageRef = v.ImageRef
	if s.cfg.ProjectDirectImage {
		// An omitted status request is legitimate. A present request must
		// agree with the already validated original list record.
		requested := v.GetImage().GetUserSpecifiedImage()
		if c.GetCreatedAt() != v.GetCreatedAt() || c.GetImageId() != v.GetImageId() ||
			(requested != "" && requested != c.GetImage().GetUserSpecifiedImage()) ||
			!directImageReference(v.GetImageRef()) || v.GetStartedAt() < v.GetCreatedAt() || v.GetFinishedAt() != 0 {
			return nil, unavailable
		}
		result.Image.UserSpecifiedImage = requested
		result.ImageId = v.ImageId
		result.StartedAt = v.StartedAt
		result.FinishedAt = v.FinishedAt
	}
	return &cri.ContainerStatusResponse{Status: result}, nil
}
