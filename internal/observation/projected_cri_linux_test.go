package observation

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type projectedCRIFixture struct {
	cri.UnimplementedRuntimeServiceServer
	container, sandbox                                        string
	listImage, runImage                                       string
	requestedImage, statusRequest, listImageID, statusImageID string
	state                                                     cri.ContainerState
	listCalls                                                 atomic.Int32
	sandboxRead                                               atomic.Bool
	exitedAfterSandbox                                        atomic.Bool
}

func (*projectedCRIFixture) Version(_ context.Context, req *cri.VersionRequest) (*cri.VersionResponse, error) {
	if req.GetVersion() != "v1" {
		return nil, errors.New("expected the scoped reader's v1 version request")
	}
	return &cri.VersionResponse{RuntimeName: "containerd", RuntimeVersion: "2.3.6", RuntimeApiVersion: "v1"}, nil
}

func (s *projectedCRIFixture) ListContainers(_ context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	s.listCalls.Add(1)
	filter := req.GetFilter()
	if filter.GetId() != "" || filter.GetPodSandboxId() != "" || filter.GetState() == nil ||
		filter.GetState().GetState() != cri.ContainerState_CONTAINER_RUNNING || len(filter.GetLabelSelector()) != 0 {
		return nil, errors.New("expected the scoped reader's running-container request")
	}
	row := &cri.Container{
		Id: s.container, PodSandboxId: s.sandbox, State: s.state, ImageRef: s.listImage,
		Metadata: &cri.ContainerMetadata{Name: "target", Attempt: 1},
	}
	if s.requestedImage != "" {
		row.Image = &cri.ImageSpec{UserSpecifiedImage: s.requestedImage}
		row.ImageId, row.CreatedAt = s.listImageID, 2
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{row}}, nil
}

func (s *projectedCRIFixture) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if req.GetContainerId() != s.container || req.GetVerbose() || !s.sandboxRead.Load() {
		return nil, errors.New("unexpected container status scope")
	}
	state := s.state
	if s.exitedAfterSandbox.Load() {
		state = cri.ContainerState_CONTAINER_EXITED
	}
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{
		Id: s.container, State: state, CreatedAt: 2, StartedAt: 3, ImageRef: s.runImage, ImageId: s.statusImageID,
		Image:    &cri.ImageSpec{UserSpecifiedImage: s.statusRequest},
		Metadata: &cri.ContainerMetadata{Name: "target", Attempt: 1},
	}}, nil
}

func TestWorkerCRIOnlyMeasuresAnUnambiguousManifest(t *testing.T) {
	const repo = "registry.test/fixture@"
	manifest := "sha256:" + strings.Repeat("a", 64)
	for _, tt := range []struct {
		name, listImage, runImage, want string
		reject                          bool
	}{
		{"observed", repo + manifest, "docker-pullable://" + repo + manifest, manifest, false},
		{"ambiguous raw digest", manifest, repo + manifest, "", false},
		{"other enrolled image", "other.test/fixture@" + manifest, repo + manifest, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "read.sock")
			l, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			fake := &projectedCRIFixture{
				container: strings.Repeat("a", 64), sandbox: strings.Repeat("b", 64),
				state: cri.ContainerState_CONTAINER_RUNNING, listImage: tt.listImage, runImage: tt.runImage,
			}
			cri.RegisterRuntimeServiceServer(server, fake)
			t.Cleanup(server.Stop)
			go server.Serve(l)
			channel, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { channel.Close() })
			e := ProjectedCRIEnrollment{RuntimeVersion: "2.3.6", BootID: "boot-fixture", Namespace: "workloads", Pod: "sample", PodUID: "pod-a", Slot: "target"}
			result, err := readProjectedCRI(t.Context(), cri.NewRuntimeServiceClient(channel), e, fake.container, &tetragon.WorkerProfile{WorkloadImage: repo + manifest})
			if tt.reject {
				if !errors.Is(err, errProjectedCRI) {
					t.Fatalf("mismatched runtime image evidence accepted: %v", err)
				}
				return
			}
			if err != nil || result.ImageDigest != tt.want || result.Pod != "pod-a" || result.Runtime != "containerd@2.3.6" {
				t.Fatalf("incorrect measured CRI identity or image: %+v %v", result, err)
			}
		})
	}
}

const approvedTetragonPlatform = "quay.io/cilium/tetragon@sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f"
const approvedTetragonIndex = "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
const approvedTetragonConfig = "sha256:189763672677480d714c762aeb693e129d186597e7d84319c66615c1725ec297"

func verifiedTetragonAlias(t *testing.T) *oci.PlatformImageAlias {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("../trust/oci/testdata/tetragon-v1.8.0/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	return &oci.PlatformImageAlias{Reference: approvedTetragonIndex, Index: read("index"), Manifest: read("manifest-linux-amd64"), Config: read("image-config")}
}

func TestWorkerCRIIndexAliasNeedsOriginalRequestAndMatchingConfig(t *testing.T) {
	for _, mode := range []string{"qualified alias", "direct report", "missing original request", "index requested", "conflicting status request", "wrong status config", "wrong list config", "wrong list ref", "bare index", "other repository"} {
		t.Run(mode, func(t *testing.T) {
			fake := &projectedCRIFixture{
				container: strings.Repeat("a", 64), sandbox: strings.Repeat("b", 64), state: cri.ContainerState_CONTAINER_RUNNING,
				listImage: approvedTetragonConfig, runImage: approvedTetragonIndex, requestedImage: approvedTetragonPlatform,
				listImageID: approvedTetragonConfig, statusImageID: approvedTetragonConfig,
			}
			switch mode {
			case "direct report":
				fake.runImage = approvedTetragonPlatform
			case "missing original request":
				fake.requestedImage = ""
			case "index requested":
				fake.requestedImage = approvedTetragonIndex
			case "conflicting status request":
				fake.statusRequest = approvedTetragonIndex
			case "wrong status config":
				fake.statusImageID = imageManifest(approvedTetragonPlatform)
			case "wrong list config":
				fake.listImageID = imageManifest(approvedTetragonPlatform)
			case "wrong list ref":
				fake.listImage = imageManifest(approvedTetragonPlatform)
			case "bare index":
				fake.runImage = imageManifest(approvedTetragonIndex)
			case "other repository":
				fake.runImage = "other.example/tetragon@" + imageManifest(approvedTetragonIndex)
			}
			socket := filepath.Join(t.TempDir(), "read.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			cri.RegisterRuntimeServiceServer(server, fake)
			t.Cleanup(server.Stop)
			go server.Serve(listener)
			channel, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			defer channel.Close()
			e := ProjectedCRIEnrollment{RuntimeVersion: "2.3.6", BootID: "boot-fixture", Namespace: "workloads", Pod: "sample", PodUID: "pod-a", Slot: "target"}
			w := &tetragon.WorkerProfile{WorkloadImage: approvedTetragonPlatform, WorkloadImageAlias: verifiedTetragonAlias(t)}
			result, err := readProjectedCRI(t.Context(), cri.NewRuntimeServiceClient(channel), e, fake.container, w)
			if mode == "qualified alias" || mode == "direct report" {
				if err != nil || result.ImageDigest != imageManifest(approvedTetragonPlatform) || result.ImageReport != fake.runImage {
					t.Fatalf("unexpected alias evidence: %+v %v", result, err)
				}
			} else if !errors.Is(err, errProjectedCRI) {
				t.Fatalf("unverified runtime image accepted: %+v %v", result, err)
			}
		})
	}
}

func (s *projectedCRIFixture) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if req.GetPodSandboxId() != s.sandbox || req.GetVerbose() {
		return nil, errors.New("unexpected Pod sandbox status scope")
	}
	s.sandboxRead.Store(true)
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{
		Id: s.sandbox, State: cri.PodSandboxState_SANDBOX_READY, CreatedAt: 1,
		Metadata: &cri.PodSandboxMetadata{Name: "sample", Namespace: "workloads", Uid: "pod-a"},
	}}, nil
}

func TestProjectedMarkerCRIAuthenticatesSocketAndChecksIndependentRuntime(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the local fixture needs a non-root Unix peer")
	}
	socket := filepath.Join(t.TempDir(), "read.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	fake := &projectedCRIFixture{
		container: strings.Repeat("a", 64), sandbox: strings.Repeat("b", 64),
		state: cri.ContainerState_CONTAINER_RUNNING,
	}
	cri.RegisterRuntimeServiceServer(server, fake)
	t.Cleanup(server.Stop)
	go server.Serve(listener)
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	e := ProjectedCRIEnrollment{
		Socket: socket, PeerUID: uint32(os.Geteuid()), RuntimeVersion: "2.3.6", BootID: boot,
		Namespace: "workloads", Pod: "sample", PodUID: "pod-a", Slot: "target", ContainerID: "containerd://" + fake.container,
	}
	if err := VerifyProjectedMarkerCRI(t.Context(), e); !errors.Is(err, errProjectedCRI) {
		t.Fatalf("accepted a peer running as the observation source UID: %v", err)
	}
	if err := verifyProjectedMarkerCRI(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if got := fake.listCalls.Load(); got != 1 {
		t.Fatalf("want one independent list call, got %d", got)
	}
	fake.exitedAfterSandbox.Store(true)
	if err := verifyProjectedMarkerCRI(t.Context(), e); !errors.Is(err, errProjectedCRI) {
		t.Fatalf("accepted container that exited before the final status sample: %v", err)
	}
	fake.exitedAfterSandbox.Store(false)
	alias := filepath.Join(filepath.Dir(socket), "alias.sock")
	if err := os.Symlink(socket, alias); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		change func(*ProjectedCRIEnrollment)
	}{
		{"wrong boot", func(e *ProjectedCRIEnrollment) { e.BootID += "0" }},
		{"wrong Unix peer", func(e *ProjectedCRIEnrollment) { e.PeerUID++ }},
		{"unrestricted root peer", func(e *ProjectedCRIEnrollment) { e.PeerUID = 0 }},
		{"socket alias", func(e *ProjectedCRIEnrollment) { e.Socket = alias }},
		{"containerd version drift", func(e *ProjectedCRIEnrollment) { e.RuntimeVersion = "2.3.7" }},
		{"same-named replacement", func(e *ProjectedCRIEnrollment) { e.PodUID = "pod-b" }},
		{"wrong regular slot", func(e *ProjectedCRIEnrollment) { e.Slot = "other" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := e
			tt.change(&other)
			if err := verifyProjectedMarkerCRI(t.Context(), other); !errors.Is(err, errProjectedCRI) {
				t.Fatalf("wanted scoped refusal, got %v", err)
			}
		})
	}
}
