package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var testScope = enrollment{BootID: "8fe05910-5606-4d70-98b9-1a1af4c6744b", Namespace: "demo", PodName: "observer", PodUID: "dff86727-b862-46e9-a547-e86fb34c3b9b", SandboxID: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64), ContainerName: "target", SandboxAttempt: 2, ContainerAttempt: 1}

type inertRuntime struct {
	cri.UnimplementedRuntimeServiceServer
	t   *testing.T
	ref string
}

func (s *inertRuntime) Version(_ context.Context, req *cri.VersionRequest) (*cri.VersionResponse, error) {
	return &cri.VersionResponse{Version: "0.1.0", RuntimeName: "containerd", RuntimeVersion: "2.2.0", RuntimeApiVersion: "v1"}, nil
}
func (s *inertRuntime) ListPodSandbox(_ context.Context, req *cri.ListPodSandboxRequest) (*cri.ListPodSandboxResponse, error) {
	want := &cri.PodSandboxFilter{Id: testScope.SandboxID, State: &cri.PodSandboxStateValue{State: cri.PodSandboxState_SANDBOX_READY}}
	if !proto.Equal(want, req.Filter) {
		s.t.Error("unscoped upstream sandbox query")
	}
	return &cri.ListPodSandboxResponse{Items: []*cri.PodSandbox{{Id: testScope.SandboxID, Metadata: &cri.PodSandboxMetadata{Name: testScope.PodName, Namespace: testScope.Namespace, Uid: testScope.PodUID, Attempt: 2}, Labels: map[string]string{"private": "not exposed"}}}}, nil
}
func (s *inertRuntime) ListContainers(_ context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	want := &cri.ContainerFilter{Id: testScope.ContainerID, PodSandboxId: testScope.SandboxID, State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}
	if !proto.Equal(want, req.Filter) {
		s.t.Error("unscoped upstream container query")
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{{Id: testScope.ContainerID, PodSandboxId: testScope.SandboxID, State: cri.ContainerState_CONTAINER_RUNNING, Metadata: &cri.ContainerMetadata{Name: "target", Attempt: 1}, ImageRef: s.ref, Annotations: map[string]string{"private": "not exposed"}}}}, nil
}
func (s *inertRuntime) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if req.Verbose || req.PodSandboxId != testScope.SandboxID {
		s.t.Error("unscoped or verbose inspectp")
	}
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Id: testScope.SandboxID, Metadata: &cri.PodSandboxMetadata{Name: testScope.PodName, Namespace: testScope.Namespace, Uid: testScope.PodUID, Attempt: 2}, CreatedAt: 100, Network: &cri.PodSandboxNetworkStatus{Ip: "192.0.2.1"}}, Info: map[string]string{"private": "not exposed"}}, nil
}
func (s *inertRuntime) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if req.Verbose || req.ContainerId != testScope.ContainerID {
		s.t.Error("unscoped or verbose inspect")
	}
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{Id: testScope.ContainerID, Metadata: &cri.ContainerMetadata{Name: "target", Attempt: 1}, State: cri.ContainerState_CONTAINER_RUNNING, CreatedAt: 200, Image: &cri.ImageSpec{Image: "fixture/repo:tag", Annotations: map[string]string{"private": "not exposed"}}, ImageRef: s.ref, LogPath: "/private"}, Info: map[string]string{"private": "not exposed"}}, nil
}

type fixtureConfig struct {
	peer, upstream uint32
	role           string
	directImage    bool
	current        func() bool
	alter          func(string, any)
}

func activeFixture() fixtureConfig {
	uid := uint32(os.Getuid())
	return fixtureConfig{peer: uid, upstream: uid, role: "binding", current: func() bool { return true }}
}

func sockets(t *testing.T, options fixtureConfig) (*grpc.ClientConn, string, *atomic.Int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vm-cri-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	up, err := net.Listen("unix", filepath.Join(dir, "up"))
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	backend := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		calls.Add(1)
		out, err := next(ctx, req)
		if err == nil && options.alter != nil {
			options.alter(info.FullMethod, out)
		}
		return out, err
	}))
	inst := &inertRuntime{t: t, ref: testRef}
	cri.RegisterRuntimeServiceServer(backend, inst)
	go backend.Serve(up)
	t.Cleanup(backend.Stop)
	socket := filepath.Join(dir, "read")
	down, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testScope
	cfg.Role = options.role
	cfg.ProjectDirectImage = options.directImage
	cfg.PeerUID = &options.peer
	srv, closeUp, err := proxyServer(cfg, up.Addr().String(), options.upstream, options.current, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(&uidListener{Listener: down, uid: options.peer})
	t.Cleanup(func() { srv.Stop(); closeUp() })
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, socket, calls
}

func TestMarkerReadScope(t *testing.T) {
	opt := activeFixture()
	opt.role = "marker"
	conn, _, calls := sockets(t, opt)
	client := cri.NewRuntimeServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	v, err := client.Version(ctx, &cri.VersionRequest{Version: "v1"})
	if err != nil || v.GetRuntimeName() != "containerd" {
		t.Fatal(v, err)
	}
	rows, err := client.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{
		State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING},
	}})
	if err != nil || len(rows.GetContainers()) != 1 || rows.Containers[0].GetId() != testScope.ContainerID || rows.Containers[0].GetImageRef() != "" {
		t.Fatal(rows, err)
	}
	pod, err := client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: testScope.SandboxID})
	if err != nil || pod.GetStatus().GetMetadata().GetUid() != testScope.PodUID || pod.GetStatus().GetCreatedAt() != 100 || pod.GetStatus().GetNetwork() != nil {
		t.Fatal(pod, err)
	}
	container, err := client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID})
	if err != nil || container.GetStatus().GetMetadata().GetAttempt() != 1 || container.GetStatus().GetCreatedAt() != 200 || container.GetStatus().GetImage() != nil {
		t.Fatal(container, err)
	}

	before := calls.Load()
	_, err = client.Version(ctx, &cri.VersionRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	_, err = client.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	_, err = client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: testScope.SandboxID, Verbose: true})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	_, err = client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID, Verbose: true})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	_, err = cri.NewImageServiceClient(conn).ImageFsInfo(ctx, &cri.ImageFsInfoRequest{})
	if status.Code(err) != codes.Unimplemented || calls.Load() != before {
		t.Fatal("denied call reached upstream or returned success", err, calls.Load()-before)
	}
}

func TestMarkerReadRejectsInconsistentUpstreamIdentity(t *testing.T) {
	for _, test := range []string{"sandbox attempt", "container slot", "container attempt", "container association", "status timestamp"} {
		t.Run(test, func(t *testing.T) {
			opt := activeFixture()
			opt.role = markerRole
			opt.alter = func(_ string, response any) {
				switch r := response.(type) {
				case *cri.PodSandboxStatusResponse:
					if test == "sandbox attempt" {
						r.Status.Metadata.Attempt++
					}
				case *cri.ListContainersResponse:
					switch test {
					case "container slot":
						r.Containers[0].Metadata.Name = "other"
					case "container attempt":
						r.Containers[0].Metadata.Attempt++
					case "container association":
						r.Containers[0].PodSandboxId = strings.Repeat("d", 64)
					case "status timestamp":
						r.Containers[0].CreatedAt = 201
					}
				}
			}
			conn, _, _ := sockets(t, opt)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c := cri.NewRuntimeServiceClient(conn)
			got, err := c.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID})
			if status.Code(err) != codes.FailedPrecondition || got != nil {
				t.Fatal("inconsistent upstream identity escaped", got, err)
			}
		})
	}
}

var testRef = "fixture/repo@sha256:" + strings.Repeat("c", 64)

func TestEnrolledUnixCalls(t *testing.T) {
	conn, socket, _ := sockets(t, activeFixture())
	cfg := testScope
	c := cri.NewRuntimeServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for _, v := range []string{"", "v1"} {
		response, err := c.Version(ctx, &cri.VersionRequest{Version: v})
		if err != nil || response.GetRuntimeName() != "containerd" {
			t.Fatal(response, err)
		}
	}
	pods, err := c.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{}})
	if err != nil || len(pods.Items) != 1 || len(pods.Items[0].Labels) != 0 {
		t.Fatal(pods, err)
	}
	running := &cri.ListContainersRequest{Filter: &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}}
	containers, err := c.ListContainers(ctx, running)
	if err != nil || len(containers.Containers) != 1 || len(containers.Containers[0].Annotations) != 0 || containers.Containers[0].ImageRef != testRef {
		t.Fatal(containers, err)
	}
	pod, err := c.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: cfg.SandboxID, Verbose: true})
	if err != nil || pod.Status.CreatedAt != 100 || pod.Status.Network != nil || len(pod.Info) != 0 {
		t.Fatal(pod, err)
	}
	target, err := c.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: cfg.ContainerID, Verbose: true})
	if err != nil || target.Status.Image.Image != "fixture/repo:tag" || target.Status.ImageRef != testRef || target.Status.LogPath != "" || len(target.Info) != 0 || len(target.Status.Image.Annotations) != 0 {
		t.Fatal(target, err)
	}
	image := cri.NewImageServiceClient(conn)
	info, err := image.ImageFsInfo(ctx, &cri.ImageFsInfoRequest{})
	if err != nil || !proto.Equal(info, &cri.ImageFsInfoResponse{}) {
		t.Fatal(info, err)
	}
	if _, err = c.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: "foreign"}); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if _, err = c.ListContainers(ctx, &cri.ListContainersRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if _, err = c.StopContainer(ctx, &cri.StopContainerRequest{ContainerId: cfg.ContainerID}); status.Code(err) != codes.Unimplemented {
		t.Fatal(err)
	}
	if _, err = image.ListImages(ctx, &cri.ListImagesRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatal(err)
	}
	t.Run("PinnedK3sCLI", func(t *testing.T) { runPinnedClient(t, socket) })
}

func runPinnedClient(t *testing.T, socket string) {
	bin := os.Getenv("VETOMESH_TEST_PINNED_K3S")
	if bin == "" {
		t.Skip("set VETOMESH_TEST_PINNED_K3S to the reviewed k3s binary to exercise the five commands")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run the pinned CLI fixture as an unprivileged user")
	}
	f, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, 512<<20+1)); err != nil || fmt.Sprintf("%x", h.Sum(nil)) != "08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c" {
		t.Fatal("unexpected K3s hash")
	}
	data := t.TempDir()
	for _, args := range [][]string{{"version"}, {"pods", "-o", "json"}, {"ps", "-o", "json"}, {"inspect", testScope.ContainerID}, {"inspectp", testScope.SandboxID}} {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		command := exec.CommandContext(ctx, "/proc/self/fd/3", append([]string{"crictl", "--runtime-endpoint", "unix://" + socket, "--image-endpoint", "unix://" + socket}, args...)...)
		command.Args[0] = "k3s"
		command.ExtraFiles = []*os.File{f}
		command.Env = []string{"PATH=/usr/bin:/bin", "K3S_DATA_DIR=" + data, "CRI_CONFIG_FILE=/dev/null"}
		output, err := command.Output()
		cancel()
		if err != nil {
			if e, ok := err.(*exec.ExitError); ok {
				t.Fatalf("crictl %v: %v: %s", args, err, e.Stderr)
			}
			t.Fatal(err)
		}
		var row map[string]any
		switch args[0] {
		case "version":
			if !strings.Contains(string(output), "containerd") {
				t.Fatal("missing runtime version")
			}
		default:
			if json.Unmarshal(output, &row) != nil || strings.Contains(string(output), "not exposed") || strings.Contains(string(output), "/private") {
				t.Fatalf("bad projected output for %v", args)
			}
			switch args[0] {
			case "pods", "ps":
				field, id := "items", testScope.SandboxID
				if args[0] == "ps" {
					field, id = "containers", testScope.ContainerID
				}
				a, ok := row[field].([]any)
				if !ok || len(a) != 1 || a[0].(map[string]any)["id"] != id {
					t.Fatal("missing scoped row", args)
				}
			default:
				object, ok := row["status"].(map[string]any)
				if !ok || object["id"] != args[1] {
					t.Fatal("missing scoped status", args)
				}
			}
		}
		t.Log("verified pinned crictl", args[0])
	}
}

func TestSocketIdentityAndBounds(t *testing.T) {
	for _, test := range []string{"client uid", "server uid", "boot", "foreign ID", "oversized request", "unrecognized filter", "unsupported RPC"} {
		t.Run(test, func(t *testing.T) {
			option := activeFixture()
			switch test {
			case "client uid":
				option.peer++
			case "server uid":
				option.upstream++
			case "boot":
				option.current = func() bool { return false }
			}
			conn, _, calls := sockets(t, option)
			client := cri.NewRuntimeServiceClient(conn)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			var err error
			switch test {
			case "foreign ID":
				_, err = client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: strings.Repeat("d", 64)})
			case "oversized request":
				_, err = client.Version(ctx, &cri.VersionRequest{Version: strings.Repeat("v", 8192)})
			case "unrecognized filter":
				req := &cri.ListPodSandboxRequest{Filter: &cri.PodSandboxFilter{}}
				req.Filter.ProtoReflect().SetUnknown([]byte{0x78, 0x01})
				_, err = client.ListPodSandbox(ctx, req)
			case "unsupported RPC":
				_, err = client.RemoveContainer(ctx, &cri.RemoveContainerRequest{ContainerId: testScope.ContainerID})
			default:
				_, err = client.Version(ctx, &cri.VersionRequest{})
			}
			if err == nil || calls.Load() != 0 {
				t.Fatal("request reached upstream or returned success", err, calls.Load())
			}
		})
	}
}

func TestIndependentScopeAndImageEvidence(t *testing.T) {
	for _, test := range []string{"wrong pod uid", "extra sandbox", "wrong container parent", "wrong attempt", "missing image", "conflicting digest", "equivalent refs", "ambiguous raw ID", "oversized upstream", "boot changed after read"} {
		t.Run(test, func(t *testing.T) {
			var current atomic.Bool
			current.Store(true)
			opt := activeFixture()
			opt.current = current.Load
			opt.alter = func(_ string, response any) {
				switch r := response.(type) {
				case *cri.ListPodSandboxResponse:
					switch test {
					case "wrong pod uid":
						r.Items[0].Metadata.Uid = "foreign"
					case "extra sandbox":
						r.Items = append(r.Items, r.Items[0])
					case "oversized upstream":
						r.Items[0].Labels["private"] = strings.Repeat("a", 300<<10)
					}
				case *cri.ListContainersResponse:
					switch test {
					case "wrong container parent":
						r.Containers[0].PodSandboxId = strings.Repeat("c", 64)
					case "wrong attempt":
						r.Containers[0].Metadata.Attempt++
					case "equivalent refs":
						r.Containers[0].ImageRef = "docker-pullable://" + testRef
					case "ambiguous raw ID":
						r.Containers[0].ImageRef = "sha256:" + strings.Repeat("c", 64)
					}
				case *cri.ContainerStatusResponse:
					switch test {
					case "missing image":
						r.Status.ImageRef = ""
					case "conflicting digest":
						r.Status.ImageRef = "fixture/repo@sha256:" + strings.Repeat("e", 64)
					case "ambiguous raw ID":
						r.Status.ImageRef = "sha256:" + strings.Repeat("c", 64)
					case "boot changed after read":
						current.Store(false)
					}
				}
			}
			conn, _, _ := sockets(t, opt)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			reply, err := cri.NewRuntimeServiceClient(conn).ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID, Verbose: true})
			if test == "equivalent refs" || test == "ambiguous raw ID" || test == "conflicting digest" {
				if err != nil {
					t.Fatal(err)
				}
				client := cri.NewRuntimeServiceClient(conn)
				lists, err := client.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}})
				if err != nil {
					t.Fatal(err)
				}
				wantList, wantStatus := testRef, testRef
				switch test {
				case "equivalent refs":
					wantList = "docker-pullable://" + testRef
				case "ambiguous raw ID":
					wantList = "sha256:" + strings.Repeat("c", 64)
					wantStatus = wantList
				case "conflicting digest":
					wantStatus = "fixture/repo@sha256:" + strings.Repeat("e", 64)
				}
				if lists.Containers[0].ImageRef != wantList || reply.Status.ImageRef != wantStatus {
					t.Fatal("original image references changed", lists, reply)
				}
			} else if err == nil || reply != nil {
				t.Fatal("unverified evidence escaped", reply, err)
			}
		})
	}
}

func TestDirectProjectionRejectsContradictoryOrMalformedImageRequests(t *testing.T) {
	const direct = "registry.example/image@sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f"
	const alias = "registry.example/image@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
	const config = "sha256:189763672677480d714c762aeb693e129d186597e7d84319c66615c1725ec297"
	for _, tc := range []struct {
		name, listRequest, statusRequest   string
		directMode, allowList, allowStatus bool
	}{
		{"eligible status alias", direct, direct, true, true, true},
		{"optional status request absent", direct, "", true, true, true},
		{"malformed status request", direct, "bad request", true, true, false},
		{"conflicting status request", direct, alias, true, true, false},
		{"malformed original request", "bad request", "", true, false, false},
		{"missing original request", "", direct, true, false, false},
		{"default projection", "bad request", "bad request", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := activeFixture()
			opt.directImage = tc.directMode
			opt.alter = func(_ string, response any) {
				switch r := response.(type) {
				case *cri.ListContainersResponse:
					row := r.Containers[0]
					row.Image = &cri.ImageSpec{UserSpecifiedImage: tc.listRequest}
					row.ImageId, row.ImageRef, row.CreatedAt = config, config, 200
				case *cri.ContainerStatusResponse:
					r.Status.Image.UserSpecifiedImage = tc.statusRequest
					r.Status.ImageId, r.Status.ImageRef, r.Status.StartedAt = config, alias, 201
				}
			}
			conn, _, _ := sockets(t, opt)
			client := cri.NewRuntimeServiceClient(conn)
			rows, err := client.ListContainers(t.Context(), &cri.ListContainersRequest{Filter: &cri.ContainerFilter{
				State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING},
			}})
			if tc.allowList {
				if err != nil || len(rows.GetContainers()) != 1 {
					t.Fatalf("list projection: %+v %v", rows, err)
				}
				if !tc.directMode && (rows.Containers[0].GetImage() != nil || rows.Containers[0].GetImageId() != "") {
					t.Fatal("default list projection disclosed direct image evidence")
				}
			} else if status.Code(err) != codes.FailedPrecondition || rows != nil {
				t.Fatalf("invalid list evidence reached the reader: %+v %v", rows, err)
			}
			result, err := client.ContainerStatus(t.Context(), &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID})
			if !tc.allowStatus {
				if status.Code(err) != codes.FailedPrecondition || result != nil {
					t.Fatalf("invalid status evidence reached the reader: %+v %v", result, err)
				}
				return
			}
			wantRequest := tc.statusRequest
			if !tc.directMode {
				wantRequest = ""
			}
			if err != nil || result.GetStatus().GetImage().GetUserSpecifiedImage() != wantRequest || result.GetStatus().GetImageRef() != alias {
				t.Fatalf("status projection: %+v %v", result, err)
			}
		})
	}
}

func TestEnrollmentRequiresOriginalFields(t *testing.T) {
	c := testScope
	c.Role = "binding"
	u, peer := uint32(0), uint32(1234)
	c.UpstreamUID = &u
	c.PeerUID = &peer
	c.UpstreamInode = 9
	c.UpstreamDevice = 3
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parseEnrollment(raw, "binding"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"peerUID":1234`, `"peerUID":0`, 1), strings.Replace(string(raw), `"containerAttempt":1`, `"containerAttempt":null`, 1), strings.Replace(string(raw), `"role":"binding"`, `"role":"capability"`, 1), strings.Replace(string(raw), `"role":"binding"`, `"role":"binding","role":"binding"`, 1)} {
		if _, err = parseEnrollment([]byte(bad), "binding"); err == nil {
			t.Fatal("accepted invalid enrollment")
		}
	}
}

func TestMarkerEnrollmentPinsUpstreamPathAndSlot(t *testing.T) {
	c := testScope
	c.Role = markerRole
	c.UpstreamPath = "/run/containerd/containerd.sock"
	c.ContainerName = "capture-target"
	u, peer := uint32(0), uint32(1234)
	c.UpstreamUID = &u
	c.PeerUID = &peer
	c.UpstreamInode = 9
	valid, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseEnrollment(valid, markerRole); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(valid), `,"upstreamPath":"/run/containerd/containerd.sock"`, "", 1),
		strings.Replace(string(valid), `"/run/containerd/containerd.sock"`, `"run/containerd.sock"`, 1),
		strings.Replace(string(valid), `"/run/containerd/containerd.sock"`, `"/run/../run/containerd.sock"`, 1),
		strings.Replace(string(valid), `"capture-target"`, `"CAPTURE"`, 1),
		strings.Replace(string(valid), `"upstreamUID":0`, `"upstreamUID":1234`, 1),
	} {
		if _, err := parseEnrollment([]byte(bad), markerRole); err == nil {
			t.Fatal("accepted invalid marker enrollment", bad)
		}
	}
}

func TestWorkerCRIUpstreamEnrollmentIsScoped(t *testing.T) {
	c := testScope
	c.Role, c.UpstreamPath = "binding", "/run/k0s/containerd.sock"
	uid, peer := uint32(0), uint32(1234)
	c.UpstreamUID, c.PeerUID, c.UpstreamInode = &uid, &peer, 9
	valid, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parseEnrollment(valid, "binding"); err != nil || got.UpstreamPath != c.UpstreamPath {
		t.Fatalf("worker enrollment rejected: %+v %v", got, err)
	}
	for _, path := range []string{"run/k0s/containerd.sock", "/run/k0s/../containerd.sock", "/"} {
		c.UpstreamPath = path
		body, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseEnrollment(body, "binding"); err == nil {
			t.Fatalf("accepted unsafe socket path %q", path)
		}
	}
}
