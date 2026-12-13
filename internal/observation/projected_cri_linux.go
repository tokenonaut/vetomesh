package observation

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"k8s.io/apimachinery/pkg/util/validation"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var (
	errProjectedCRI   = errors.New("enrolled marker CRI identity unavailable")
	markerCRIObjectID = regexp.MustCompile(`^[a-f0-9]{64}$`)
	markerCRIRuntime  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
)

// ProjectedCRIEnrollment names a separately administered scoped CRI reader.
// The socket and runtime pin come from installation, never an exporter record.
type ProjectedCRIEnrollment struct {
	Socket                       string
	PeerUID                      uint32
	RuntimeVersion, BootID       string
	Namespace, Pod, PodUID, Slot string
	ContainerID                  string
}

// VerifyProjectedMarkerCRI samples the exact running sandbox and container
// through the enrolled Unix peer and brackets the reads with boot and socket
// checks. It does not expose the container runtime socket or perform writes.
func VerifyProjectedMarkerCRI(ctx context.Context, e ProjectedCRIEnrollment) error {
	if e.PeerUID == uint32(os.Geteuid()) {
		return errProjectedCRI
	}
	return verifyProjectedMarkerCRI(ctx, e)
}

func verifyProjectedMarkerCRI(ctx context.Context, e ProjectedCRIEnrollment) error {
	const prefix = "containerd://"
	id := strings.TrimPrefix(e.ContainerID, prefix)
	if e.PeerUID == 0 || id == e.ContainerID || !markerCRIObjectID.MatchString(id) || !markerCRIRuntime.MatchString(e.RuntimeVersion) ||
		e.BootID == "" || e.PodUID == "" || len(validation.IsDNS1123Label(e.Namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(e.Pod)) != 0 || len(validation.IsDNS1123Label(e.Slot)) != 0 {
		return errProjectedCRI
	}
	bootMatches := func() bool {
		boot, err := capabilities.LocalBootID()
		return err == nil && boot == e.BootID
	}
	start, err := markerCRISocket(e.Socket, e.PeerUID)
	if err != nil || !bootMatches() {
		return errProjectedCRI
	}
	socketMatches := func() bool {
		got, err := markerCRISocket(e.Socket, e.PeerUID)
		return err == nil && os.SameFile(start, got)
	}
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		if !socketMatches() {
			return nil, errProjectedCRI
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", e.Socket)
		if err != nil {
			return nil, errProjectedCRI
		}
		if !markerCRIPeer(conn, e.PeerUID) || !socketMatches() {
			conn.Close()
			return nil, errProjectedCRI
		}
		return conn, nil
	}
	channel, err := grpc.NewClient("passthrough:///enrolled-marker-cri",
		grpc.WithContextDialer(dial), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(256<<10), grpc.MaxCallSendMsgSize(4<<10)))
	if err != nil {
		return errProjectedCRI
	}
	defer channel.Close()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if _, err := readProjectedCRI(ctx, cri.NewRuntimeServiceClient(channel), e, id, nil); err != nil ||
		ctx.Err() != nil || !bootMatches() || !socketMatches() {
		return errProjectedCRI
	}
	return nil
}

func readProjectedCRI(ctx context.Context, client cri.RuntimeServiceClient, e ProjectedCRIEnrollment, id string, worker *tetragon.WorkerProfile) (criSample, error) {
	version, err := client.Version(ctx, &cri.VersionRequest{Version: "v1"})
	if err != nil || version.GetRuntimeName() != "containerd" || version.GetRuntimeVersion() != e.RuntimeVersion ||
		version.GetRuntimeApiVersion() != "v1" {
		return criSample{}, errProjectedCRI
	}
	list, err := client.ListContainers(ctx, &cri.ListContainersRequest{
		Filter: &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}},
	})
	rows := list.GetContainers()
	if err != nil || len(rows) != 1 {
		return criSample{}, errProjectedCRI
	}
	row := rows[0]
	if row.GetId() != id || !markerCRIObjectID.MatchString(row.GetPodSandboxId()) || row.GetPodSandboxId() == id ||
		row.GetMetadata() == nil || row.GetMetadata().GetName() != e.Slot ||
		row.GetState() != cri.ContainerState_CONTAINER_RUNNING {
		return criSample{}, errProjectedCRI
	}
	sandbox, err := client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: row.GetPodSandboxId()})
	s := sandbox.GetStatus()
	meta := s.GetMetadata()
	if err != nil || s.GetId() != row.GetPodSandboxId() || s.GetState() != cri.PodSandboxState_SANDBOX_READY ||
		s.GetCreatedAt() <= 0 ||
		meta.GetUid() != e.PodUID || meta.GetName() != e.Pod || meta.GetNamespace() != e.Namespace {
		return criSample{}, errProjectedCRI
	}
	container, err := client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: id})
	status := container.GetStatus()
	if err != nil || status.GetId() != id || status.GetMetadata().GetName() != e.Slot ||
		status.GetMetadata().GetAttempt() != row.GetMetadata().GetAttempt() || status.GetCreatedAt() < s.GetCreatedAt() ||
		(row.GetCreatedAt() != 0 && status.GetCreatedAt() != row.GetCreatedAt()) ||
		(status.GetStartedAt() != 0 && status.GetStartedAt() < status.GetCreatedAt()) || status.GetFinishedAt() != 0 ||
		status.GetState() != cri.ContainerState_CONTAINER_RUNNING {
		return criSample{}, errProjectedCRI
	}
	result := criSample{criIdentity: criIdentity{
		Boot: e.BootID, Pod: meta.GetUid(), Container: "containerd://" + status.GetId(), Runtime: "containerd@" + version.GetRuntimeVersion(),
		Sandbox: s.GetId(), SandboxAttempt: meta.GetAttempt(), ContainerAttempt: status.GetMetadata().GetAttempt(),
	}}
	if worker != nil {
		image := worker.WorkloadImage
		listed := strings.TrimPrefix(row.GetImageRef(), "docker-pullable://")
		inspected := strings.TrimPrefix(status.GetImageRef(), "docker-pullable://")
		if alias := worker.WorkloadImageAlias; alias != nil {
			config, ok := alias.Verify(image)
			statusRequest := status.GetImage().GetUserSpecifiedImage()
			if !ok || row.GetImage().GetUserSpecifiedImage() != image || listed != config ||
				statusRequest != "" && statusRequest != image ||
				row.GetImageId() != config || status.GetImageId() != config || !worker.MatchesWorkloadImage(inspected) ||
				row.GetCreatedAt() <= 0 || status.GetStartedAt() < status.GetCreatedAt() {
				return criSample{}, errProjectedCRI
			}
			result.ImageDigest, result.ImageReport = imageManifest(image), inspected
			return result, nil
		}
		if imageManifest(listed) != "" && listed != image || imageManifest(inspected) != "" && inspected != image {
			return criSample{}, errProjectedCRI
		}
		if listed == image && inspected == image {
			result.ImageDigest = imageManifest(image)
		}
	}
	return result, nil
}

func markerCRISocket(path string, peerUID uint32) (os.FileInfo, error) {
	return scopedCRISocket(path, peerUID, false)
}

func scopedCRISocket(path string, peerUID uint32, rootDirectories bool) (os.FileInfo, error) {
	if !scopedSocketParents(path, rootDirectories) {
		return nil, errProjectedCRI
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0002 != 0 {
		return nil, errProjectedCRI
	}
	owner := st.Sys().(*syscall.Stat_t).Uid
	if owner != 0 && owner != peerUID {
		return nil, errProjectedCRI
	}
	return st, nil
}

func scopedSocketParents(path string, rootDirectories bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() {
			return false
		}
		owner := st.Sys().(*syscall.Stat_t).Uid
		// A sticky root-owned ancestor cannot exchange a protected child.
		stickyAncestor := dir != filepath.Dir(path) && owner == 0 && st.Mode()&os.ModeSticky != 0
		if owner != 0 && (rootDirectories || owner != uint32(os.Geteuid())) || st.Mode().Perm()&0022 != 0 && !stickyAncestor {
			return false
		}
		if dir == "/" {
			break
		}
	}
	return true
}

func markerCRIPeer(conn net.Conn, uid uint32) bool {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var readErr error
	err = raw.Control(func(fd uintptr) {
		peer, readErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && readErr == nil && peer != nil && peer.Pid > 0 && peer.Uid == uid
}
