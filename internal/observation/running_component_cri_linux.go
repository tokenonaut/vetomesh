package observation

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type componentCRIEnrollment struct {
	Socket           string  `json:"socket"`
	PeerUID          *uint32 `json:"peerUid"`
	Device           *uint64 `json:"device"`
	Inode            uint64  `json:"inode"`
	RuntimeVersion   string  `json:"runtimeVersion"`
	SandboxID        string  `json:"sandboxId"`
	SandboxAttempt   *uint32 `json:"sandboxAttempt"`
	ContainerAttempt *uint32 `json:"containerAttempt"`
}

type componentCRIState struct {
	manifestDigest     string
	containerCreatedAt int64
	sandboxCreatedAt   int64
	startedAt          int64
	requestedImage     string
	imageRef           string
	configDigest       string
}

// Reuse the enrolled CRI reader's image-capable read surface. Boot and workload
// identity are rechecked before publication. No raw runtime endpoint is needed.
func (e componentEnrollment) componentCRI(ctx context.Context, direct directComponentImage) (componentCRIState, error) {
	c := e.CRI
	id := strings.TrimPrefix(e.ContainerID, "containerd://")
	if c.PeerUID == nil || c.Device == nil || c.SandboxAttempt == nil || c.ContainerAttempt == nil ||
		*c.PeerUID == uint32(os.Geteuid()) || c.Inode == 0 || !markerCRIRuntime.MatchString(c.RuntimeVersion) ||
		!criID.MatchString(c.SandboxID) || c.SandboxID == id {
		return componentCRIState{}, errScope
	}
	current := func() bool {
		st, err := scopedCRISocket(c.Socket, *c.PeerUID, true)
		if err != nil {
			return false
		}
		pin := st.Sys().(*syscall.Stat_t)
		return uint64(pin.Dev) == *c.Device && pin.Ino == c.Inode && pin.Uid == *c.PeerUID
	}
	if !current() {
		return componentCRIState{}, errScope
	}
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		if !current() {
			return nil, errScope
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
		if err != nil {
			return nil, errScope
		}
		if !markerCRIPeer(conn, *c.PeerUID) || !current() {
			conn.Close()
			return nil, errScope
		}
		return conn, nil
	}
	channel, err := grpc.NewClient("passthrough:///enrolled-component-cri",
		grpc.WithContextDialer(dial), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<10), grpc.MaxCallSendMsgSize(4<<10)))
	if err != nil {
		return componentCRIState{}, errScope
	}
	defer channel.Close()
	client := cri.NewRuntimeServiceClient(channel)
	version, err := client.Version(ctx, &cri.VersionRequest{Version: "v1"})
	if err != nil || version.GetRuntimeName() != "containerd" || version.GetRuntimeVersion() != c.RuntimeVersion || version.GetRuntimeApiVersion() != "v1" {
		return componentCRIState{}, errScope
	}
	l, err := client.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{
		State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING},
	}})
	rows := l.GetContainers()
	if err != nil || len(rows) != 1 || rows[0].GetId() != id || rows[0].GetPodSandboxId() != c.SandboxID ||
		rows[0].GetState() != cri.ContainerState_CONTAINER_RUNNING || rows[0].GetMetadata().GetName() != e.Slot ||
		rows[0].GetMetadata().GetAttempt() != *c.ContainerAttempt {
		return componentCRIState{}, errScope
	}
	row := rows[0]
	if e.DirectImage == nil {
		if imageManifest(row.GetImageRef()) != e.ManifestDigest {
			return componentCRIState{}, errScope
		}
	} else if direct.configDigest == "" || row.GetImageId() != direct.configDigest || row.GetImageRef() != direct.configDigest ||
		row.GetImage().GetUserSpecifiedImage() != e.DirectImage.Reference || row.GetCreatedAt() <= 0 {
		return componentCRIState{}, errScope
	}
	p, err := client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: c.SandboxID})
	sandbox := p.GetStatus()
	meta := sandbox.GetMetadata()
	if err != nil || sandbox.GetId() != c.SandboxID || sandbox.GetState() != cri.PodSandboxState_SANDBOX_READY ||
		sandbox.GetCreatedAt() <= 0 || meta.GetUid() != e.PodUID || meta.GetName() != e.Pod || meta.GetNamespace() != e.Namespace ||
		meta.GetAttempt() != *c.SandboxAttempt {
		return componentCRIState{}, errScope
	}
	s, err := client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: id})
	status := s.GetStatus()
	if err != nil || status.GetId() != id || status.GetState() != cri.ContainerState_CONTAINER_RUNNING ||
		status.GetCreatedAt() < sandbox.GetCreatedAt() || status.GetMetadata().GetName() != e.Slot ||
		status.GetMetadata().GetAttempt() != *c.ContainerAttempt || imageManifest(status.GetImageRef()) != e.ManifestDigest ||
		status.GetFinishedAt() != 0 || (status.GetStartedAt() != 0 && status.GetStartedAt() < status.GetCreatedAt()) ||
		(rows[0].GetCreatedAt() != 0 && rows[0].GetCreatedAt() != status.GetCreatedAt()) || !current() {
		return componentCRIState{}, errScope
	}
	result := componentCRIState{manifestDigest: e.ManifestDigest, containerCreatedAt: status.GetCreatedAt(), sandboxCreatedAt: sandbox.GetCreatedAt()}
	if e.DirectImage != nil {
		if status.GetImageRef() != e.DirectImage.Reference || status.GetImageId() != direct.configDigest ||
			status.GetStartedAt() < status.GetCreatedAt() {
			return componentCRIState{}, errScope
		}
		result.requestedImage = row.GetImage().GetUserSpecifiedImage()
		result.imageRef, result.configDigest = status.GetImageRef(), status.GetImageId()
		result.startedAt = status.GetStartedAt()
	}
	return result, nil
}
