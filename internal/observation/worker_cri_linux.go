package observation

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// The worker path connects only to a separately enrolled scoped read proxy.
type workerCRIEnrollment struct {
	Socket, RuntimeVersion string
	PeerUID                *uint32
	Device                 *uint64
	Inode                  uint64
}

func (c workerCRIEnrollment) sample(ctx context.Context, target tetragon.Enrollment, boot func() (string, error)) (criSample, error) {
	const prefix = "containerd://"
	id := strings.TrimPrefix(target.ContainerID, prefix)
	if c.PeerUID == nil || *c.PeerUID == uint32(os.Geteuid()) || c.Device == nil || c.Inode == 0 || !markerCRIRuntime.MatchString(c.RuntimeVersion) {
		return criSample{}, errProjectedCRI
	}
	current := func() bool {
		st, err := scopedCRISocket(c.Socket, *c.PeerUID, true)
		if err != nil {
			return false
		}
		pin := st.Sys().(*syscall.Stat_t)
		return uint64(pin.Dev) == *c.Device && pin.Ino == c.Inode && pin.Uid == *c.PeerUID
	}
	bootMatches := func() bool {
		id, err := boot()
		return err == nil && id == target.BootID
	}
	if !bootMatches() || !current() {
		return criSample{}, errProjectedCRI
	}
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		if !current() {
			return nil, errProjectedCRI
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
		if err != nil {
			return nil, errProjectedCRI
		}
		if !markerCRIPeer(conn, *c.PeerUID) || !current() {
			conn.Close()
			return nil, errProjectedCRI
		}
		return conn, nil
	}
	channel, err := grpc.NewClient("passthrough:///enrolled-worker-cri",
		grpc.WithContextDialer(dial), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<10), grpc.MaxCallSendMsgSize(4<<10)))
	if err != nil {
		return criSample{}, errProjectedCRI
	}
	defer channel.Close()
	w := target.Worker
	e := ProjectedCRIEnrollment{BootID: target.BootID, RuntimeVersion: c.RuntimeVersion, Namespace: w.WorkloadNamespace,
		Pod: w.WorkloadPodName, PodUID: target.PodUID, Slot: "target", ContainerID: target.ContainerID}
	result, err := readProjectedCRI(ctx, cri.NewRuntimeServiceClient(channel), e, id, w)
	if err != nil || ctx.Err() != nil || !bootMatches() || !current() {
		return criSample{}, errProjectedCRI
	}
	return result, nil
}
