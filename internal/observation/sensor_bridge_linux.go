package observation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"golang.org/x/sys/unix"
)

const BrokerSensorIdentityPath = "/run/vetomesh/sensor-identity/observe.sock"

const (
	sensorIdentityPacket = 4096
	sensorIdentityHold   = 8 * time.Second
)

// BrokerSensorIdentity is the administrator's optional read-only capability
// enrollment. The lifecycle enrollment supplies the target and sensor IDs.
type BrokerSensorIdentity struct {
	CapabilityUID, CapabilityGID uint32
	Peer                         BindingReaderEnrollment
	ExecutableDigest             string
	SocketDevice, SocketInode    uint64
}

func (c BrokerSensorIdentity) Valid(e tetragon.Enrollment, tenant, cluster string) bool {
	return c.CapabilityUID > 0 && c.CapabilityGID > 0 && c.Peer.TenantID == tenant && c.Peer.ClusterUID == cluster &&
		c.Peer.NodeUID == e.NodeUID && c.Peer.BootID == e.BootID && c.Peer.Slot == "target" &&
		c.Peer.SourceEpoch > 0 && c.Peer.TrustRevision > 0 && c.Peer.ExpiresAt.Location() == time.UTC &&
		!c.Peer.ExpiresAt.IsZero() && bounded(c.Peer.SourceID, 256, false) && bounded(c.Peer.EnrollmentID, 256, false) &&
		bounded(c.Peer.EndpointID, 256, false) && validRuntimePeerURI(c.Peer.PeerURI) && capabilityDigest.MatchString(c.Peer.LeafDigest) &&
		validSensorIdentity(e.SensorPodName, e.SensorPodUID, e.SensorContainerID) &&
		e.SensorPodUID != e.PodUID && e.SensorContainerID != e.ContainerID && c.SocketInode != 0 && capabilityDigest.MatchString(c.ExecutableDigest)
}

// Serve holds the actual daemon proof inside the broker. The producer receives
// only its version and original cutoff over an authenticated Unix connection.
func (c BrokerSensorIdentity) Serve(ctx context.Context, l *net.UnixListener, e tetragon.Enrollment, installed func() bool) {
	scope := sensorIdentityScope{
		Peer: c.Peer, PodUID: e.PodUID, ContainerID: e.ContainerID,
		Sensor: registrySensorEnrollment{
			PodName: e.SensorPodName, PodUID: e.SensorPodUID, ContainerID: e.SensorContainerID,
			ExecutableDigest: c.ExecutableDigest, SocketDevice: c.SocketDevice, SocketInode: c.SocketInode,
		},
	}
	measure := localSensorVersion
	if e.Worker != nil {
		measure = localWorkerSensorVersion
	}
	serveSensorIdentity(ctx, l, c.CapabilityUID, scope, func() bool {
		boot, err := capabilities.LocalBootID()
		return err == nil && boot == e.BootID && installed()
	}, measure)
}

type sensorIdentityScope struct {
	Peer                BindingReaderEnrollment
	PodUID, ContainerID string
	Sensor              registrySensorEnrollment
}

type sensorIdentityRequest struct {
	Nonce string
	Scope sensorIdentityScope
}

type sensorIdentityReply struct {
	Nonce, Version string
	ExpiresAt      time.Time
}

func sensorIdentityUID(c *net.UnixConn, uid uint32) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = err == nil && peer != nil && peer.Uid == uid
	})
	return err == nil && ok
}

func sensorIdentityRead(c *net.UnixConn, out any) bool {
	var packet [sensorIdentityPacket]byte
	n, _, flags, _, err := c.ReadMsgUnix(packet[:], nil)
	if err != nil || n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || json.Unmarshal(packet[:n], out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, packet[:n])
}

func sensorIdentityWrite(c *net.UnixConn, msg any) bool {
	raw, err := json.Marshal(msg)
	if err != nil || len(raw) > sensorIdentityPacket {
		return false
	}
	n, err := c.Write(raw)
	return err == nil && n == len(raw)
}

func serveSensorIdentity(ctx context.Context, l *net.UnixListener, uid uint32, scope sensorIdentityScope, current func() bool, measure sensorVersionRead) {
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for ctx.Err() == nil {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		if !sensorIdentityUID(c, uid) {
			c.Close()
			continue
		}
		serveSensorIdentityConn(ctx, c, scope, current, measure)
	}
}

func serveSensorIdentityConn(ctx context.Context, c *net.UnixConn, scope sensorIdentityScope, current func() bool, measure sensorVersionRead) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	start := time.Now()
	expires := earlier(start.UTC().Add(sensorIdentityHold), scope.Peer.ExpiresAt)
	deadline := start.Add(expires.Sub(start.UTC()))
	first := earlier(deadline, start.Add(time.Second))
	var msg sensorIdentityRequest
	if !start.Before(deadline) || c.SetDeadline(first) != nil ||
		!sensorIdentityRead(c, &msg) || !bounded(msg.Nonce, 128, false) || msg.Scope != scope || !current() {
		return
	}
	acquire, cancel := context.WithDeadline(ctx, first)
	p, err := measure(acquire, scope.Sensor)
	cancel()
	if err != nil || p == nil {
		return
	}
	defer p.close()
	live := func() bool {
		now := time.Now()
		return ctx.Err() == nil && now.Before(deadline) && now.UTC().Before(expires) && current() && p.current()
	}
	reply := sensorIdentityReply{Nonce: msg.Nonce, Version: p.version, ExpiresAt: expires}
	if !approvedSensorVersion(p.version) || !live() ||
		c.SetDeadline(deadline) != nil || !sensorIdentityWrite(c, reply) {
		return
	}
	// All rechecks refer to the same held socket/process/executable proof.
	for range 8 {
		var check string
		if !sensorIdentityRead(c, &check) || check != msg.Nonce || !live() || !sensorIdentityWrite(c, reply) {
			return
		}
	}
}

func acquireSensorIdentity(ctx context.Context, path string, owner uint32, scope sensorIdentityScope) (*sensorProof, error) {
	start := time.Now()
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unixpacket", path)
	if err != nil {
		return nil, errScope
	}
	c := conn.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	request := sensorIdentityRequest{Nonce: rand.Text(), Scope: scope}
	first := start.Add(time.Second)
	if limit, ok := ctx.Deadline(); ok {
		first = earlier(first, limit)
	}
	var reply sensorIdentityReply
	if !sensorIdentityUID(c, owner) || c.SetDeadline(first) != nil || !sensorIdentityWrite(c, request) ||
		!sensorIdentityRead(c, &reply) || !stop() || ctx.Err() != nil ||
		reply.Nonce != request.Nonce || !approvedSensorVersion(reply.Version) || reply.ExpiresAt.After(scope.Peer.ExpiresAt) ||
		reply.ExpiresAt.After(start.UTC().Add(sensorIdentityHold+time.Second)) {
		c.Close()
		return nil, errScope
	}
	deadline := start.Add(reply.ExpiresAt.Sub(start.UTC()))
	live := func() bool {
		now := time.Now()
		return now.Before(deadline) && now.UTC().Before(reply.ExpiresAt)
	}
	if !live() {
		c.Close()
		return nil, errScope
	}
	return &sensorProof{version: reply.Version, validUntil: reply.ExpiresAt, close: func() { c.Close() }, current: func() bool {
		var checked sensorIdentityReply
		if !live() || c.SetDeadline(earlier(deadline, time.Now().Add(150*time.Millisecond))) != nil ||
			!sensorIdentityWrite(c, request.Nonce) || !sensorIdentityRead(c, &checked) || checked != reply || !live() {
			c.Close()
			return false
		}
		return true
	}}, nil
}
