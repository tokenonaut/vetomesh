package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/tokenonaut/vetomesh/internal/observation"
)

const maxSupervisedChallenge = 4096

// WriteCapabilitySubject is available only in the enrolled capability role.
func WriteCapabilitySubject(ctx context.Context, out io.Writer) error {
	cfg, current, err := readSupervisorConfig()
	if err != nil || uint32(os.Geteuid()) != cfg.CapabilityProducerUID {
		return errDenied
	}
	return json.NewEncoder(out).Encode(observation.ReadInstalledWorkerSubject(ctx, current))
}

type localSupervisorPeer struct {
	path string
	uid  uint32
}

func (p localSupervisorPeer) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if len(wire) == 0 || len(wire) > maxPacket {
		return nil, errDenied
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unixpacket", p.path)
	if err != nil {
		return nil, err
	}
	c := conn.(*net.UnixConn)
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if uid, err := peerUID(c); err != nil || uid != p.uid || c.SetDeadline(time.Now().Add(11*time.Second)) != nil || ctx.Err() != nil {
		return nil, errDenied
	}
	if _, err := c.Write(wire); err != nil {
		return nil, err
	}
	return packet(c)
}

// ServeBindingProducer routes only the challenge for this installed producer.
// The producer retains its own enrollment and authenticates the broker.
func ServeBindingProducer(ctx context.Context, kind string) error {
	cfg, current, err := readSupervisorConfig()
	if err != nil {
		return err
	}
	peers := cfg.peers()
	peer := peers.binding
	switch kind {
	case "VMR2":
	case "VMC1":
		peer = peers.capability
	default:
		return errDenied
	}
	dir := filepath.Dir(peer.path)
	if uint32(os.Geteuid()) != peer.uid || !supervisorPathDirectory(filepath.Dir(dir), 0) || !supervisorPathDirectory(dir, peer.uid) {
		return errDenied
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: peer.path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(peer.path, 0660); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for current() && ctx.Err() == nil {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		serveProducerChallenge(ctx, c, cfg.SupervisorUID, current, func(ctx context.Context, raw []byte) error {
			_, err := observation.PublishInstalledProbe(ctx, kind, bytes.NewReader(raw))
			return err
		})
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errDenied
}

func serveProducerChallenge(ctx context.Context, c *net.UnixConn, supervisorUID uint32, current func() bool, publish func(context.Context, []byte) error) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if uid, err := peerUID(c); err != nil || uid != supervisorUID || c.SetDeadline(time.Now().Add(10*time.Second)) != nil || !current() {
		return
	}
	wire, err := packet(c)
	if err != nil || len(wire) > maxSupervisedChallenge || ctx.Err() != nil || !current() {
		return
	}
	result := "WITHHELD"
	if publish(ctx, wire) == nil && ctx.Err() == nil && current() {
		result = "PUBLISHED"
	}
	_, _ = c.Write([]byte(result))
}
