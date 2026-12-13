// Package sensorproof verifies the executable of a broker's enrolled sensor peer.
package sensorproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

const (
	requestVersion = 1
	verified       = 1
	rejected       = 0
	proofBudget    = 2 * time.Second
)

var (
	errProof    = errors.New("enrolled sensor executable proof unavailable")
	digest      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	containerID = regexp.MustCompile(`^containerd://[a-f0-9]{64}$`)
)

// SensorPin describes the same exact sensor in the broker and helper installations.
type SensorPin struct {
	ContainerID, ExecutableDigest string
	SocketDevice, SocketInode     uint64
}

func (p SensorPin) valid() bool {
	return containerID.MatchString(p.ContainerID) && digest.MatchString(p.ExecutableDigest) && p.SocketInode != 0
}

func (p SensorPin) packet() []byte {
	h := sha256.New()
	h.Write([]byte("vetomesh/sensor-executable-proof/v1\n"))
	h.Write([]byte(p.ContainerID))
	h.Write([]byte(p.ExecutableDigest))
	h.Write(binary.BigEndian.AppendUint64(nil, p.SocketDevice))
	h.Write(binary.BigEndian.AppendUint64(nil, p.SocketInode))
	return h.Sum([]byte{requestVersion})
}

// received reads one sequenced packet. Linux closes rights that do not fit in
// the control buffer. Close every descriptor that did fit even if truncated.
func received(conn *net.UnixConn, data []byte) (int, []int, error) {
	control := make([]byte, unix.CmsgSpace(8))
	n, size, flags, _, err := conn.ReadMsgUnix(data, control)
	var fds []int
	for rest := control[:size]; len(rest) > 0; {
		hdr, value, next, parseErr := unix.ParseOneSocketControlMessage(rest)
		if parseErr != nil {
			return n, fds, errProof
		}
		rest = next
		if hdr.Level != unix.SOL_SOCKET || hdr.Type != unix.SCM_RIGHTS {
			err = errProof
			continue
		}
		got, parseErr := unix.ParseUnixRights(&unix.SocketControlMessage{Header: hdr, Data: value})
		if parseErr != nil {
			err = errProof
		}
		fds = append(fds, got...)
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		err = errProof
	}
	return n, fds, err
}

func closeRights(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

func handlePacket(ctx context.Context, conn *net.UnixConn, pin SensorPin, check func(context.Context, int, int) error) byte {
	var wire [1 + sha256.Size]byte
	n, fds, err := received(conn, wire[:])
	defer closeRights(fds)
	if err != nil || n != len(wire) || len(fds) != 2 || !bytes.Equal(wire[:], pin.packet()) || ctx.Err() != nil {
		return rejected
	}
	if check(ctx, fds[0], fds[1]) != nil || ctx.Err() != nil {
		return rejected
	}
	return verified
}

func readReply(conn *net.UnixConn) error {
	var reply [1]byte
	n, fds, err := received(conn, reply[:])
	defer closeRights(fds)
	if err != nil || n != 1 || len(fds) != 0 || reply[0] != verified {
		return errProof
	}
	return nil
}
