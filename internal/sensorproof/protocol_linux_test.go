package sensorproof

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestProofProtocolRejectsMalformedRequestsWithoutLeakingFDs(t *testing.T) {
	packet, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	sender, receiver := packetFixture(t, packet[0]), packetFixture(t, packet[1])
	fixture, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	pin := SensorPin{ContainerID: "containerd://" + strings.Repeat("a", 64),
		ExecutableDigest: "sha256:" + strings.Repeat("b", 64), SocketDevice: 2, SocketInode: 3}
	wire := pin.packet()
	count := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, tc := range []struct {
		name string
		data []byte
		fds  int
		want bool
	}{
		{"valid", wire, 2, true},
		{"wrong scope", append([]byte{wire[0] ^ 1}, wire[1:]...), 2, false},
		{"truncated payload", wire[:len(wire)-1], 2, false},
		{"extra payload", append(append([]byte(nil), wire...), 0), 2, false},
		{"no fd", wire, 0, false},
		{"missing fd", wire, 1, false},
		{"extra fds", wire, 3, false},
		{"truncated ancillary data", wire, 32, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := count()
			var rights []byte
			if tc.fds > 0 {
				fds := make([]int, tc.fds)
				for i := range fds {
					fds[i] = int(fixture.Fd())
				}
				rights = unix.UnixRights(fds...)
			}
			if _, _, err := sender.WriteMsgUnix(tc.data, rights, nil); err != nil {
				t.Fatal(err)
			}
			called := false
			reply := handlePacket(context.Background(), receiver, pin, func(_ context.Context, pidfd, socketfd int) error {
				called = true
				for _, fd := range []int{pidfd, socketfd} {
					flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
					if err != nil || flags&unix.FD_CLOEXEC == 0 {
						t.Fatalf("received descriptor is inheritable: %d %v", flags, err)
					}
				}
				return nil
			})
			if called != tc.want || (reply == verified) != tc.want || count() != before {
				t.Fatalf("called=%v verified=%v expected=%v or leaked descriptors", called, reply == verified, tc.want)
			}
		})
	}
}

func TestClientRefusesReplyWithFileDescriptor(t *testing.T) {
	packet, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	sender, receiver := packetFixture(t, packet[0]), packetFixture(t, packet[1])
	fixture, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	if _, _, err := sender.WriteMsgUnix([]byte{verified}, unix.UnixRights(int(fixture.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if readReply(receiver) == nil {
		t.Fatal("accepted an unexpected descriptor from the helper")
	}
}

func packetFixture(t *testing.T, fd int) *net.UnixConn {
	t.Helper()
	f := os.NewFile(uintptr(fd), "proof-protocol-fixture")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	u := conn.(*net.UnixConn)
	if err := u.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return u
}
