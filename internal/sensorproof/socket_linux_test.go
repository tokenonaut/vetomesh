package sensorproof

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRenamedSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vetomesh-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	const name = "tetragon.sock"
	tmp, err := os.MkdirTemp(dir, name+"-dir-*")
	if err != nil {
		t.Fatal(err)
	}
	original, published := filepath.Join(tmp, name), filepath.Join(dir, name)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: original, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(original, 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, published); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: published, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	raw, err := client.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peerAddr unix.Sockaddr
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peerAddr, peerErr = unix.Getpeername(int(fd)) }); err != nil {
		t.Fatal(err)
	}
	peer, ok := peerAddr.(*unix.SockaddrUnix)
	if peerErr != nil || !ok || peer.Name != original {
		t.Fatalf("kernel peer address = %v, %v. Want the original bind path %s", peerAddr, peerErr, original)
	}
	if !matchesSensorPeerName(peer.Name, published) {
		t.Fatalf("listener bound before rename was refused: %s", peer.Name)
	}
}

func TestSensorPeerNameAcceptsOnlyPublishedAndRenamePaths(t *testing.T) {
	for _, path := range []string{sensorPath, "/var/run/tetragon/tetragon.sock"} {
		for _, name := range []string{path, path + "-dir-0/tetragon.sock", path + "-dir-4294967295/tetragon.sock"} {
			if !matchesSensorPeerName(name, path) {
				t.Errorf("refused upstream peer path %q", name)
			}
		}
		for _, name := range []string{
			"@" + path, path + "-dir-/tetragon.sock", path + "-dir-01/tetragon.sock", path + "-dir-+1/tetragon.sock",
			path + "-dir-4294967296/tetragon.sock", path + "-dir-A/tetragon.sock", path + "-dir-7/wrong.sock",
			path + "-dir-7/../tetragon.sock", path + "-dir-7/tetragon.sock/extra", "/elsewhere" + path + "-dir-7/tetragon.sock",
		} {
			if matchesSensorPeerName(name, path) {
				t.Errorf("accepted unrelated peer path %q", name)
			}
		}
	}
}
