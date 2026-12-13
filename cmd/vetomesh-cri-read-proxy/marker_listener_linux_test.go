package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestMarkerSocketPublication(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("VETOMESH_TEST_ROOT_SOCKET") != "1" {
		t.Skip("requires an opt-in root fixture for distinct socket peer credentials")
	}
	const proxyUID = 65534
	dir, err := os.MkdirTemp("/run", "vm-marker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	publicDir := filepath.Join(dir, "projected-marker")
	stageDir := filepath.Join(publicDir, "stage")
	for _, err := range []error{
		os.Chmod(dir, 0711), os.Mkdir(publicDir, 0750), os.Chown(publicDir, 0, proxyUID), os.Chmod(publicDir, 0750),
		os.Mkdir(stageDir, 0700), os.Chown(stageDir, proxyUID, proxyUID), os.Chmod(stageDir, os.ModeSetgid|0700),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	staged, public := filepath.Join(stageDir, "socket"), filepath.Join(publicDir, "socket")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestMarkerListenerChild$")
	process.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: proxyUID, Gid: proxyUID}}
	process.Env = []string{"VETOMESH_TEST_CHILD_MARKER_SOCKET=" + staged}
	process.Stderr = os.Stderr
	stdin, err := process.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if process.ProcessState == nil {
			_ = process.Process.Kill()
			_ = process.Wait()
		}
	}()
	if got, err := bufio.NewReader(stdout).ReadString('\n'); got != "ready\n" || err != nil {
		t.Fatalf("unprivileged bind failed: %q, %v", got, err)
	}
	foreign, err := net.ListenUnix("unix", &net.UnixAddr{Name: public, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	foreign.SetUnlinkOnClose(false)
	if err := os.Chown(public, proxyUID, proxyUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0660); err != nil {
		t.Fatal(err)
	}
	if err := markerPublication(staged, public, proxyUID, true); !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced a foreign live endpoint", err)
	}
	foreignConn, err := (&net.Dialer{}).DialContext(ctx, "unix", public)
	if err != nil {
		t.Fatal(err)
	}
	if !unixPeer(foreignConn, 0) {
		foreignConn.Close()
		t.Fatal("foreign listener was replaced")
	}
	foreignConn.Close()
	if err := os.Rename(public, public+".foreign"); err != nil {
		t.Fatal(err)
	}
	if err := markerPublication(staged, public, proxyUID, true); err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", public)
	if err != nil {
		t.Fatal(err)
	}
	if !unixPeer(conn, proxyUID) || unixPeer(conn, 0) {
		conn.Close()
		t.Fatal("published socket did not preserve the listener's nonroot UID")
	}
	conn.Close()
	if err := markerPublication(staged, public, proxyUID, true); !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced a published endpoint", err)
	}
	if err := markerPublication(staged, public, proxyUID, false); err == nil {
		t.Fatal("removed a live endpoint")
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(publicDir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := markerPublication(staged, public, proxyUID, false); err == nil {
		t.Fatal("cleaned up an unprotected path")
	}
	if err := os.Chmod(publicDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(public, 0, proxyUID); err != nil {
		t.Fatal(err)
	}
	if err := markerPublication(staged, public, proxyUID, false); err == nil {
		t.Fatal("cleaned up a socket with an unexpected owner")
	}
	if err := os.Chown(public, proxyUID, proxyUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(public, public+".owned"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(public+".foreign", public); err != nil {
		t.Fatal(err)
	}
	if err := markerPublication(staged, public, proxyUID, false); err == nil {
		t.Fatal("cleaned up a different socket with the same owner")
	}
	if err := os.Rename(public+".owned", public); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := markerPublication(staged, public, proxyUID, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{staged, public} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("socket path remained after cleanup", path, err)
		}
	}
}

func TestMarkerListenerChild(t *testing.T) {
	path := os.Getenv("VETOMESH_TEST_CHILD_MARKER_SOCKET")
	if path == "" {
		return
	}
	l, err := bindMarkerListener(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fmt.Println("ready")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
