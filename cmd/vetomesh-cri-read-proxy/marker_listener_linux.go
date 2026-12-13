package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	markerStageSocket  = "/run/vetomesh-cri-read/projected-marker/stage/containerd.sock"
	markerPublicSocket = "/run/vetomesh-cri-read/projected-marker/containerd.sock"
)

func markerStage(path string, uid uint32) error {
	dir := filepath.Dir(path)
	if uid == 0 || protectedParents(dir) != nil {
		return badInstall
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&(os.ModeSetgid|0777) != os.ModeSetgid|0700 || st.Sys().(*syscall.Stat_t).Uid != uid {
		return badInstall
	}
	return nil
}

func isMarkerSocket(st os.FileInfo, uid uint32) bool {
	return st.Mode()&os.ModeSocket != 0 && st.Mode().Perm() == 0660 && st.Sys().(*syscall.Stat_t).Uid == uid
}

func bindMarkerListener(path string, uid uint32) (*net.UnixListener, error) {
	if uid != uint32(os.Geteuid()) || markerStage(path, uid) != nil {
		return nil, badInstall
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		l.Close()
		return nil, err
	}
	// Retain the staging name so cleanup can identify the published inode.
	l.SetUnlinkOnClose(false)
	return l, nil
}

func notifyMarkerReady() error {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func manageMarkerPublication(publish bool) error {
	if os.Geteuid() != 0 {
		return badInstall
	}
	account, err := user.Lookup("vm-cri-marker")
	if err != nil {
		return badInstall
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return badInstall
	}
	return markerPublication(markerStageSocket, markerPublicSocket, uint32(uid), publish)
}

func markerPublication(staged, public string, uid uint32, publish bool) error {
	if markerStage(staged, uid) != nil || protectedParents(public) != nil {
		return badInstall
	}
	dir, err := os.Open(filepath.Dir(public))
	if err != nil {
		return err
	}
	defer dir.Close()
	parent, err := dir.Stat()
	if err != nil || parent.Mode().Perm() != 0750 {
		return badInstall
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if publish {
		return publishMarkerSocket(staged, public, dir, uid)
	}
	return cleanupMarkerSocket(staged, public, uid)
}

func publishMarkerSocket(staged, public string, dir *os.File, uid uint32) error {
	f, err := os.OpenFile(staged, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !isMarkerSocket(st, uid) {
		return badInstall
	}
	if err := withMarkerPeer(staged, st, uid, true); err != nil {
		return err
	}
	// Link the verified inode into the protected directory without replacing
	// an existing entry. Keep both names for cleanup, including after a crash.
	fdPath := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	if err := unix.Linkat(unix.AT_FDCWD, fdPath, int(dir.Fd()), filepath.Base(public), unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	if err := withMarkerPeer(public, st, uid, true); err != nil {
		if linked, statErr := os.Lstat(public); statErr == nil && os.SameFile(st, linked) {
			return errors.Join(err, os.Remove(public))
		}
		return err
	}
	return nil
}

func cleanupMarkerSocket(staged, public string, uid uint32) error {
	stage, err := os.Lstat(staged)
	endpoint, publicErr := os.Lstat(public)
	if errors.Is(err, os.ErrNotExist) && errors.Is(publicErr, os.ErrNotExist) {
		return nil
	}
	if err != nil || !isMarkerSocket(stage, uid) {
		return badInstall
	}
	if publicErr == nil {
		if !isMarkerSocket(endpoint, uid) || !os.SameFile(stage, endpoint) {
			return badInstall
		}
	} else if !errors.Is(publicErr, os.ErrNotExist) {
		return publicErr
	}
	if err := withMarkerPeer(staged, stage, uid, false); err != nil {
		return err
	}
	if endpoint != nil {
		if err := os.Remove(public); err != nil {
			return err
		}
	}
	return os.Remove(staged)
}

func withMarkerPeer(path string, expected os.FileInfo, uid uint32, live bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err == nil {
		defer conn.Close()
	}
	if live && (err != nil || !unixPeer(conn, uid)) || !live && !errors.Is(err, unix.ECONNREFUSED) {
		return badInstall
	}
	st, err := os.Lstat(path)
	if err != nil || !isMarkerSocket(st, uid) || !os.SameFile(expected, st) {
		return badInstall
	}
	return nil
}
