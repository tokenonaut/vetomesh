package tetragon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	kjson "sigs.k8s.io/json"
)

const socket = "/run/tetragon/tetragon.sock"

// SensorPolicy contains the policy-list facts used to corroborate a CRD read.
type SensorPolicy struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace"`
	Domain    string   `json:"domain"`
	State     string   `json:"state"`
	Mode      string   `json:"mode"`
	Error     string   `json:"error"`
	Sensors   []string `json:"sensors"`
}

// WorkerPolicyReader authenticates the connected sensor before and after the read.
type WorkerPolicyReader func(context.Context) ([]SensorPolicy, error)

// The administrator runs this single-node profile with a root-owned socket directory.
// Verify the Linux peer and its container before and after each read-only tetra invocation.
func (g *guest) peer(ctx context.Context) (os.FileInfo, error) {
	dir, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("untrusted Tetragon socket directory")
	}
	fi, err := os.Lstat(socket)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm()&0002 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("untrusted Tetragon socket")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var peerErr error
	if err = raw.Control(func(fd uintptr) {
		cred, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if peerErr != nil || cred == nil || cred.Uid != 0 || cred.Pid <= 0 {
		return nil, errors.New("unexpected Tetragon socket peer")
	}
	cgroup, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", cred.Pid))
	if err != nil {
		return nil, err
	}
	cid := strings.TrimPrefix(g.e.SensorContainerID, "containerd://")
	for _, line := range strings.Split(strings.TrimSpace(string(cgroup)), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && (filepath.Base(fields[2]) == cid || filepath.Base(fields[2]) == "cri-containerd-"+cid+".scope") {
			return fi, nil
		}
	}
	return nil, errors.New("socket peer is outside the enrolled sensor container")
}

type boundedOutput struct{ buf bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > 1<<20-b.buf.Len() {
		return 0, errors.New("oversized tetra output")
	}
	return b.buf.Write(p)
}

func (g *guest) tetra(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	before, err := g.peer(ctx)
	if err != nil {
		return nil, err
	}
	f, err := os.Open("/opt/vm37/tetra")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("untrusted tetra executable")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != g.e.TetraSHA256 {
		return nil, errors.New("tetra executable digest changed")
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", append([]string{"--server-address", "unix://" + socket}, args...)...)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent"}
	cmd.Dir = "/"
	var out boundedOutput
	cmd.Stdout = &out
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("read upstream sensor status: %w", err)
	}
	after, err := g.peer(ctx)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, errors.New("Tetragon socket changed during read")
	}
	return out.buf.Bytes(), nil
}

func (g *guest) readSensor(ctx context.Context, p *policy) error {
	raw, err := g.tetra(ctx, "tracingpolicy", "list", "-o", "json")
	if err != nil {
		return err
	}
	return policyState(raw, g.e.PolicyName(), g.e.policyNamespace(), p)
}

func policyState(raw []byte, name, namespace string, p *policy) error {
	var envelope map[string]json.RawMessage
	if problems, err := kjson.UnmarshalStrict(raw, &envelope, kjson.DisallowDuplicateFields); err != nil || len(problems) != 0 || envelope == nil {
		return errors.New("invalid upstream policy list")
	}
	var list []SensorPolicy
	if len(envelope) > 0 {
		items, ok := envelope["policies"]
		problems, err := kjson.UnmarshalStrict(items, &list, kjson.DisallowDuplicateFields)
		if !ok || len(envelope) != 1 || err != nil || len(problems) != 0 || list == nil {
			return errors.New("invalid upstream policy list fields")
		}
	}
	return verifyPolicyState(list, name, namespace, p)
}

func verifyPolicyState(list []SensorPolicy, name, namespace string, p *policy) error {
	n := 0
	for _, s := range list {
		if s.Name != name {
			return errors.New("unexpected additional policy on the dedicated guest")
		}
		if s.Namespace != namespace || s.Domain != "k8s" {
			return errors.New("observation name also held by a different backend owner")
		}
		n++
		if p == nil || s.State == "TP_STATE_LOADING" || s.State == "TP_STATE_UNLOADING" {
			return errConverging
		}
		if n != 1 || s.State != "TP_STATE_ENABLED" || s.Mode != "TP_MODE_MONITOR_ONLY" || s.Error != "" || !slices.Equal(s.Sensors, []string{"generic_tracepoint"}) {
			return errors.New("unexpected active Tetragon policy state")
		}
	}
	if p != nil && n == 0 {
		return errConverging
	}
	return nil
}
