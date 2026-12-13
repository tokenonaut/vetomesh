package observation

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

const vm37K3sDigest = "sha256:08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c"

// VerifyVM37CRI samples the locally installed CRI endpoint using the enrolled
// K3s executable. Event input cannot supply executable paths or CRI arguments.
func VerifyVM37CRI(ctx context.Context, digest, bootID, podUID, containerID string) error {
	return verifySourceCRI(ctx, digest, bootID, podUID, containerID, "vm37", "vm37-observer")
}

// VerifyVM34CRI reads the same live CRI identity used by the vm34 producer.
func VerifyVM34CRI(ctx context.Context, digest, bootID, podUID, containerID string) error {
	host, err := os.Hostname()
	if err != nil || strings.SplitN(host, ".", 2)[0] != "vm34-node" {
		return errors.New("wrong vm34 observation guest")
	}
	return verifySourceCRI(ctx, digest, bootID, podUID, containerID, "vm34", "vm34-observer")
}

func verifySourceCRI(ctx context.Context, digest, bootID, podUID, containerID, namespace, workload string) error {
	if digest != vm37K3sDigest {
		return errors.New("K3s digest differs from the enrolled observation profile")
	}
	paths := []string{"/run", "/run/k3s", "/run/k3s/containerd", strings.TrimPrefix(criEndpoint, "unix://")}
	for i, path := range paths {
		st, err := os.Lstat(path)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 ||
			i < len(paths)-1 && (!st.IsDir() || st.Mode().Perm()&0022 != 0) ||
			i == len(paths)-1 && st.Mode()&os.ModeSocket == 0 {
			return errors.New("trusted local CRI socket unavailable")
		}
	}
	run, closeTool, err := criTool(ctx, digest)
	if err != nil {
		return err
	}
	defer closeTool()
	sample, err := sampleCRIFor(run, capabilities.LocalBootID, namespace, workload)
	if err != nil {
		return err
	}
	version := strings.TrimPrefix(sample.Runtime, "containerd@")
	if sample.Boot != bootID || sample.Pod != podUID || sample.Container != containerID ||
		strings.TrimPrefix(version, "v") != "2.3.7-k3s1" {
		return errors.New("current CRI target differs from the enrolled observation profile")
	}
	return nil
}
