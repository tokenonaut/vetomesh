package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	kjson "sigs.k8s.io/json"
	"strings"
	"syscall"
)

var criID = regexp.MustCompile("^[a-f0-9]{64}$")

const criEndpoint = "unix:///run/k3s/containerd/containerd.sock"

type criCommand func(...string) ([]byte, error)

// Open the enrolled k3s executable once. The subprocess runs the same inode
// that was hashed and receives only the fixed CRI read operations below.
func criTool(ctx context.Context, want string) (criCommand, func(), error) {
	f, err := os.OpenFile("/usr/local/bin/k3s", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() <= 0 || st.Size() > 512<<20 {
		f.Close()
		return nil, nil, errScope
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (512<<20)+1))
	if err != nil || n != st.Size() || fmt.Sprintf("sha256:%x", h.Sum(nil)) != want {
		f.Close()
		return nil, nil, errScope
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "/proc/self/fd/3", append([]string{"crictl", "--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint}, args...)...)
		cmd.Args[0] = "k3s"
		cmd.ExtraFiles = []*os.File{f}
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		var output limitedCRI
		cmd.Stdout = &output
		if err := cmd.Run(); err != nil {
			return nil, errScope
		}
		return output.buf.Bytes(), nil
	}
	return run, func() { f.Close() }, nil
}

type limitedCRI struct{ buf bytes.Buffer }

func (b *limitedCRI) Write(p []byte) (int, error) {
	if len(p) > 2<<20-b.buf.Len() {
		return 0, errScope
	}
	return b.buf.Write(p)
}

type criMeta struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
	Attempt   uint32 `json:"attempt"`
}
type criRow struct {
	ID           string  `json:"id"`
	PodSandboxID string  `json:"podSandboxId"`
	State        string  `json:"state"`
	ImageRef     string  `json:"imageRef,omitempty"`
	Metadata     criMeta `json:"metadata"`
}
type criIdentity struct {
	Boot, Pod, Container, Runtime, Sandbox string
	SandboxAttempt, ContainerAttempt       uint32
}
type criSample struct {
	criIdentity
	ImageDigest, ImageReport string
}

func (s criSample) sameImage(other criSample) bool {
	return s.ImageDigest == other.ImageDigest && s.ImageReport == other.ImageReport
}

func sampleCRI(run criCommand, boot func() (string, error)) (criSample, error) {
	return sampleCRIFor(run, boot, "vm37", "vm37-observer")
}

func sampleCRIFor(run criCommand, boot func() (string, error), namespace, workload string) (criSample, error) {
	before, err := boot()
	if err != nil {
		return criSample{}, err
	}
	version, err := run("version")
	if err != nil {
		return criSample{}, err
	}
	var name, ver string
	for _, line := range strings.Split(string(version), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch key {
		case "RuntimeName":
			if name != "" {
				return criSample{}, errScope
			}
			name = strings.TrimSpace(value)
		case "RuntimeVersion":
			if ver != "" {
				return criSample{}, errScope
			}
			ver = strings.TrimSpace(value)
		}
	}
	if name != "containerd" || !exactToken(ver) {
		return criSample{}, errScope
	}
	read := func(dst any, args ...string) error {
		raw, err := run(args...)
		if err != nil {
			return err
		}
		if len(raw) > 2<<20 {
			return errScope
		}
		if issues, err := kjson.UnmarshalStrict(raw, dst, kjson.DisallowDuplicateFields); err != nil || len(issues) != 0 {
			return errScope
		}
		return nil
	}
	var pods struct {
		Items []criRow `json:"items"`
	}
	if err := read(&pods, "pods", "-o", "json"); err != nil {
		return criSample{}, err
	}
	var sandbox criRow
	for _, s := range pods.Items {
		if s.Metadata.Namespace == namespace && s.Metadata.Name == workload && s.State == "SANDBOX_READY" {
			if sandbox.ID != "" || !criID.MatchString(s.ID) || !bounded(s.Metadata.UID, 128, false) {
				return criSample{}, errScope
			}
			sandbox = s
		}
	}
	if sandbox.ID == "" {
		return criSample{}, errScope
	}
	var containers struct {
		Containers []criRow `json:"containers"`
	}
	if err := read(&containers, "ps", "-o", "json"); err != nil {
		return criSample{}, err
	}
	var selected criRow
	for _, c := range containers.Containers {
		if c.PodSandboxID == sandbox.ID && c.Metadata.Name == "target" && c.State == "CONTAINER_RUNNING" {
			if selected.ID != "" || !criID.MatchString(c.ID) {
				return criSample{}, errScope
			}
			selected = c
		}
	}
	if selected.ID == "" {
		return criSample{}, errScope
	}
	var imageDigest string
	for _, item := range []struct {
		command string
		row     criRow
	}{{"inspect", selected}, {"inspectp", sandbox}} {
		var s struct {
			Status criRow `json:"status"`
		}
		if err := read(&s, item.command, item.row.ID); err != nil {
			return criSample{}, err
		}
		if item.command == "inspect" {
			// Optional image metadata never establishes the identity of the container.
			listed, inspected := imageManifest(item.row.ImageRef), imageManifest(s.Status.ImageRef)
			if listed != "" && listed == inspected {
				imageDigest = inspected
			}
		}
		if s.Status.ID != item.row.ID || s.Status.State != item.row.State || s.Status.Metadata != item.row.Metadata {
			return criSample{}, errScope
		}
	}
	after, err := boot()
	if err != nil || after != before {
		return criSample{}, errScope
	}
	return criSample{criIdentity: criIdentity{Boot: before, Pod: sandbox.Metadata.UID, Container: "containerd://" + selected.ID, Runtime: name + "@" + ver,
		Sandbox: sandbox.ID, SandboxAttempt: sandbox.Metadata.Attempt, ContainerAttempt: selected.Metadata.Attempt}, ImageDigest: imageDigest}, nil
}
