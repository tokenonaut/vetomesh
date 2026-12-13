package observation

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestSensorIdentityBridgeKeepsAnOriginalProof(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.sock")
	server, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	e := registrySensorEnrollment{
		PodName: "tetragon", PodUID: "01234567-0123-4567-8123-0123456789ab",
		ContainerID:      "containerd://" + strings.Repeat("a", 64),
		ExecutableDigest: "sha256:" + strings.Repeat("b", 64), SocketDevice: 1, SocketInode: 2,
	}
	expiry := time.Now().Add(time.Second).UTC()
	scope := sensorIdentityScope{
		Peer:   BindingReaderEnrollment{BootID: "boot", ExpiresAt: expiry, Slot: "target"},
		PodUID: "pod", ContainerID: "container", Sensor: e,
	}
	var daemonCurrent atomic.Bool
	var enrolled atomic.Bool
	var reads atomic.Int32
	daemonCurrent.Store(true)
	enrolled.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		serveSensorIdentity(ctx, server, uint32(os.Getuid()), scope, enrolled.Load, func(context.Context, registrySensorEnrollment) (*sensorProof, error) {
			reads.Add(1)
			return &sensorProof{version: "v1.8.0", current: daemonCurrent.Load, close: func() {}}, nil
		})
	}()
	defer func() { cancel(); <-stopped }()

	wrong := scope
	wrong.Sensor.SocketInode++
	if p, err := acquireSensorIdentity(ctx, path, uint32(os.Getuid()), wrong); err == nil {
		p.close()
		t.Fatal("foreign socket enrollment received proof")
	}
	if reads.Load() != 0 {
		t.Fatal("foreign enrollment reached daemon")
	}

	proof, err := acquireSensorIdentity(ctx, path, uint32(os.Getuid()), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer proof.close()
	if proof.version != "v1.8.0" || !proof.validUntil.Equal(expiry) || !proof.current() {
		t.Fatal("current proof did not keep its original identity and cutoff")
	}
	daemonCurrent.Store(false)
	if proof.current() {
		t.Fatal("an unavailable daemon left positive proof")
	}
	daemonCurrent.Store(true)
	if proof.current() {
		t.Fatal("a withdrawn proof became current again")
	}
	proof.close()
	proof, err = acquireSensorIdentity(ctx, path, uint32(os.Getuid()), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer proof.close()
	enrolled.Store(false)
	if proof.current() {
		t.Fatal("rotated owner enrollment left positive proof")
	}
	if reads.Load() != 2 {
		t.Fatal("a final proof recheck reacquired daemon identity")
	}
	if _, err := acquireSensorIdentity(ctx, path, uint32(os.Getuid()), scope); !errors.Is(err, errScope) {
		t.Fatalf("withdrawn enrollment returned %v", err)
	}
}

func TestSensorIdentityBridgeExpiresAndLosesHolder(t *testing.T) {
	for _, trial := range []struct {
		name string
		hold time.Duration
	}{{"expiry", 400 * time.Millisecond}, {"restart", 5 * time.Second}} {
		t.Run(trial.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "identity.sock")
			scope := sensorIdentityScope{Peer: BindingReaderEnrollment{ExpiresAt: time.Now().Add(trial.hold).UTC()}}
			start := func() (func(), error) {
				server, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
				if err != nil {
					return nil, err
				}
				ctx, cancel := context.WithCancel(t.Context())
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					serveSensorIdentity(ctx, server, uint32(os.Getuid()), scope, func() bool { return true }, func(context.Context, registrySensorEnrollment) (*sensorProof, error) {
						return &sensorProof{version: "1.8.0", current: func() bool { return true }, close: func() {}}, nil
					})
				}()
				stop := func() { cancel(); <-stopped }
				t.Cleanup(stop)
				return stop, nil
			}
			stop, err := start()
			if err != nil {
				t.Fatal(err)
			}
			proof, err := acquireSensorIdentity(t.Context(), path, uint32(os.Getuid()), scope)
			if err != nil || !proof.current() {
				t.Fatalf("initial proof unavailable: %v", err)
			}
			defer proof.close()
			if trial.name == "expiry" {
				time.Sleep(time.Until(proof.validUntil) + time.Millisecond)
				if proof.current() {
					t.Fatal("proof stayed live after its original cutoff")
				}
				return
			}
			stop()
			if _, err := start(); err != nil {
				t.Fatal(err)
			}
			if !time.Now().Before(proof.validUntil) || proof.current() {
				t.Fatal("stale connection was usable after broker restart")
			}
			fresh, err := acquireSensorIdentity(t.Context(), path, uint32(os.Getuid()), scope)
			if err != nil || !fresh.current() {
				t.Fatalf("replacement proof unavailable: %v", err)
			}
			fresh.close()
		})
	}
}

func TestSensorIdentityBridgeUsesDistinctUnixPeerCredentials(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("VETOMESH_TEST_DISTINCT_UID") != "1" {
		t.Skip("requires root in the disposable distinct-UID fixture")
	}
	dir, err := os.MkdirTemp("", "vmsb.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(dir, "client")
	if err := os.WriteFile(client, data, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity.sock")
	server, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Deliberately admit both UIDs at the filesystem layer to prove peer checking.
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	scope := sensorIdentityScope{Peer: BindingReaderEnrollment{ExpiresAt: time.Now().Add(5 * time.Second).UTC()}}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	const enrolled uint32 = 390038
	go func() {
		defer close(stopped)
		serveSensorIdentity(ctx, server, enrolled, scope, func() bool { return true }, func(context.Context, registrySensorEnrollment) (*sensorProof, error) {
			reads.Add(1)
			return &sensorProof{version: "v1.8.0", current: func() bool { return true }, close: func() {}}, nil
		})
	}()
	defer func() { cancel(); <-stopped }()
	for _, trial := range []struct {
		uid  uint32
		want string
	}{{enrolled + 1, "denied"}, {enrolled, "allowed"}} {
		cmd := exec.CommandContext(ctx, client, "-test.run=^TestSensorBridgePeerClient$")
		cmd.Env = append(os.Environ(), "VMSB_PATH="+path, "VMSB_SCOPE="+string(raw), "VMSB_WANT="+trial.want)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: trial.uid, Gid: trial.uid}}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("UID %d: %v\n%s", trial.uid, err, output)
		}
	}
	if reads.Load() != 1 {
		t.Fatalf("daemon read count = %d, want 1", reads.Load())
	}
}

func TestSensorBridgePeerClient(t *testing.T) {
	path := os.Getenv("VMSB_PATH")
	if path == "" {
		t.Skip("distinct-UID fixture child")
	}
	var scope sensorIdentityScope
	if err := json.Unmarshal([]byte(os.Getenv("VMSB_SCOPE")), &scope); err != nil {
		t.Fatal(err)
	}
	p, err := acquireSensorIdentity(t.Context(), path, 0, scope)
	if p != nil {
		defer p.close()
	}
	if os.Getenv("VMSB_WANT") == "allowed" {
		if err != nil || p.version != "v1.8.0" || !p.current() {
			t.Fatalf("enrolled client could not check the proof: %v", err)
		}
	} else if !errors.Is(err, errScope) {
		t.Fatalf("foreign client returned %v", err)
	}
}
