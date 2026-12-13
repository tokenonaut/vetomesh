package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestEnrolledBackendVersionUsesServerReply(t *testing.T) {
	var methods chan string = make(chan string, 1)
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "sensor"))
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(s)
		methods <- method
		if err := s.RecvMsg(&emptypb.Empty{}); err != nil {
			return err
		}
		return s.SendMsg(wrapperspb.String("v1.8.0"))
	}))
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	conn, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	v, stop, err := readDaemonVersion(t.Context(), conn)
	if stop != nil {
		defer stop()
	}
	if err != nil || v != "v1.8.0" || <-methods != "/tetragon.FineGuidanceSensors/GetVersion" {
		t.Fatalf("actual daemon reply %q: %v", v, err)
	}
}

func TestRegistrySensorIdentityRequiresStableIndependentScopes(t *testing.T) {
	c := registrySensorEnrollment{PodName: "tet-sensor", PodUID: "fe84059f-155f-4bb3-89d9-69a6648d2256", ContainerID: "containerd://" + strings.Repeat("a", 64), SocketInode: 21, SocketDevice: 4, ExecutableDigest: testfixture.Digest([]byte("sensor executable"))}
	for _, mode := range []string{"current", "absent", "wrong-node", "wrong-pod", "changed", "peer", "mismatch", "raw-image", "unready"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			get := func(path string, dst any) error {
				if path != "/api/v1/namespaces/kube-system/pods/tet-sensor" {
					t.Fatal(path)
				}
				if mode == "absent" {
					return errScope
				}
				node, uid, version, img := "vm37-node", c.PodUID, "1", sensorAMD64Image
				if mode == "wrong-node" {
					node = "another"
				}
				if mode == "wrong-pod" {
					uid = podFixtureID
				}
				calls++
				if mode == "changed" && calls > 1 {
					version = "2"
				}
				if mode == "raw-image" {
					img = "sha256:" + strings.Repeat("a", 64)
				}
				row := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "kube-system", "name": c.PodName, "uid": uid, "resourceVersion": version}, "spec": map[string]any{"nodeName": node, "containers": []any{map[string]any{"name": "tetragon", "image": sensorIndexImage}}}, "status": map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "tetragon", "ready": mode != "unready", "containerID": c.ContainerID, "imageID": img, "state": map[string]any{"running": map[string]any{}}}}}}
				b, _ := json.Marshal(row)
				return json.Unmarshal(b, dst)
			}
			measure := func(context.Context, registrySensorEnrollment) (*sensorProof, error) {
				if mode == "peer" {
					return nil, errScope
				}
				if mode == "mismatch" {
					return stubSensorProof("v1.9.0"), nil
				}
				return stubSensorProof("v1.8.0"), nil
			}
			got, proof := c.measure(t.Context(), get, measure, nil)
			if proof != nil {
				defer proof.close()
			}
			if (got != nil) != (mode == "current") {
				t.Fatalf("mode %s: %+v", mode, got)
			}
			if got != nil && (got.Name != "tetragon" || got.Version != "v1.8.0" || got.PodRevision != "1" || got.ContainerID != c.ContainerID) {
				t.Fatal(got)
			}
		})
	}
}

func TestVMC1BackendMeasurementRemainsPartial(t *testing.T) {
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	pin := testfixture.Digest([]byte("vm37-selected-test-report"))
	for _, mode := range []string{"current", "old-reader", "other-reader", "unknown-profile", "unconfigured", "absent-peer", "timeout", "wrong-key", "foreign-lease", "stale", "wrong-boot", "wrong-node", "changed-workload", "changed-sensor", "rotated-node"} {
		t.Run(mode, func(t *testing.T) {
			apiMode := mode
			if mode == "rotated-node" {
				apiMode = "revision"
			}
			apiBoot := boot
			if mode == "wrong-boot" {
				apiBoot = "bba2082f-e20d-454f-9976-37870fb2104b"
			}
			api := registryFixture(t, apiBoot, apiMode)
			sensor := registrySensorEnrollment{PodName: "tet-sensor", PodUID: "fe84059f-155f-4bb3-89d9-69a6648d2256", ContainerID: "containerd://" + strings.Repeat("d", 64), SocketInode: 21, SocketDevice: 4, ExecutableDigest: testfixture.Digest([]byte("sensor executable"))}
			if mode == "changed-sensor" {
				sensor.ContainerID = "containerd://" + strings.Repeat("e", 64)
			}
			if mode != "unconfigured" {
				api.Sensor = &sensor
			}
			c := producerConfig{IntentRevision: 1, PodUID: podFixtureID, ContainerID: "containerd://" + strings.Repeat("b", 64), Peer: BindingReaderEnrollment{SourceID: "local", TenantID: "t", ClusterUID: "c", NodeUID: nodeFixtureID, BootID: boot, SourceEpoch: 1, Slot: "target", ExpiresAt: time.Now().Add(time.Hour)},
				Pin: ReleasePin{Manifest: pin, Report: pin, Variant: "vm37", Record: "vm37"}, Kubernetes: api}
			c.ServerLeafDigest = pin
			if mode != "old-reader" {
				c.SensorReader = &sensorReaderEnrollment{Profile: sensorReaderProfile, LeafDigest: pin}
				if mode == "other-reader" {
					c.SensorReader.LeafDigest = testfixture.Digest([]byte("previous leaf"))
				}
				if mode == "unknown-profile" {
					c.SensorReader.Profile = "unconfirmed"
				}
			}
			if mode == "wrong-node" {
				c.Peer.NodeUID = "foreign-node"
			}
			cri := criFixture("ok")
			if mode == "changed-workload" {
				cri = criFixture("restart")
			}
			ch := NodeChallenge{Kind: "VMC1", BindingReadChallenge: BindingReadChallenge{NotBefore: time.Now()}, IntentRevision: 1, IntentDigest: pin}
			wire, gap, err := c.captureWithSensor(t.Context(), ch, cri, func(ctx context.Context, _ registrySensorEnrollment) (*sensorProof, error) {
				if mode == "timeout" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if mode == "absent-peer" {
					return nil, errScope
				}
				return stubSensorProof("v1.8.0"), nil
			})
			if mode == "changed-workload" {
				if err == nil || gap != nil || len(wire) != 0 {
					t.Fatal("replaced workload emitted evidence")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			fr, raw, ok := decodeRuntimeHeader(wire[4:], runtimeCapabilityEvidence)
			if !ok {
				t.Fatal("invalid header")
			}
			if _, ok := decodeNegative(raw, fr, capabilityRelease{pin, "vm37", "vm37", pin}); !ok {
				t.Fatal("negative frame rejected")
			}
			if _, ok := decodeRuntimeCapabilityPayload(fr, raw); ok || gap.Status != "UNKNOWN" {
				t.Fatal("backend identity issued support")
			}
			want := mode == "current"
			if mode == "old-reader" || mode == "other-reader" || mode == "unknown-profile" {
				var legacy negativeCapability
				if json.Unmarshal(raw, &legacy) != nil || legacy.Gap.Measurements.Kubernetes == nil {
					t.Fatal("missing legacy envelope")
				}
				legacy.Gap.Measurements.Kubernetes.Sensor = nil
				legacy.Gap.Missing = legacy.Gap.Measurements.missing()
				expected, err := json.Marshal(legacy)
				if err != nil || !bytes.Equal(raw, expected) {
					t.Fatal("legacy reader rejects canonical negative")
				}
			}
			if (gap.Measurements.Kubernetes != nil && gap.Measurements.Kubernetes.Sensor != nil) != want {
				t.Fatalf("sensor strength mode %s", mode)
			}
			for _, k := range []string{"backendName", "backendVersion"} {
				if slices.Contains(gap.Missing, k) == want {
					t.Fatalf("unexpected missing: %s", k)
				}
			}
			for _, k := range []string{"backendBuildDigest", "qualifiedHookSupport", "startupGate", "persistentPolicyCapabilities"} {
				if !slices.Contains(gap.Missing, k) {
					t.Fatalf("assumed %s", k)
				}
			}
			if (mode == "absent-peer" || mode == "timeout") && (gap.Measurements.Kubernetes == nil || gap.Measurements.Kubernetes.WorkloadImageDigest == "") {
				t.Fatal("lost independent workload evidence")
			}
			if want {
				if _, ok := decodeNegative(bytes.Replace(raw, []byte(`"Version":"v1.8.0"`), []byte(`"Version":"unknown"`), 1), fr, capabilityRelease{pin, "vm37", "vm37", pin}); ok {
					t.Fatal("unverified server version accepted")
				}
			}
		})
	}
}

func TestSensorPeerRejectsUnenrolledSocketAndProcess(t *testing.T) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "foreign.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := registrySensorEnrollment{SocketDevice: 99, SocketInode: 1, ContainerID: "containerd://" + strings.Repeat("a", 64)}
	if sensorSocketCurrent(l.Addr().String(), e) {
		t.Fatal("foreign socket accepted")
	}
	c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, fd, err := peerProcess(c)
	if err != nil {
		// Fail-closed is required where SO_PEERPIDFD is unavailable.
		raw, _ := c.SyscallConn()
		var cause error
		raw.Control(func(f uintptr) {
			n, err := unix.GetsockoptInt(int(f), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
			cause = err
			if err == nil {
				unix.Close(n)
			}
		})
		if cause != unix.ENOPROTOOPT && cause != unix.EINVAL {
			t.Fatal(err, cause)
		}
		return
	}
	defer unix.Close(fd)
	if p.Pid != int32(os.Getpid()) || p.Uid != uint32(os.Geteuid()) || sensorProcessCurrent(p, fd, e.ContainerID) {
		t.Fatal("foreign peer accepted")
	}
}

func TestBackendVersionWireRejectsAmbiguousResponse(t *testing.T) {
	valid := append([]byte{0x0a, 6}, []byte("v1.8.0")...)
	var v string
	for _, b := range [][]byte{nil, {0x0a, 20}, append(bytes.Clone(valid), valid...), append(bytes.Clone(valid), 0x10, 0x01), {0x0a, 6, 'v', '1', '.', '8', '.', '1'}} {
		if (versionWire{}).Unmarshal(b, &v) == nil {
			t.Fatal("unapproved daemon response accepted")
		}
	}
}

func TestSensorExecutableRejectsDifferentProgramInSameCgroup(t *testing.T) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	h := sha256.New()
	if _, err := io.Copy(h, self); err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("sha256:%x", h.Sum(nil))
	f, err := openSensorExecutable(t.Context(), int32(os.Getpid()), pin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !f.current() {
		t.Fatal("enrolled executable is not current")
	}
	child := exec.CommandContext(t.Context(), "sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	selfGroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	childGroup, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", child.Process.Pid))
	if err != nil || !bytes.Equal(selfGroup, childGroup) {
		t.Fatal("fixture groups differ", err)
	}
	other, err := openSensorExecutable(t.Context(), int32(child.Process.Pid), pin)
	if err == nil || other != nil {
		t.Fatal("different executable accepted with matching cgroup")
	}
}

func stubSensorProof(v string) *sensorProof {
	return &sensorProof{version: v, current: func() bool { return true }, close: func() {}}
}

// The fixture substitutes only the enrolled container cgroup and the protected
// socket directory. The kernel supplies the peer, pidfd, executable and inode.
func fixtureSensorEndpoint(t *testing.T, c *producerConfig, wrongExecutable bool) (sensorVersionRead, func(), func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rpc")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		if method, _ := grpc.MethodFromServerStream(stream); method != serverVersionMethod {
			return errScope
		}
		if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
			return err
		}
		return stream.SendMsg(wrapperspb.String("v1.8.0"))
	}))
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	var id unix.Stat_t
	if err := unix.Lstat(path, &id); err != nil {
		t.Fatal(err)
	}
	expected := "/proc/self/exe"
	if wrongExecutable {
		expected, err = exec.LookPath("sleep")
		if err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Open(expected)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(h, self)
	self.Close()
	if err != nil {
		t.Fatal(err)
	}
	c.Kubernetes.Sensor = &registrySensorEnrollment{PodName: "tet-sensor", PodUID: "fe84059f-155f-4bb3-89d9-69a6648d2256", ContainerID: "containerd://" + strings.Repeat("d", 64), SocketDevice: id.Dev, SocketInode: id.Ino, ExecutableDigest: fmt.Sprintf("sha256:%x", h.Sum(nil))}
	c.SensorReader = &sensorReaderEnrollment{Profile: sensorReaderProfile, LeafDigest: c.ServerLeafDigest}
	var attempts, releases int
	var acquired bool
	var acquireErr, contextErr error
	var elapsed, remaining time.Duration
	var rejected string
	measured := func(ctx context.Context, e registrySensorEnrollment) (*sensorProof, error) {
		attempts++
		start := time.Now()
		if deadline, ok := ctx.Deadline(); ok {
			remaining = time.Until(deadline)
		}
		proof, err := openSensorVersion(ctx, e, path, func(p string, enrolled registrySensorEnrollment) bool {
			var s unix.Stat_t
			err := unix.Lstat(p, &s)
			current := err == nil && s.Dev == enrolled.SocketDevice && s.Ino == enrolled.SocketInode
			if !current {
				rejected = fmt.Sprintf("socket inode check (stat %v)", err)
			}
			return current
		}, func(peer *unix.Ucred, fd int, _ string) bool {
			n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
			current := err == nil && n == 0 && peer.Pid == int32(os.Getpid()) && peer.Uid == uint32(os.Geteuid())
			if !current {
				rejected = fmt.Sprintf("process check (poll %d, %v, same PID %t, same UID %t)", n, err, peer.Pid == int32(os.Getpid()), peer.Uid == uint32(os.Geteuid()))
			}
			return current
		})
		elapsed, acquireErr, contextErr = time.Since(start), err, ctx.Err()
		if err != nil {
			return nil, err
		}
		acquired = true
		close := proof.close
		proof.close = func() {
			close()
			releases++
			if proof.current() {
				t.Error("released peer still current")
			}
		}
		return proof, nil
	}
	rotate := func() {
		if !acquired || releases != 0 {
			t.Fatal("missing peer across post-read")
		}
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		replacement, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { replacement.Close() })
	}
	releaseCheck := func() {
		t.Helper()
		t.Logf("sensor acquisition elapsed=%s initialBudget=%s", elapsed, remaining)
		if attempts != 1 || acquired == wrongExecutable {
			t.Errorf("sensor acquisition attempts=%d acquired=%t want=%t err=%v context=%v elapsed=%s initialBudget=%s rejected=%q", attempts, acquired, !wrongExecutable, acquireErr, contextErr, elapsed, remaining, rejected)
		}
		if (acquired && releases != 1) || (!acquired && releases != 0) {
			t.Errorf("sensor ownership acquired=%t releases=%d", acquired, releases)
		}
		files, err := filepath.Glob("/proc/self/fd/*")
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			var st unix.Stat_t
			if unix.Stat(path, &st) == nil && st.Ino == id.Ino && st.Dev == id.Dev {
				t.Fatal("sensor socket inode handle leaked")
			}
		}
	}
	return measured, rotate, releaseCheck
}
