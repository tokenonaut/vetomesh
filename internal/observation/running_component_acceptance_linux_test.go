package observation

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// TestRunningComponentRejectsExecDuringFinalRead requires an explicitly
// authorized local root fixture. It creates a private cgroup for a benign child.
func TestRunningComponentRejectsExecDuringFinalRead(t *testing.T) {
	testRunningComponentFinalRead(t, false)
}

func TestDirectRunningComponentRejectsManifestAliasDuringFinalRead(t *testing.T) {
	if goruntime.GOARCH != "amd64" {
		t.Skip("the direct image profile uses a native Linux amd64 executable")
	}
	testRunningComponentFinalRead(t, true)
}

func testRunningComponentFinalRead(t *testing.T, direct bool) {
	t.Helper()
	if os.Getenv("VETOMESH_TEST_COMPONENT_CGROUP") != "1" || os.Geteuid() != 0 {
		t.Skip("requires an authorized Linux cgroup v2 fixture and root")
	}
	const uid = 390051
	dir, err := os.MkdirTemp("/run", "vetomesh-component-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, 0, uid); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(value any) []byte {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	old, next := filepath.Join(dir, "old-component"), filepath.Join(dir, "new-component")
	if err := os.WriteFile(old, fixture, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, append(fixture, 0), 0755); err != nil {
		t.Fatal(err)
	}
	child := func(role, argument string) *exec.Cmd {
		cmd := exec.Command(old, "-test.run=^TestRunningComponentFixtureChild$")
		cmd.Env = []string{"VETOMESH_COMPONENT_FIXTURE_ROLE=" + role, "VETOMESH_COMPONENT_FIXTURE_ARG=" + argument}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		return cmd
	}
	workload := child("workload", next)
	trigger, err := workload.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := workload.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := workload.Start(); err != nil {
		t.Fatal(err)
	}
	var stopOnce sync.Once
	stopWorkload := func() { stopOnce.Do(func() { workload.Process.Kill(); workload.Wait() }) }
	t.Cleanup(stopWorkload)
	ready := make(chan string, 2)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for i := 0; i < 2 && scanner.Scan(); i++ {
			ready <- scanner.Text()
		}
	}()
	select {
	case got := <-ready:
		if got != "old" {
			t.Fatalf("old workload did not start: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old workload did not start")
	}

	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	id := componentFixtureUID(t)
	cid := strings.TrimPrefix(testfixture.Digest([]byte(id+"container")), "sha256:")
	sid := strings.TrimPrefix(testfixture.Digest([]byte(id+"sandbox")), "sha256:")
	manifest := testfixture.Digest([]byte(id + "manifest"))
	makeComponentFixtureCgroup(t, id, cid, workload.Process.Pid, stopWorkload)
	procStat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", workload.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(procStat[strings.LastIndex(string(procStat), ") ")+2:]))
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		t.Fatal("no authentic process start ticks")
	}
	now := time.Now().UTC()
	e := componentEnrollment{Version: "v1alpha1", ArtifactKind: inventory.ExecutableArtifact, TenantID: "fixture", ClusterUID: componentFixtureUID(t),
		Node: "fixture-node", NodeUID: componentFixtureUID(t), BootID: boot, Namespace: "fixture", Pod: "component", PodUID: id, Slot: "target",
		ContainerID: "containerd://" + cid, ManifestDigest: manifest, PID: int32(workload.Process.Pid), StartTicks: ticks, ExpiresAt: now.Add(time.Minute)}
	var replace atomic.Bool
	var podReads atomic.Int32
	var statusAlias atomic.Bool
	backend := &componentCRIFixture{cid: cid, sid: sid, pod: id, image: "example.test/fixture@" + manifest, version: "2.1.1"}
	if direct {
		config := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%q]}}`,
			testfixture.Digest([]byte("uncompressed fixture layer"))))
		configDigest := testfixture.Digest(config)
		manifestWithNote := func(note string) []byte {
			return []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
			  "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},
			  "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":7}],
			  "annotations":{"example.test/note":%q}}`, configDigest, len(config), testfixture.Digest([]byte("fixture")), note))
		}
		original, alias := manifestWithNote("original"), manifestWithNote("different manifest, identical config")
		manifest = testfixture.Digest(original)
		e.ManifestDigest = manifest
		backend.image, backend.alias = "example.test/fixture@"+manifest, "example.test/fixture@"+testfixture.Digest(alias)
		backend.configDigest, backend.version, backend.aliasRequested = configDigest, "2.3.6", &statusAlias
		e.DirectImage = &directComponentImageEnrollment{
			Reference: backend.image, ManifestPath: filepath.Join(dir, "platform.json"), ManifestSize: int64(len(original)), ConfigPath: filepath.Join(dir, "image-config.json"),
		}
		put(e.DirectImage.ManifestPath, original)
		put(e.DirectImage.ConfigPath, config)
	}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer component-inert-fixture" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/v1/nodes/fixture-node":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Node","metadata":{"name":"fixture-node","uid":%q,"resourceVersion":"1"},"status":{"nodeInfo":{"bootID":%q,"architecture":%q,"operatingSystem":"linux"},"conditions":[{"type":"Ready","status":"True"}]}}`, e.NodeUID, boot, goruntime.GOARCH)
		case "/api/v1/namespaces/fixture/pods/component":
			if podReads.Add(1) == 2 && replace.Load() {
				if direct {
					statusAlias.Store(true)
				} else {
					if _, err := trigger.Write([]byte{1}); err != nil {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					select {
					case got := <-ready:
						if got != "fixed" {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
					case <-time.After(5 * time.Second):
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
				}
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"component","namespace":"fixture","uid":%q,"resourceVersion":"2"},"spec":{"nodeName":"fixture-node","containers":[{"name":"target","image":%q}]},"status":{"phase":"Running","containerStatuses":[{"name":"target","containerID":%q,"imageID":%q,"state":{"running":{}}}]}}`, id, backend.image, e.ContainerID, backend.image)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(api.Close)
	e.Kubernetes.Origin = api.URL
	cert := api.Certificate()
	e.Kubernetes.CAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	e.Kubernetes.ServerKeyDigest = testfixture.Digest(cert.RawSubjectPublicKeyInfo)
	e.Kubernetes.Token = "component-inert-fixture"

	socket := filepath.Join(dir, "cri.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(socket, 0, uid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(socket, &st); err != nil {
		t.Fatal(err)
	}
	peer, device, attempt := uint32(0), uint64(st.Dev), uint32(0)
	e.CRI = componentCRIEnrollment{Socket: socket, PeerUID: &peer, Device: &device, Inode: st.Ino, RuntimeVersion: backend.version, SandboxID: sid,
		SandboxAttempt: &attempt, ContainerAttempt: &attempt}
	srv := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(srv, backend)
	go srv.Serve(l)
	t.Cleanup(srv.Stop)

	e.Vendor.ComponentVendorScope = inventory.ComponentVendorScope{Issuer: "example.test", Component: "fixture", Package: "fixture-bin",
		Distribution: "fixture-os", Architecture: goruntime.GOARCH, Advisory: "fixture-advisory"}
	key := testfixture.NewKey(t)
	e.Vendor.PublicKey = key.Public().(ed25519.PublicKey)
	statement := map[string]any{"version": "v1alpha1", "issuer": e.Vendor.Issuer, "component": e.Vendor.Component, "package": e.Vendor.Package,
		"distribution": e.Vendor.Distribution, "architecture": e.Vendor.Architecture, "advisory": e.Vendor.Advisory, "artifactKind": e.ArtifactKind,
		"notBefore": now.Add(-time.Minute), "expiresAt": now.Add(time.Minute), "builds": []inventory.ComponentBuild{
			{Digest: testfixture.Digest(fixture), BuildID: "old", PackageVersion: "1", State: domain.Affected},
		}}
	purpose := "vetomesh-running-component-v1\x00"
	if direct {
		purpose = "vetomesh-running-component-direct-image-v1\x00"
		statement["requestedImage"], statement["configDigest"] = backend.image, backend.configDigest
	} else {
		statement["manifestDigest"] = manifest
	}
	payload := marshal(statement)
	vendor := marshal(map[string][]byte{"payload": payload, "signature": ed25519.Sign(key, append([]byte(purpose), payload...))})
	e.Vendor.StatementPath, e.Vendor.StatementDigest = filepath.Join(dir, "vendor.json"), testfixture.Digest(vendor)
	config := filepath.Join(dir, "enrollment.json")
	for path, data := range map[string][]byte{e.Vendor.StatementPath: vendor, config: marshal(e)} {
		put(path, data)
	}
	measure := func() RunningComponentResult {
		t.Helper()
		output, err := child("reader", config).CombinedOutput()
		if err != nil {
			t.Fatalf("fixture source failed: %v %s", err, output)
		}
		var result RunningComponentResult
		if err := json.Unmarshal(output, &result); err != nil {
			t.Fatalf("fixture source gave no observation: %v %s", err, output)
		}
		return result
	}
	result := measure()
	if result.State != domain.Affected || result.Target == nil || result.Target.StartTicks != ticks {
		t.Fatalf("exact original process did not classify: %+v", result)
	}
	if direct && (result.ImageEvidence == nil || result.ImageEvidence.RequestedImage != backend.image ||
		result.ImageEvidence.RuntimeConfigDigest != backend.configDigest || result.Target.ManifestDigest != "") {
		t.Fatalf("direct result did not carry its observed scope: %+v", result)
	}
	podReads.Store(0)
	replace.Store(true)
	want := "PROCESS_OR_BOOT_CHANGED"
	if direct {
		want = "WORKLOAD_IDENTITY_CHANGED"
	}
	if result := measure(); result.State != domain.ApplicabilityUnknown || result.Reason != want || result.Build != nil || result.ImageEvidence != nil {
		t.Fatalf("late identity change reused old proof: %+v", result)
	}
	if direct && !statusAlias.Load() {
		t.Fatal("late reference replacement did not run")
	}
}

func componentFixtureUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func TestRunningComponentFixtureChild(t *testing.T) {
	argument := os.Getenv("VETOMESH_COMPONENT_FIXTURE_ARG")
	switch os.Getenv("VETOMESH_COMPONENT_FIXTURE_ROLE") {
	case "workload":
		fmt.Println("old")
		var b [1]byte
		if n, err := os.Stdin.Read(b[:]); err != nil || n != 1 {
			os.Exit(1)
		}
		unix.Exec(argument, []string{argument, "-test.run=^TestRunningComponentFixtureChild$"}, []string{"VETOMESH_COMPONENT_FIXTURE_ROLE=replaced"})
		os.Exit(1)
	case "replaced":
		fmt.Println("fixed")
		time.Sleep(time.Minute)
		os.Exit(0)
	case "reader":
		result, err := ReadRunningComponent(context.Background(), argument)
		if err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(os.Stdout).Encode(result)
		os.Exit(0)
	}
}

func makeComponentFixtureCgroup(t *testing.T, pod, cid string, pid int, stop func()) {
	t.Helper()
	parent := "/sys/fs/cgroup/kubepods"
	if err := os.Mkdir(parent, 0755); err == nil {
		t.Cleanup(func() { os.Remove(parent) })
	} else if !os.IsExist(err) {
		t.Fatal(err)
	}
	podDir, target := filepath.Join(parent, "pod"+pod), filepath.Join(parent, "pod"+pod, cid)
	for _, path := range []string{podDir, target} {
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(stop)
	if _, err := componentCgroupIdentity(strings.TrimPrefix(target, "/sys/fs/cgroup")); err != nil {
		t.Fatal("fixture target is outside the trusted kernel cgroup hierarchy")
	}
	if err := os.WriteFile(filepath.Join(target, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0644); err != nil {
		t.Fatal(err)
	}
}

type componentCRIFixture struct {
	cri.UnimplementedRuntimeServiceServer
	cid, sid, pod, image         string
	version, alias, configDigest string
	aliasRequested               *atomic.Bool
}

func (c *componentCRIFixture) Version(context.Context, *cri.VersionRequest) (*cri.VersionResponse, error) {
	return &cri.VersionResponse{RuntimeName: "containerd", RuntimeVersion: c.version, RuntimeApiVersion: "v1"}, nil
}

func (c *componentCRIFixture) ListContainers(context.Context, *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	row := &cri.Container{Id: c.cid, PodSandboxId: c.sid, ImageRef: c.image,
		State: cri.ContainerState_CONTAINER_RUNNING, Metadata: &cri.ContainerMetadata{Name: "target"}}
	if c.configDigest != "" {
		row.ImageRef, row.ImageId, row.CreatedAt = c.configDigest, c.configDigest, 2
		row.Image = &cri.ImageSpec{UserSpecifiedImage: c.image}
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{row}}, nil
}

func (c *componentCRIFixture) PodSandboxStatus(context.Context, *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Id: c.sid, State: cri.PodSandboxState_SANDBOX_READY, CreatedAt: 1,
		Metadata: &cri.PodSandboxMetadata{Name: "component", Namespace: "fixture", Uid: c.pod}}}, nil
}

func (c *componentCRIFixture) ContainerStatus(context.Context, *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	row := &cri.ContainerStatus{Id: c.cid, ImageRef: c.image, CreatedAt: 2,
		State: cri.ContainerState_CONTAINER_RUNNING, Metadata: &cri.ContainerMetadata{Name: "target"}}
	if c.configDigest != "" {
		row.ImageId, row.StartedAt = c.configDigest, 3
		if c.aliasRequested.Load() {
			row.ImageRef = c.alias
		}
	}
	return &cri.ContainerStatusResponse{Status: row}, nil
}
