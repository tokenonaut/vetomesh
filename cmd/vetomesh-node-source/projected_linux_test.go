package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/nodesource"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	projectedFixtureUID = 390034
	projectedSourceUID  = 390035
	projectedSocketEnv  = "VETOMESH_TEST_PROJECTED_CRI_SOCKET"
	projectedNode       = "labeled-node.example"
	projectedNamespace  = "observe"
	projectedPod        = "benign-marker"
	projectedSlot       = "target"
	projectedPodUID     = "22222222-2222-4222-8222-222222222223"
	projectedContainer  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	projectedSandbox    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	projectedMarker     = "vetomesh-0123456789abcdef01234567"
	projectedRuntime    = "2.3.6"
)

func TestInstalledProjectedMarkerCommand(t *testing.T) {
	if os.Getenv("VETOMESH_TEST_PROJECTED_COMMAND") != "1" {
		t.Skip("set VETOMESH_TEST_PROJECTED_COMMAND=1 to run the separate-UID Linux fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the separate-UID fixture needs root to launch the unprivileged CRI peer")
	}
	t.Run("default", func(t *testing.T) { checkInstalledProjectedMarkerCommand(t, false) })
	t.Run("append-evidence", func(t *testing.T) { checkInstalledProjectedMarkerCommand(t, true) })
}

func checkInstalledProjectedMarkerCommand(t *testing.T, measure bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/run", "vetomesh-source-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	// Both unprivileged children run the installed test executable. The
	// runtime directory holds data and sockets only and may be mounted noexec.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	socket, stopPeer := startProjectedCommandPeer(t, ctx, dir, executable)
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Add(-time.Second)
	peerUID := uint32(projectedFixtureUID)
	const nodeUID = "22222222-2222-4222-8222-222222222221"
	cfg := nodesource.Config{
		Enrollment: tetragon.Enrollment{
			NodeUID: nodeUID, BootID: boot, PodUID: projectedPodUID, ContainerID: "containerd://" + projectedContainer,
		},
		ProjectedMarker: &nodesource.ProjectedMarkerEnrollment{
			Node: projectedNode, Namespace: projectedNamespace, Pod: projectedPod, Slot: projectedSlot, Marker: projectedMarker,
			CRISocket: socket, CRIPeerUID: &peerUID, RuntimeVersion: projectedRuntime,
		},
		RedactionProfile: nodesource.ProjectedMarkerRedactionProfile, NotBefore: observed.Add(-time.Minute),
		ExportPath: filepath.Join(dir, "export", "events.log"), MarkerCapture: filepath.Join(dir, "capture", "capture.json"),
		SpoolDir: filepath.Join(dir, "spool"), CursorDir: filepath.Join(dir, "cursor"),
		Spool: telemetry.SpoolConfig{
			ID: "node", DestinationID: "sink", Boundary: telemetry.FinalDestinationCommit, MaxBytes: 4 << 20, MaxRecords: 2,
			Stream: telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: nodeUID, BootID: boot, AgentInstanceID: "source", Epoch: 1},
		},
	}
	for _, path := range []string{filepath.Dir(cfg.ExportPath), filepath.Dir(cfg.MarkerCapture)} {
		if err := os.Mkdir(path, 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, 0, projectedSourceUID); err != nil {
			t.Fatal(err)
		}
		// A restrictive administrator umask can remove group traversal at mkdir.
		if err := os.Chmod(path, 0750); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{cfg.CursorDir, cfg.SpoolDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, projectedSourceUID, projectedSourceUID); err != nil {
			t.Fatal(err)
		}
	}
	ledgerDir := filepath.Join(dir, "collector")
	var online atomic.Bool
	server, ledger := projectedCommandCollector(t, &cfg, ledgerDir, &online)
	configPath := filepath.Join(dir, "source.json")
	command := func(ctx context.Context, action string, out io.Writer) error {
		cmd := exec.CommandContext(ctx, executable)
		cmd.Env = []string{"VETOMESH_TEST_PROJECTED_SOURCE_ACTION=" + action, "VETOMESH_TEST_SOURCE_CONFIG=" + configPath, "GORACE=atexit_sleep_ms=0"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: projectedSourceUID, Gid: projectedSourceUID}}
		var detail bytes.Buffer
		cmd.Stdout, cmd.Stderr = out, &detail
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w: %s", action, err, detail.String())
		}
		return nil
	}
	const historical = "{\"process_exec\":{}}\n"
	if err := os.WriteFile(cfg.ExportPath, []byte(historical), 0600); err != nil {
		t.Fatal(err)
	}
	wrongPin := *cfg.ProjectedMarker
	wrongPin.RuntimeVersion = "2.3.7"
	unenrolled := cfg
	unenrolled.ProjectedMarker = &wrongPin
	writeProjectedCommandJSON(t, configPath, unenrolled)
	shareProjectedFile(t, cfg.ExportPath)
	if err := command(ctx, "spool-init", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := command(ctx, "init", io.Discard); err == nil {
		t.Fatal("init accepted a runtime version different from the enrolled pin")
	}
	writeProjectedCommandJSON(t, configPath, cfg)
	if err := command(ctx, "init", io.Discard); err != nil {
		t.Fatalf("init with installed evidence: %v", err)
	}

	stamp := observed.Format(time.RFC3339Nano)
	process := fmt.Sprintf(`{"process":{"binary":"/bin/echo","arguments":%q,"pod":{"namespace":%q,"name":%q,"uid":%q,"container":{"id":%q,"name":%q}}}}`,
		projectedMarker, projectedNamespace, projectedPod, projectedPodUID, "containerd://"+projectedContainer, projectedSlot)
	raw := fmt.Sprintf(` {"process_exec":%s,"time":%q,"node_labels":{"topology.kubernetes.io/zone":"private-zone"},"node_name":%q} `, process, stamp, projectedNode)
	want := []byte(fmt.Sprintf(`{"node_name":%q,"time":%q,"process_exec":%s}`, projectedNode, stamp, process))
	frame := raw + "\n"
	// Only the second copy is covered by the acquisition report.
	if err := os.WriteFile(cfg.ExportPath, []byte(historical+frame+frame), 0600); err != nil {
		t.Fatal(err)
	}
	end := writeProjectedCommandCapture(t, cfg, observed, raw, int64(len(historical)+len(frame)))

	// A source-controlled file or directory cannot originate evidence. Check
	// both before reservation and on restart with a pending, uncommitted record.
	if _, err := nodesource.Open(cfg, nodesource.Evidence{VerifyCurrent: func(context.Context) error { return nil }}); err == nil || !strings.Contains(err.Error(), "nonroot source UID") {
		t.Fatalf("administrative UID opened projected admission: %v", err)
	}
	assertBlocked := func(path string, pending bool, expectedOffset int64) {
		t.Helper()
		var log bytes.Buffer
		if err := command(ctx, "run", &log); err == nil || log.Len() != 0 {
			t.Fatal("untrusted origin was admitted", path, err, log.String())
		}
		if err := command(ctx, "status", &log); err != nil {
			t.Fatal(err)
		}
		var st nodesource.Status
		if err := json.Unmarshal(log.Bytes(), &st); err != nil || st.Pending != pending || st.Spool.Tail != 0 || st.Offset != expectedOffset {
			t.Fatal("unexpected state after rejection", path, st, err)
		}
	}
	for _, pending := range []bool{false, true} {
		offset := int64(len(historical))
		if pending {
			if err := command(ctx, "reserve", io.Discard); err != nil {
				t.Fatal(err)
			}
			offset += int64(len(frame))
		}
		for _, path := range []string{cfg.MarkerCapture, cfg.ExportPath, filepath.Dir(cfg.MarkerCapture), filepath.Dir(cfg.ExportPath)} {
			if err := os.Chown(path, projectedSourceUID, projectedSourceUID); err != nil {
				t.Fatal(err)
			}
			assertBlocked(path, pending, offset)
			if err := os.Chown(path, 0, projectedSourceUID); err != nil {
				t.Fatal(err)
			}
		}
		for _, test := range []struct {
			path            string
			unsafe, restore os.FileMode
		}{
			{cfg.MarkerCapture, 0644, 0640}, {cfg.ExportPath, 0660, 0640},
			{filepath.Dir(cfg.MarkerCapture), 0770, 0750}, {filepath.Dir(cfg.ExportPath), 0770, 0750},
		} {
			if err := os.Chmod(test.path, test.unsafe); err != nil {
				t.Fatal(err)
			}
			assertBlocked(test.path, pending, offset)
			if err := os.Chmod(test.path, test.restore); err != nil {
				t.Fatal(err)
			}
		}
		alias := cfg.MarkerCapture + ".link"
		if err := os.Link(cfg.MarkerCapture, alias); err != nil {
			t.Fatal(err)
		}
		assertBlocked(cfg.MarkerCapture, pending, offset)
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}

		original := cfg.ExportPath + ".original"
		if err := os.Rename(cfg.ExportPath, original); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(original, cfg.ExportPath); err != nil {
			t.Fatal(err)
		}
		assertBlocked(cfg.ExportPath, pending, offset)
		if err := os.Remove(cfg.ExportPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original, cfg.ExportPath); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	action := "run"
	if measure {
		action = "run-append-evidence"
	}
	if err := command(ctx, action, &log); err != nil {
		t.Fatalf("run did not reach a local commit: %v", err)
	}
	expected, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream: cfg.Spool.Stream, Sequence: 1, Fact: telemetry.Matched, Native: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	decode := json.NewDecoder(&log)
	decode.DisallowUnknownFields()
	if measure {
		var local nodesource.AppendEvidence
		if err := decode.Decode(&local); err != nil || local.Stream != cfg.Spool.Stream ||
			local.Sequence != 1 || local.EventID != expected.ID() || local.Digest != fmt.Sprintf("%x", expected.Digest()) ||
			local.NativeSHA256 != fmt.Sprintf("%x", sha256.Sum256(want)) || local.ElapsedNS <= 0 ||
			local.StartedAt.IsZero() || local.CompletedAt.Before(local.StartedAt) {
			t.Fatalf("wrong local append evidence: %+v (%v)", local, err)
		}
	} else {
		var local struct {
			Boundary telemetry.Boundary
			Position telemetry.WALPosition
		}
		if err := decode.Decode(&local); err != nil || local.Boundary != telemetry.LocalWALFsync || local.Position != 1 {
			t.Fatalf("wrong local commit: %+v (%v)", local, err)
		}
	}
	if err := decode.Decode(new(any)); err != io.EOF {
		t.Fatalf("expected exactly one local row: %v", err)
	}
	log.Reset()
	if err := command(ctx, "replay", &log); err != nil {
		t.Fatal(err)
	}
	var committed replayedObservation
	if err := json.Unmarshal(log.Bytes(), &committed); err != nil || !bytes.Equal(committed.Source.Native, want) ||
		committed.ID != expected.ID() || committed.Digest != expected.Digest() || committed.Source.Fact != telemetry.Matched {
		t.Fatalf("WAL differs from approved observation: %+v %v", committed, err)
	}
	stopPeer()
	if err := errors.Join(os.Remove(cfg.ExportPath), os.Remove(cfg.MarkerCapture)); err != nil {
		t.Fatal(err)
	}
	online.Store(true)
	log.Reset()
	if err := command(ctx, "drain", &log); err != nil {
		t.Fatalf("drain after the source disappeared: %v", err)
	}
	var status nodesource.Status
	if err := json.Unmarshal(log.Bytes(), &status); err != nil || status.Pending || status.Offset != end ||
		status.Statistics.Excluded != 1 || status.Spool.Tail != 1 || status.Spool.Acknowledged != 1 || status.Spool.Retired != 0 {
		t.Fatalf("wrong stopped-source drain status: %s (%v)", log.Bytes(), err)
	}
	server.Close()
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := collector.Open(ledgerDir, cfg.Spool.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	stored, proof, err := reopened.Read(expected.ID())
	if err != nil || !bytes.Equal(stored.Source().Native, want) || stored.Source().Fact != telemetry.Matched ||
		stored.Digest() != expected.Digest() || proof.EventID != expected.ID() || proof.Digest != expected.Digest() ||
		proof.Boundary != telemetry.FinalDestinationCommit || proof.BoundaryID != cfg.Spool.DestinationID || proof.AckID == "" || proof.CommittedAt.IsZero() {
		t.Fatalf("reopened collector missed exact projected observation: %+v %v", proof, err)
	}
}

type replayedObservation struct {
	ID     string
	Digest [32]byte
	Source telemetry.Observation
}

// Root provisions the test files and TLS receiver. The real source command,
// its private WAL, and all reads of the independently owned inputs run here.
func TestMain(m *testing.M) {
	action := os.Getenv("VETOMESH_TEST_PROJECTED_SOURCE_ACTION")
	if action == "" {
		os.Exit(m.Run())
	}
	if os.Geteuid() != projectedSourceUID {
		fmt.Fprintln(os.Stderr, "expected separate source UID")
		os.Exit(1)
	}
	if err := projectedSourceChild(action, os.Getenv("VETOMESH_TEST_SOURCE_CONFIG")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func projectedSourceChild(action, path string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, err := nodesource.ReadConfig(path)
	if err != nil {
		return err
	}
	switch action {
	case "spool-init":
		return telemetry.InitializeSpool(cfg.SpoolDir, cfg.Spool)
	case "replay":
		w, err := telemetry.OpenSpool(cfg.SpoolDir, cfg.Spool)
		if err != nil {
			return err
		}
		defer w.Close()
		e, err := w.Replay(1)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(replayedObservation{e.ID(), e.Digest(), e.Source()})
	case "reserve":
		e, err := nodesource.InstalledEvidence(cfg)
		if err != nil {
			return err
		}
		verify := e.VerifyCurrent
		e.VerifyCurrent = func(ctx context.Context) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			err := verify(ctx)
			if err == nil {
				cancel()
			}
			return err
		}
		s, err := nodesource.Open(cfg, e)
		if err != nil {
			return err
		}
		defer s.Close()
		for i := 0; i < 2; i++ {
			r, err := s.Step(ctx)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			if err != nil {
				return err
			}
			if !r.Progress || r.Position != 0 {
				break
			}
		}
		return errors.New("fixture failed to interrupt the reserved event")
	case "run", "run-append-evidence":
		args := []string{"run", "--config", path}
		if action == "run-append-evidence" {
			args = append(args, "--append-evidence")
		}
		err := run(ctx, args, stopAfterWrite{os.Stdout, cancel}, nodesource.InstalledEvidence)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	default:
		return run(ctx, []string{action, "--config", path}, os.Stdout, nodesource.InstalledEvidence)
	}
}

func shareProjectedFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Chown(path, 0, projectedSourceUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
}

type stopAfterWrite struct {
	io.Writer
	stop func()
}

func (w stopAfterWrite) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.stop()
	return n, err
}

func writeProjectedCommandCapture(t *testing.T, cfg nodesource.Config, observed time.Time, raw string, start int64) int64 {
	t.Helper()
	var stat unix.Statx_t
	const flags = unix.STATX_BTIME | unix.STATX_INO
	if err := unix.Statx(unix.AT_FDCWD, cfg.ExportPath, unix.AT_SYMLINK_NOFOLLOW, flags, &stat); err != nil || stat.Mask&flags != flags {
		t.Fatalf("temporary export filesystem must provide statx inode and birth time: %v", err)
	}
	sample := func(at time.Time) map[string]int64 {
		return map[string]int64{"startNs": at.UnixNano(), "finishNs": at.UnixNano(), "criStartMs": at.UnixMilli(), "criFinishMs": at.UnixMilli()}
	}
	end := start + int64(len(raw)+1)
	writeProjectedCommandJSON(t, cfg.MarkerCapture, map[string]any{
		"before": sample(observed.Add(-40 * time.Millisecond)), "after": sample(observed.Add(40 * time.Millisecond)),
		"execStartNs": observed.Add(-20 * time.Millisecond).UnixNano(), "execFinishNs": observed.Add(20 * time.Millisecond).UnixNano(),
		"eventUTC": observed.Format(time.RFC3339Nano), "acquiredNs": observed.Add(80 * time.Millisecond).UnixNano(),
		"identitiesMatched": true, "execExit": 0,
		"source": map[string]any{
			"marker": projectedMarker, "nodeUID": cfg.Enrollment.NodeUID, "bootID": cfg.Enrollment.BootID,
			"podUID": projectedPodUID, "containerID": "containerd://" + projectedContainer,
			"device": unix.Mkdev(stat.Dev_major, stat.Dev_minor), "inode": stat.Ino, "birthSecond": stat.Btime.Sec, "birthNano": stat.Btime.Nsec,
			"start": start, "end": end, "nativeSHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(raw))),
		},
	})
	return end
}

func writeProjectedCommandJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	shareProjectedFile(t, path)
}

func projectedCommandCollector(t *testing.T, cfg *nodesource.Config, dir string, online *atomic.Bool) (*httptest.Server, *collector.Store) {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id := cfg.Spool.DestinationID
	if err := collector.Initialize(dir, id); err != nil {
		t.Fatal(err)
	}
	ledger, err := collector.Open(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	sink, err := telemetry.NewCollector(ledger, cfg.Spool.Boundary, id)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := collector.NewReceiver(sink, []collector.Enrollment{{
		LeafSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Stream: cfg.Spool.Stream,
	}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		receiver.ServeHTTP(w, r)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	pemFile := func(name, kind string, raw []byte) string {
		path := filepath.Join(filepath.Dir(dir), name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}), 0600); err != nil {
			t.Fatal(err)
		}
		shareProjectedFile(t, path)
		return path
	}
	cfg.Destination = telemetry.CollectorDestination{
		ID: id, Origin: server.URL, Boundary: cfg.Spool.Boundary, Stream: cfg.Spool.Stream,
		CAFile:   pemFile("server.pem", "CERTIFICATE", server.Certificate().Raw),
		CertFile: pemFile("client.pem", "CERTIFICATE", raw), KeyFile: pemFile("client.key", "PRIVATE KEY", private),
	}
	return server, ledger
}

func startProjectedCommandPeer(t *testing.T, ctx context.Context, dir, executable string) (string, func()) {
	t.Helper()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(dir, "cri")
	if err := os.Mkdir(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(socketDir, 0, projectedFixtureUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketDir, 0770); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(socketDir, "read.sock")
	peerCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(peerCtx, executable, "-test.run=^TestProjectedCommandCRIFixturePeer$")
	cmd.Env = []string{projectedSocketEnv + "=" + socket}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: projectedFixtureUID, Gid: projectedFixtureUID}}
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("scoped CRI fixture did not start: %q %v", line, err)
	}
	// The separate peer can bind its socket during setup. Only root can replace
	// its directory entry while the source is running.
	if err := os.Chown(socket, projectedFixtureUID, projectedSourceUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(socketDir, 0, projectedSourceUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketDir, 0750); err != nil {
		t.Fatal(err)
	}
	return socket, stop
}

func TestProjectedCommandCRIFixturePeer(t *testing.T) {
	socket := os.Getenv(projectedSocketEnv)
	if socket == "" {
		t.Skip("subprocess fixture")
	}
	if os.Geteuid() != projectedFixtureUID {
		t.Fatal("CRI fixture must run as its dedicated unprivileged UID")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(server, projectedCommandCRI{})
	fmt.Fprintln(os.Stdout, "ready")
	if err := server.Serve(listener); err != nil {
		t.Fatal(err)
	}
}

type projectedCommandCRI struct {
	cri.UnimplementedRuntimeServiceServer
}

func (projectedCommandCRI) Version(_ context.Context, req *cri.VersionRequest) (*cri.VersionResponse, error) {
	if req.GetVersion() != "v1" {
		return nil, errors.New("expected CRI v1")
	}
	return &cri.VersionResponse{RuntimeName: "containerd", RuntimeVersion: projectedRuntime, RuntimeApiVersion: "v1"}, nil
}

func (projectedCommandCRI) ListContainers(_ context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	filter := req.GetFilter()
	if filter.GetId() != "" || filter.GetPodSandboxId() != "" || filter.GetState() == nil ||
		filter.GetState().GetState() != cri.ContainerState_CONTAINER_RUNNING || len(filter.GetLabelSelector()) != 0 {
		return nil, errors.New("expected scoped running-container request")
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{{
		Id: projectedContainer, PodSandboxId: projectedSandbox, State: cri.ContainerState_CONTAINER_RUNNING,
		Metadata: &cri.ContainerMetadata{Name: projectedSlot, Attempt: 1},
	}}}, nil
}

func (projectedCommandCRI) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if req.GetPodSandboxId() != projectedSandbox || req.GetVerbose() {
		return nil, errors.New("unexpected Pod sandbox status scope")
	}
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{
		Id: projectedSandbox, State: cri.PodSandboxState_SANDBOX_READY, CreatedAt: 1,
		Metadata: &cri.PodSandboxMetadata{Name: projectedPod, Namespace: projectedNamespace, Uid: projectedPodUID},
	}}, nil
}

func (projectedCommandCRI) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if req.GetContainerId() != projectedContainer || req.GetVerbose() {
		return nil, errors.New("unexpected container status scope")
	}
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{
		Id: projectedContainer, State: cri.ContainerState_CONTAINER_RUNNING, CreatedAt: 2,
		Metadata: &cri.ContainerMetadata{Name: projectedSlot, Attempt: 1},
	}}, nil
}
