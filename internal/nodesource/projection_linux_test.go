package nodesource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestProjectedMarkerCollectorReceivesOnlyApprovedBytes(t *testing.T) {
	cfg, evidence := projectionFixture(t)
	var unavailable atomic.Bool
	var loseReceipt atomic.Bool
	unavailable.Store(true)
	ledger := fixtureCollector(t, &cfg, func(receiver http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if loseReceipt.Load() {
				receiver.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			receiver.ServeHTTP(w, r)
		})
	})
	if err := initializeProjectedFixture(cfg); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Add(-time.Second)
	line, want := projectedFixtureLine(cfg, observed)
	unrelated := strings.Replace(line, cfg.ProjectedMarker.Marker, "vetomesh-eeeeeeeeeeeeeeeeeeeeeeee", 1)
	appendFixture(t, cfg.ExportPath, unrelated+line)

	s := openProjectedFixture(t, cfg, evidence)
	t.Cleanup(func() { _ = s.Close() })
	s.EnableAppendEvidence()
	if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 || r.AppendEvidence != nil {
		t.Fatalf("wrong nonce was not excluded: %+v %v", r, err)
	}
	if r, err := s.Step(t.Context()); err != nil || r.Progress || r.Position != 0 || r.AppendEvidence != nil {
		t.Fatalf("marker advanced without capture: %+v %v", r, err)
	}
	writeProjectedCapture(t, cfg, observed, line, int64(len(unrelated)))
	before := time.Now().UTC()
	result, err := s.Step(t.Context())
	after := time.Now().UTC()
	if err != nil || result.Position != 1 || result.AppendEvidence == nil {
		t.Fatalf("labeled marker did not report a measured WAL commit: %+v %v", result, err)
	}
	appendEvidence := *result.AppendEvidence
	if appendEvidence.Stream != cfg.Spool.Stream || appendEvidence.Sequence != 1 ||
		appendEvidence.StartedAt.Before(before) || appendEvidence.CompletedAt.Before(appendEvidence.StartedAt) ||
		appendEvidence.CompletedAt.After(after) || appendEvidence.ElapsedNS <= 0 ||
		appendEvidence.NativeSHA256 != fmt.Sprintf("%x", sha256.Sum256(want)) {
		t.Fatalf("append evidence did not bind the measured accepted projection: %+v", appendEvidence)
	}
	if err := s.Drain(t.Context()); err == nil {
		t.Fatal("collector was unavailable but delivery succeeded")
	}
	status, err := s.Status()
	if err != nil || status.Offset != int64(len(unrelated)+len(line)) ||
		status.Spool.Tail != 1 || status.Spool.Acknowledged != 0 || status.Statistics.Excluded != 1 {
		t.Fatalf("incorrect source or receipt boundary: %+v %v", status, err)
	}
	local, err := s.spool.Replay(1)
	if err != nil || local.Source().Fact != telemetry.Matched || !bytes.Equal(local.Source().Native, want) {
		t.Fatalf("WAL differs from approved observation: %+v %v", local.Source(), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	drain, err := OpenDrain(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer drain.Close()
	unavailable.Store(false)
	loseReceipt.Store(true)
	if err := drain.Drain(t.Context()); err == nil {
		t.Fatal("delivery succeeded despite losing the receipt")
	}
	_, committed, err := ledger.Read(local.ID())
	status, statusErr := drain.Status()
	if err != nil || statusErr != nil || committed.Digest != local.Digest() || status.Spool.Acknowledged != 0 {
		t.Fatalf("lost response conflated local acknowledgment and remote commit: %+v %+v %v %v", status, committed, statusErr, err)
	}
	loseReceipt.Store(false)
	if err := drain.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	remote, proof, err := ledger.Read(local.ID())
	if err != nil || proof.Boundary != telemetry.FinalDestinationCommit ||
		proof.BoundaryID != cfg.Destination.ID || proof.Digest != local.Digest() || proof != committed ||
		!bytes.Equal(remote.Source().Native, want) {
		t.Fatalf("named collector missed exact projected bytes: %+v %v", proof, err)
	}
	if appendEvidence.EventID != remote.ID() || appendEvidence.Digest != fmt.Sprintf("%x", proof.Digest) {
		t.Fatalf("independent final commit cannot be joined to the original append: %+v %+v", appendEvidence, proof)
	}
}

func TestProjectedMarkerExcludesMalformedOrUnapprovedInput(t *testing.T) {
	cfg, evidence := projectionFixture(t)
	if err := initializeProjectedFixture(cfg); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Add(-time.Second)
	line, _ := projectedFixtureLine(cfg, observed)
	labels := `{"topology.kubernetes.io/zone":"private-zone","present":""}`
	withLabels := func(value string) string { return strings.Replace(line, labels, value, 1) }
	unknown := func(key string) string { return strings.Replace(line, key, `"extra":"private",`+key, 1) }
	invalid := []string{
		withLabels("null"),
		withLabels("[]"),
		withLabels(`{"label":null}`),
		withLabels(`{"label":5}`),
		withLabels(`{"label":[]}`),
		withLabels(`{"label":{"nested":"private"}}`),
		withLabels(`{"label":"private","\u006cabel":"duplicate"}`),
		withLabels(`{"label":"` + strings.Repeat("x", 64) + `"}`),
		withLabels(`{"` + strings.Repeat("x", 318) + `":"private"}`),
		strings.Replace(line, "private-zone", "\xff", 1),
		strings.Replace(line, `"node_labels":`, `"node_labels":{},"\u006eode_labels":`, 1),
		unknown(`"process_exec":`), unknown(`"process":`), unknown(`"binary":`),
		unknown(`"namespace":`), unknown(`"id":`),
		strings.Replace(line, `"binary":`, `"\u0062inary":"/bin/echo","binary":`, 1),
		strings.Replace(line, `"arguments":`, `"action":"unexpected","arguments":`, 1),
		strings.Replace(line, `"container":`, `"container":null,"other_container":`, 1),
		strings.Replace(line, fmt.Sprintf("%q", observed.Format(time.RFC3339Nano)), "null", 1),
		strings.Replace(line, cfg.ProjectedMarker.Node, "another-node.example", 1),
		strings.Replace(line, cfg.ProjectedMarker.Pod, "replacement-pod", 1),
		strings.Replace(line, cfg.Enrollment.PodUID, "11111111-2222-4333-8444-555555555999", 1),
		strings.Replace(line, cfg.Enrollment.ContainerID, "containerd://"+strings.Repeat("a", 16), 1),
	}
	for _, ignored := range invalid {
		appendFixture(t, cfg.ExportPath, ignored)
	}
	s := openProjectedFixture(t, cfg, evidence)
	defer s.Close()
	for i := range invalid {
		if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
			t.Fatalf("invalid input %d was not excluded: %+v %v", i, r, err)
		}
	}
	oversized := strings.Repeat(" ", maxLine+1) + line
	appendFixture(t, cfg.ExportPath, oversized)
	for range 2 {
		if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
			t.Fatalf("oversized input entered the WAL: %+v %v", r, err)
		}
	}
	// Optional labels may be absent, but the full event still needs its LF.
	line = strings.Replace(line, `"node_labels":`+labels+",", "", 1)
	appendFixture(t, cfg.ExportPath, strings.TrimSuffix(line, "\n"))
	start := int64(len(strings.Join(invalid, "")) + len(oversized))
	writeProjectedCapture(t, cfg, observed, line, start)
	if r, err := s.Step(t.Context()); err != nil || r.Progress || r.Position != 0 {
		t.Fatalf("truncated line advanced: %+v %v", r, err)
	}
	appendFixture(t, cfg.ExportPath, "\n")
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("complete marker without labels did not commit: %+v %v", r, err)
	}
	status, err := s.Status()
	if err != nil || status.Statistics.Excluded != uint64(len(invalid)) ||
		status.Statistics.Oversized != 1 || status.Offset != start+int64(len(line)) {
		t.Fatalf("incorrect source exclusions: %+v %v", status, err)
	}
}

func TestProjectedMarkerRestartsAcrossWALBoundary(t *testing.T) {
	for _, name := range []string{"before-append", "after-append-without-source", "changed-raw-label",
		"changed-capture", "changed-capture-timing", "missing-capture", "rotated-export",
		"changed-first-byte-at-limit", "mixed-origin-reads"} {
		t.Run(name, func(t *testing.T) {
			cfg, evidence := projectionFixture(t)
			if err := initializeProjectedFixture(cfg); err != nil {
				t.Fatal(err)
			}
			observed := time.Now().UTC().Add(-time.Second)
			line, native := projectedFixtureLine(cfg, observed)
			if name == "changed-first-byte-at-limit" {
				line = strings.Repeat(" ", maxLine+1-len(line)) + line
			}
			appendFixture(t, cfg.ExportPath, line)
			writeProjectedCapture(t, cfg, observed, line, 0)
			interrupt, cancel := context.WithCancel(t.Context())
			s := openProjectedFixture(t, cfg, Evidence{VerifyCurrent: func(context.Context) error {
				cancel()
				return nil
			}})
			s.EnableAppendEvidence()
			if r, err := s.Step(interrupt); !errors.Is(err, context.Canceled) || r.Position != 0 || r.AppendEvidence != nil {
				t.Fatalf("failed to interrupt before append: %+v %v", r, err)
			}
			status, err := s.Status()
			if err != nil || !status.Pending || status.Offset != 0 || status.Spool.Tail != 0 {
				t.Fatalf("reservation crossed the WAL boundary: %+v %v", status, err)
			}
			cursor, err := os.ReadFile(filepath.Join(cfg.CursorDir, cursorFile))
			if err != nil || bytes.Contains(cursor, []byte("private-zone")) {
				t.Fatalf("cursor retained a private label: %v", err)
			}
			want, err := telemetry.BuildEnvelope(telemetry.Observation{
				Stream: cfg.Spool.Stream, Sequence: 1, Fact: telemetry.Matched, Native: native,
			})
			if err != nil {
				t.Fatal(err)
			}
			if name == "after-append-without-source" {
				// Model a crash after the WAL fsync and before cursor publication.
				if pos, err := s.spool.Append(want); err != nil || pos != 1 {
					t.Fatalf("failed to simulate WAL commit: %d %v", pos, err)
				}
				if err := errors.Join(os.Remove(cfg.ExportPath), os.Remove(cfg.MarkerCapture)); err != nil {
					t.Fatal(err)
				}
			}
			if name == "mixed-origin-reads" {
				// Model a rewrite between the initial record and anchor reads.
				changed := strings.Replace(line, "private-zone", "another-zone", 1)
				putProjectionExport(t, cfg, changed)
				writeProjectedCapture(t, cfg, observed, changed, 0)
				state := s.state
				pending := *state.Pending
				state.Pending = &pending
				pending.Next.Anchor = sha256.Sum256([]byte(changed))
				if err := s.save(state); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "changed-raw-label":
				putProjectionExport(t, cfg, strings.Replace(line, "private-zone", "another-zone", 1))
			case "changed-capture":
				writeProjectedCapture(t, cfg, observed, strings.Replace(line, "private-zone", "another-zone", 1), 0)
			case "changed-capture-timing":
				var report map[string]json.RawMessage
				body, err := os.ReadFile(cfg.MarkerCapture)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(body, &report); err != nil {
					t.Fatal(err)
				}
				report["acquiredNs"] = json.RawMessage(fmt.Sprint(observed.Add(90 * time.Millisecond).UnixNano()))
				body, err = json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.MarkerCapture, body, 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-capture":
				if err := os.Remove(cfg.MarkerCapture); err != nil {
					t.Fatal(err)
				}
			case "rotated-export":
				if err := os.Rename(cfg.ExportPath, cfg.ExportPath+".old"); err != nil {
					t.Fatal(err)
				}
				putProjectionExport(t, cfg, line)
			case "changed-first-byte-at-limit":
				changed := "\t" + line[1:]
				putProjectionExport(t, cfg, changed)
				writeProjectedCapture(t, cfg, observed, changed, 0)
			}
			s = openProjectedFixture(t, cfg, evidence)
			defer s.Close()
			s.EnableAppendEvidence()
			r, err := s.Step(t.Context())
			status, statusErr := s.Status()
			if statusErr != nil {
				t.Fatal(statusErr)
			}
			if name == "before-append" || name == "after-append-without-source" {
				got, replayErr := s.spool.Replay(1)
				if err != nil || r.Position != 1 || status.Pending || status.Offset != int64(len(line)) ||
					status.Spool.Tail != 1 || replayErr != nil || got.ID() != want.ID() || got.Digest() != want.Digest() {
					t.Fatalf("restart lost or changed the reserved event: %+v %+v %v %v", r, status, err, replayErr)
				}
				if (r.AppendEvidence != nil) != (name == "before-append") {
					t.Fatalf("restart misstated which append it actually measured: %+v", r)
				}
			} else if !errors.Is(err, errOrigin) || r.Progress || r.AppendEvidence != nil || !status.Pending || status.Offset != 0 || status.Spool.Tail != 0 {
				t.Fatalf("invalid source admitted after restart: %+v %+v %v", r, status, err)
			}
		})
	}
}

func TestProjectedMarkerChecksOriginBeforeFirstReservation(t *testing.T) {
	cfg, evidence := projectionFixture(t)
	if err := initializeProjectedFixture(cfg); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Add(-time.Second)
	line, _ := projectedFixtureLine(cfg, observed)
	appendFixture(t, cfg.ExportPath, line)
	writeProjectedCapture(t, cfg, observed, line, 0)
	evidence.VerifyCurrent = func(context.Context) error { return os.Chmod(cfg.MarkerCapture, 0660) }
	s := openProjectedFixture(t, cfg, evidence)
	defer s.Close()
	result, err := s.Step(t.Context())
	st, statusErr := s.Status()
	if !errors.Is(err, errOrigin) || statusErr != nil || st.Pending || st.Spool.Tail != 0 || st.Offset != 0 || result.Progress {
		t.Fatalf("changed report produced a reservation: %+v %+v %v %v", result, st, err, statusErr)
	}
}

func TestProjectedMarkerRechecksLiveEvidenceAndOriginAfterReservation(t *testing.T) {
	for _, name := range []string{"workload-replaced", "export-changed-during-live-check"} {
		t.Run(name, func(t *testing.T) {
			cfg, evidence := projectionFixture(t)
			if err := initializeProjectedFixture(cfg); err != nil {
				t.Fatal(err)
			}
			observed := time.Now().UTC().Add(-time.Second)
			line, _ := projectedFixtureLine(cfg, observed)
			appendFixture(t, cfg.ExportPath, line)
			writeProjectedCapture(t, cfg, observed, line, 0)

			var s *Source
			var sampled bool
			want := errEvidence
			if name == "export-changed-during-live-check" {
				want = errOrigin
			}
			evidence.VerifyCurrent = func(context.Context) error {
				if !sampled {
					sampled = true
					return nil
				}
				status, err := s.Status()
				if err != nil || !status.Pending || status.Offset != 0 || status.Spool.Tail != 0 {
					t.Fatalf("final live check ran without a pending reservation: %+v %v", status, err)
				}
				if name == "workload-replaced" {
					return errors.New("fixture workload replaced")
				}
				putProjectionExport(t, cfg, strings.Replace(line, "private-zone", "another-zone", 1))
				return nil
			}
			s = openProjectedFixture(t, cfg, evidence)
			defer s.Close()
			result, err := s.Step(t.Context())
			if !errors.Is(err, want) || result.Progress || result.Position != 0 {
				t.Fatalf("changed evidence let the reservation advance: %+v %v", result, err)
			}
			status, err := s.Status()
			if err != nil || !status.Pending || status.Offset != 0 || status.Spool.Tail != 0 {
				t.Fatalf("changed evidence crossed the WAL boundary: %+v %v", status, err)
			}
		})
	}
}

func TestProjectedMarkerRejectsRootCRIEndpoint(t *testing.T) {
	cfg, _ := projectionFixture(t)
	rootUID := uint32(0)
	cfg.ProjectedMarker.CRIPeerUID = &rootUID
	if err := initializeProjectedFixture(cfg); !errors.Is(err, errEvidence) {
		t.Fatalf("initialization accepted a root CRI peer: %v", err)
	}
	if _, err := InstalledEvidence(cfg); !errors.Is(err, errEvidence) {
		t.Fatalf("installed proof accepted a root CRI peer: %v", err)
	}
}

func TestProjectedMarkerEnrollmentKeepsSourceAndDestinationPinned(t *testing.T) {
	cfg, evidence := projectionFixture(t)
	cfg.Destination.Origin = "https://first.example"
	if err := initializeProjectedFixture(cfg); err != nil {
		t.Fatal(err)
	}
	invalid := map[string]func(*Config){
		"missing-projection": func(c *Config) { c.ProjectedMarker = nil },
		"legacy-profile":     func(c *Config) { c.RedactionProfile = MarkerRedactionProfile },
		"legacy-k3s-pin":     func(c *Config) { c.K3sSHA256 = strings.Repeat("a", 64) },
		"missing-peer":       func(c *Config) { c.ProjectedMarker.CRIPeerUID = nil },
		"unqualified-socket": func(c *Config) { c.ProjectedMarker.CRISocket = "containerd.sock" },
		"invalid-runtime":    func(c *Config) { c.ProjectedMarker.RuntimeVersion = "containerd v2.1.4" },
		"invalid-name":       func(c *Config) { c.ProjectedMarker.Node = "Labeled_Node" },
		"non-benign-marker":  func(c *Config) { c.ProjectedMarker.Marker = "--unexpected" },
	}
	for name, change := range invalid {
		t.Run(name, func(t *testing.T) {
			changed := cfg
			pinned := *cfg.ProjectedMarker
			changed.ProjectedMarker = &pinned
			change(&changed)
			drain, err := OpenDrain(changed)
			if err == nil {
				drain.Close()
				t.Fatal("invalid configuration reopened the source")
			}
		})
	}
	missing := cfg
	missing.ProjectedMarker = nil
	if _, err := InstalledEvidence(missing); !errors.Is(err, errEvidence) {
		t.Fatalf("installed proof accepted missing independent enrollment: %v", err)
	}
	changed := cfg
	changed.Destination.Origin = "https://second.example"
	if drain, err := OpenDrain(changed); !errors.Is(err, errCursor) {
		if err == nil {
			drain.Close()
		}
		t.Fatalf("new destination reopened the source: %v", err)
	}
	rotated := cfg
	rotated.Destination.CAFile, rotated.Destination.CertFile, rotated.Destination.KeyFile = "/ca", "/cert", "/key"
	s := openProjectedFixture(t, rotated, evidence)
	defer s.Close()
	observed := time.Now().UTC().Add(-time.Second)
	line, _ := projectedFixtureLine(cfg, observed)
	appendFixture(t, cfg.ExportPath, line)
	writeProjectedCapture(t, cfg, observed, line, 0)
	cfg.ProjectedMarker.Marker = "vetomesh-eeeeeeeeeeeeeeeeeeeeeeee"
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("credential rotation or caller mutation changed enrollment: %+v %v", r, err)
	}
}

func putProjectionExport(t *testing.T, cfg Config, line string) {
	t.Helper()
	if err := os.WriteFile(cfg.ExportPath, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
}

func projectionFixture(t *testing.T) (Config, Evidence) {
	t.Helper()
	cfg, authority := sourceFixture(t, 3)
	peerUID := uint32(1000)
	cfg.PolicyUID, cfg.RedactionProfile = "", ProjectedMarkerRedactionProfile
	cfg.MarkerCapture = filepath.Join(filepath.Dir(cfg.ExportPath), "capture.json")
	cfg.ProjectedMarker = &ProjectedMarkerEnrollment{
		Node: "labeled-node.example", Namespace: "observe", Pod: "benign-marker", Slot: "target",
		Marker: "vetomesh-0123456789abcdef01234567", CRISocket: "/run/fixture/containerd.sock",
		CRIPeerUID: &peerUID, RuntimeVersion: "v2.1.4",
	}
	return cfg, authority.evidence()
}

func projectedFixtureLine(cfg Config, observed time.Time) (line string, want []byte) {
	p := cfg.ProjectedMarker
	process := fmt.Sprintf(`{"process":{"binary":"/bin/echo","arguments":%q,"pod":{"namespace":%q,"name":%q,"uid":%q,"container":{"id":%q,"name":%q}}}}`,
		p.Marker, p.Namespace, p.Pod, cfg.Enrollment.PodUID, cfg.Enrollment.ContainerID, p.Slot)
	stamp := observed.Format(time.RFC3339Nano)
	line = fmt.Sprintf(" {\"process_exec\":%s,\"time\":%q,\"node_labels\":{\"topology.kubernetes.io/zone\":\"private-zone\",\"present\":\"\"},\"node_name\":%q} \n",
		process, stamp, p.Node)
	return line, []byte(fmt.Sprintf(`{"node_name":%q,"time":%q,"process_exec":%s}`, p.Node, stamp, process))
}

func writeProjectedCapture(t *testing.T, cfg Config, observed time.Time, line string, start int64) {
	t.Helper()
	file, err := os.Open(cfg.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := exportIdentity(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(strings.TrimSuffix(line, "\n")))
	zero := 0
	capture := markerCapture{
		Before:    markerTiming(observed.Add(-40*time.Millisecond), observed.Add(-30*time.Millisecond)),
		After:     markerTiming(observed.Add(30*time.Millisecond), observed.Add(40*time.Millisecond)),
		ExecStart: observed.Add(-20 * time.Millisecond).UnixNano(), ExecEnd: observed.Add(20 * time.Millisecond).UnixNano(),
		EventUTC: observed.Format(time.RFC3339Nano), Acquired: observed.Add(80 * time.Millisecond).UnixNano(),
		IdentitiesMatched: true, Exit: &zero,
		Source: captureSource{
			Marker: cfg.ProjectedMarker.Marker, NodeUID: cfg.Enrollment.NodeUID, BootID: cfg.Enrollment.BootID,
			PodUID: cfg.Enrollment.PodUID, ContainerID: cfg.Enrollment.ContainerID, Device: id.Device, Inode: id.Inode,
			BirthSecond: id.BirthSecond, BirthNano: &id.BirthNano,
			Start: start, End: start + int64(len(line)), Digest: hex.EncodeToString(digest[:]),
		},
	}
	report, err := json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.MarkerCapture, report, 0640); err != nil {
		t.Fatal(err)
	}
	// The capture contract requires the exact mode even under a restrictive umask.
	if err := os.Chmod(cfg.MarkerCapture, 0640); err != nil {
		t.Fatal(err)
	}
}

// Projection semantics use ordinary temporary files in unprivileged unit tests.
// The installed command fixture separately exercises the real root-controlled
// acquisition as a distinct source UID.
func fixtureInput(path string) (*os.File, error) { return openTrusted(path, false) }

func initializeProjectedFixture(c Config) error {
	s, err := open(c)
	if err != nil {
		return err
	}
	defer s.Close()
	s.openInput = fixtureInput
	return s.initialize()
}

func openProjectedFixture(t *testing.T, c Config, e Evidence) *Source {
	t.Helper()
	s, err := OpenDrain(c)
	if err != nil {
		t.Fatal(err)
	}
	s.openInput, s.proof = fixtureInput, e
	return s
}
