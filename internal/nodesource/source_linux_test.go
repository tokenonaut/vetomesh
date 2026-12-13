package nodesource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func sourceFixture(t *testing.T, maxRecords int) (Config, *fixtureAuthority) {
	t.Helper()
	root := t.TempDir()
	cfg := Config{
		Enrollment: tetragon.Enrollment{
			Owner: strings.Repeat("a", 32), NodeUID: "11111111-2222-4333-8444-555555555551",
			BootID: "11111111-2222-4333-8444-555555555552", PodUID: "11111111-2222-4333-8444-555555555553",
			ContainerID:   "containerd://" + strings.Repeat("a", 64),
			SensorPodName: "tetragon-fixture", SensorPodUID: "11111111-2222-4333-8444-555555555554",
			SensorContainerID: "containerd://" + strings.Repeat("b", 64), TetraSHA256: strings.Repeat("c", 64),
		},
		PolicyUID: "11111111-2222-4333-8444-555555555555", RedactionProfile: RedactionProfile,
		NotBefore: time.Now().UTC().Add(-time.Minute), ExportPath: filepath.Join(root, "events.log"),
		CursorDir: filepath.Join(root, "cursor"), SpoolDir: filepath.Join(root, "spool"),
	}
	cfg.Spool = telemetry.SpoolConfig{ID: "node-fixture", DestinationID: "collector-fixture", Boundary: telemetry.FinalDestinationCommit,
		MaxRecords: maxRecords, MaxBytes: 4 << 20,
		Stream: telemetry.Stream{TenantID: "fixture-tenant", ClusterUID: "fixture-cluster", NodeUID: cfg.Enrollment.NodeUID,
			BootID: cfg.Enrollment.BootID, AgentInstanceID: "fixture-agent", Epoch: 1}}
	cfg.Destination = telemetry.CollectorDestination{ID: cfg.Spool.DestinationID, Stream: cfg.Spool.Stream, Boundary: cfg.Spool.Boundary}
	for _, path := range []string{cfg.CursorDir, cfg.SpoolDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cfg.ExportPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.InitializeSpool(cfg.SpoolDir, cfg.Spool); err != nil {
		t.Fatal(err)
	}
	return cfg, &fixtureAuthority{records: make(map[RecordOrigin]PolicyWitness)}
}

type fixtureAuthority struct {
	mu      sync.Mutex
	records map[RecordOrigin]PolicyWitness
}

func (a *fixtureAuthority) evidence() Evidence {
	return Evidence{VerifyCurrent: func(context.Context) error { return nil }, ProveOrigin: func(_ context.Context, ref RecordOrigin) (PolicyWitness, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.records[ref], nil
	}}
}

func (a *fixtureAuthority) record(t *testing.T, cfg Config, line string, offset int64, uid string) {
	t.Helper()
	f, err := os.Open(cfg.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := exportIdentity(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	ref := origin(id, offset, offset+int64(len(line)), []byte(strings.TrimSuffix(line, "\n")))
	witness := PolicyWitness{Origin: ref, BootID: cfg.Enrollment.BootID, PolicyUID: uid, Namespace: "vm37", From: cfg.NotBefore, Through: time.Now()}
	a.mu.Lock()
	a.records[ref] = witness
	a.mu.Unlock()
}

func fixtureLine(cfg Config, observed time.Time) string {
	return fmt.Sprintf(" {\"process_tracepoint\":{\"process\":{\"pod\":{\"namespace\":\"vm37\",\"name\":\"vm37-observer\",\"uid\":%q,\"container\":{\"id\":%q,\"name\":\"target\"}}},\"subsys\":\"syscalls\",\"event\":\"sys_enter_getpid\",\"policy_name\":%q,\"action\":\"KPROBE_ACTION_POST\"},\"node_name\":\"vm37-node\",\"time\":%q} \n",
		cfg.Enrollment.PodUID, cfg.Enrollment.ContainerID, cfg.Enrollment.PolicyName(), observed.UTC().Format(time.RFC3339Nano))
}

func appendFixture(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(line)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestSourcePreservesOnlyAuthorizedNativeOutput(t *testing.T) {
	cfg, verify := sourceFixture(t, 10)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	valid := fixtureLine(cfg, time.Now())
	appendFixture(t, cfg.ExportPath, strings.Replace(valid, "\"target\"", "\"excluded\"", 1))
	appendFixture(t, cfg.ExportPath, strings.Replace(valid, cfg.Enrollment.ContainerID, strings.Repeat("a", 15), 1))
	appendFixture(t, cfg.ExportPath, strings.Replace(valid, "\"pod\":", "\"arguments\":\"private\",\"pod\":", 1))
	appendFixture(t, cfg.ExportPath, strings.Replace(valid, "\"process_tracepoint\":", "\"process_exec\":", 1))
	appendFixture(t, cfg.ExportPath, strings.Replace(valid, "\"name\":\"target\"", "\"\\u006eame\":\"target\",\"name\":\"target\"", 1))
	appendFixture(t, cfg.ExportPath, fixtureLine(cfg, cfg.NotBefore.Add(-time.Second)))
	st, err := os.Stat(cfg.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	verify.record(t, cfg, valid, st.Size(), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, valid)
	s, err := Open(cfg, verify.evidence())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 7 {
		if _, err := s.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := s.spool.Stats()
	if err != nil || stats.Tail != 1 {
		t.Fatalf("excluded input reached the spool: %+v %v", stats, err)
	}
	e, err := s.spool.Replay(1)
	if err != nil || e.Source().Sequence != 1 || e.Source().Stream != cfg.Spool.Stream ||
		e.Source().Fact != telemetry.Matched || e.Source().Process != (telemetry.Process{}) ||
		!bytes.Equal(e.Source().Native, []byte(strings.TrimSuffix(valid, "\n"))) {
		t.Fatalf("authorized source output changed: %+v %v", e.Source(), err)
	}
}

func TestSourceRestartsWithReservedPositionAtCapacity(t *testing.T) {
	cfg, verify := sourceFixture(t, 1)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	old := fixtureLine(cfg, time.Now().Add(-time.Second))
	next := fixtureLine(cfg, time.Now())
	verify.record(t, cfg, old, 0, cfg.PolicyUID)
	verify.record(t, cfg, next, int64(len(old)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, old+next)
	s := openFixture(t, cfg, verify.evidence())
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("first commit: %+v %v", r, err)
	}
	var pressure *telemetry.WALPressure
	if r, err := s.Step(t.Context()); !errors.As(err, &pressure) || r.Position != 0 || pressure.Gap.Sequence != 2 {
		t.Fatalf("missing pressure for the next exact position: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || !status.Pending || status.Offset != int64(len(old)) || status.Spool.Tail != 1 ||
		status.Gaps.LastEpoch != 0 || status.Gaps.Evicted != 0 || len(status.Gaps.Entries) != 0 {
		t.Fatalf("source advanced before a local commit: %+v %v", status, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, verify.evidence())
	defer s.Close()
	if r, err := s.Step(t.Context()); !errors.As(err, &pressure) || r.Position != 0 || pressure.Gap.Sequence != 2 {
		t.Fatalf("restart forgot or reassigned reservation: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || status.Gaps.LastEpoch != 0 || len(status.Gaps.Entries) != 0 {
		t.Fatalf("replayed pressure became source gap evidence: %+v %v", status, err)
	}
}

func TestSourceRecoversAppendBeforeCursorCommit(t *testing.T) {
	cfg, verify := sourceFixture(t, 3)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	first := fixtureLine(cfg, time.Now().Add(-time.Second))
	second := fixtureLine(cfg, time.Now())
	verify.record(t, cfg, first, 0, cfg.PolicyUID)
	verify.record(t, cfg, second, int64(len(first)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, first+second)
	s := openFixture(t, cfg, verify.evidence())
	f, err := os.Open(cfg.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.anchor(f, int64(len(first)))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	interrupted := s.state
	interrupted.Pending = &intent{Next: position{int64(len(first)), a}, Native: []byte(strings.TrimSuffix(first, "\n"))}
	if err := s.save(interrupted); err != nil {
		t.Fatal(err)
	}
	e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: cfg.Spool.Stream, Sequence: 1, Fact: telemetry.Matched, Native: interrupted.Pending.Native})
	if err != nil {
		t.Fatal(err)
	}
	if pos, err := s.spool.Append(e); err != nil || pos != 1 {
		t.Fatalf("fixture did not reach the ambiguous boundary: %v %v", pos, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, verify.evidence())
	defer s.Close()
	for _, pos := range []telemetry.WALPosition{1, 2} {
		if r, err := s.Step(t.Context()); err != nil || r.Position != pos {
			t.Fatalf("unexpected resumed position: %+v %v", r, err)
		}
	}
	got, err := s.spool.Replay(1)
	if err != nil || got.Digest() != e.Digest() {
		t.Fatalf("recovered event changed: %v %v", got.ID(), err)
	}
}

func TestSourceClassifiesTruncationAndResumesFromReplacement(t *testing.T) {
	cfg, verify := sourceFixture(t, 3)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	line := fixtureLine(cfg, time.Now())
	verify.record(t, cfg, line, 0, cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, line)
	s := openFixture(t, cfg, verify.evidence())
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("initial append: %+v %v", r, err)
	}
	if err := os.Truncate(cfg.ExportPath, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, err := s.Status()
	if err != nil || len(status.Gaps.Entries) != 1 {
		t.Fatalf("truncation was not recorded: %+v %v", status, err)
	}
	truncation := status.Gaps.Entries[0]
	if truncation.Reason != GapTruncation || truncation.Opened.Offset != int64(len(line)) ||
		truncation.Opened.File.Inode == 0 || truncation.Opened.ObservedAt.IsZero() || truncation.EndReason != "" {
		t.Fatalf("wrong truncation opening: %+v", truncation)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	appendFixture(t, cfg.ExportPath, line+line)
	s = openFixture(t, cfg, verify.evidence())
	defer s.Close()
	if r, err := s.Step(t.Context()); err != nil || r.Progress || r.Position != 0 {
		t.Fatalf("in-place regrowth became new evidence: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || len(status.Gaps.Entries) != 1 || status.Gaps.Entries[0] != truncation {
		t.Fatalf("same-file regrowth closed or changed the truncation: %+v %v", status, err)
	}
	if err := os.Rename(cfg.ExportPath, cfg.ExportPath+".renamed"); err != nil {
		t.Fatal(err)
	}
	old := fixtureLine(cfg, cfg.NotBefore.Add(-time.Hour))
	replacement := fixtureLine(cfg, time.Now())
	if err := os.WriteFile(cfg.ExportPath, []byte(old+replacement), 0600); err != nil {
		t.Fatal(err)
	}
	verify.record(t, cfg, replacement, int64(len(old)), cfg.PolicyUID)
	for _, pos := range []telemetry.WALPosition{0, 0, 2} {
		if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != pos {
			t.Fatalf("unexpected rotation result: %+v %v", r, err)
		}
	}
	status, err = s.Status()
	if err != nil || status.Truncated || status.Statistics != (Statistics{Rotations: 1, Truncations: 1, Excluded: 1}) || status.Spool.Tail != 2 {
		t.Fatalf("wrong persistent gap accounting: %+v %v", status, err)
	}
	if len(status.Gaps.Entries) != 2 {
		t.Fatalf("replacement lost truncation or rotation evidence: %+v", status.Gaps)
	}
	closed, rotation := status.Gaps.Entries[0], status.Gaps.Entries[1]
	if closed.Opened != truncation.Opened || closed.EndReason != GapReplacement ||
		rotation.Epoch != 2 || rotation.Reason != GapRotation || rotation.EndReason != GapReplacement ||
		rotation.Opened.File != truncation.Opened.File || rotation.Opened.Offset != int64(len(line)) ||
		rotation.Opened.ObservedAt != rotation.Closed.ObservedAt || closed.Closed != rotation.Closed ||
		rotation.Closed.File == rotation.Opened.File || rotation.Closed.Offset != 0 {
		t.Fatalf("wrong replacement evidence: %+v %+v", closed, rotation)
	}
	if err := os.Rename(cfg.ExportPath+".renamed", cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); !errors.Is(err, errInput) || r.Position != 0 {
		t.Fatalf("an older export regained its active path: %+v %v", r, err)
	}
}

func TestSourceRequiresFreshIndependentEvidence(t *testing.T) {
	cfg, verify := sourceFixture(t, 1)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	line := fixtureLine(cfg, time.Now())
	verify.record(t, cfg, line, 0, cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, line)
	evidence := verify.evidence()
	evidence.VerifyCurrent = func(context.Context) error { return errors.New("independent CRI mismatch") }
	s := openFixture(t, cfg, evidence)
	if r, err := s.Step(t.Context()); !errors.Is(err, errEvidence) || r.Progress {
		t.Fatalf("unverified target admitted: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || status.Offset != 0 || status.Pending || status.Spool.Tail != 0 {
		t.Fatalf("unverified input affected durable state: %+v %v", status, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	changed := cfg
	changed.Enrollment.BootID = "11111111-2222-4333-8444-555555555556"
	changed.Spool.Stream.BootID, changed.Destination.Stream.BootID = changed.Enrollment.BootID, changed.Enrollment.BootID
	if s, err := Open(changed, verify.evidence()); err == nil {
		s.Close()
		t.Fatal("old positions opened with a new boot enrollment")
	}
}

func TestSameNamedRecordsNeedContemporaneousPolicyOrigin(t *testing.T) {
	cfg, authority := sourceFixture(t, 3)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	old := fixtureLine(cfg, time.Now().Add(-time.Second))
	appendFixture(t, cfg.ExportPath, old)
	const priorUID = "11111111-2222-4333-8444-555555555556"
	authority.record(t, cfg, old, 0, priorUID)
	evidence := authority.evidence()
	s, err := Open(cfg, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); err != nil || r.Position != 0 {
		t.Fatalf("current inspection authorized buffered input: %+v %v", r, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cfg.ExportPath, cfg.ExportPath+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ExportPath, []byte(old+old), 0600); err != nil {
		t.Fatal(err)
	}
	authority.record(t, cfg, old, 0, priorUID)
	s, err = Open(cfg, evidence)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 3 {
		if r, err := s.Step(t.Context()); err != nil || r.Position != 0 {
			t.Fatalf("rotation promoted unproven input: %+v %v", r, err)
		}
	}
	status, err := s.Status()
	if err != nil || status.Statistics.UnprovenPolicy != 3 || status.Spool.Tail != 0 {
		t.Fatalf("wrong unproven-origin accounting: %+v %v", status, err)
	}
}

func openFixture(t *testing.T, cfg Config, verify Evidence) *Source {
	t.Helper()
	s, err := Open(cfg, verify)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSourceRecordsOneGapPerMissingExportInterval(t *testing.T) {
	cfg, authority := sourceFixture(t, 3)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	first := fixtureLine(cfg, time.Now().Add(-time.Second))
	authority.record(t, cfg, first, 0, cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, first)
	s := openFixture(t, cfg, authority.evidence())
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("first event was not committed: %+v %v", r, err)
	}
	parked := cfg.ExportPath + ".parked"
	if err := os.Rename(cfg.ExportPath, parked); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
		t.Fatalf("first missing interval was not recorded: %+v %v", r, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, authority.evidence())
	defer s.Close()
	if status, err := s.Status(); err != nil || !status.ExportMissing || status.Statistics.MissingExports != 1 ||
		status.Offset != int64(len(first)) {
		t.Fatalf("reopened status lost the missing interval: %+v %v", status, err)
	}
	status, err := s.Status()
	if err != nil || status.Stream != cfg.Spool.Stream || status.Gaps.LastEpoch != 1 || status.Gaps.Evicted != 0 ||
		len(status.Gaps.Entries) != 1 {
		t.Fatalf("reopened status lost the enrolled gap: %+v %v", status, err)
	}
	open := status.Gaps.Entries[0]
	if open.Epoch != 1 || open.Reason != GapMissingExport || open.Opened.Offset != int64(len(first)) ||
		open.Opened.File.Inode == 0 || open.Opened.ObservedAt.IsZero() || open.EndReason != "" {
		t.Fatalf("wrong opening evidence: %+v", open)
	}
	if r, err := s.Step(t.Context()); err != nil || r.Progress || r.Position != 0 {
		t.Fatalf("reopened missing interval was counted again: %+v %v", r, err)
	}
	if err := os.Rename(parked, cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
		t.Fatalf("same-inode restoration was not recorded: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || status.ExportMissing || status.Statistics.MissingExports != 1 ||
		status.Statistics.Rotations != 0 || status.Offset != int64(len(first)) {
		t.Fatalf("restored file changed the cursor or lost its gap history: %+v %v", status, err)
	}
	status, err = s.Status()
	if err != nil || len(status.Gaps.Entries) != 1 {
		t.Fatalf("recovery lost the missing interval: %+v %v", status, err)
	}
	closed := status.Gaps.Entries[0]
	if closed.Opened != open.Opened || closed.Epoch != open.Epoch || closed.EndReason != GapExportPresent ||
		closed.Closed.Offset != open.Opened.Offset || closed.Closed.File != open.Opened.File ||
		closed.Closed.ObservedAt.Before(open.Opened.ObservedAt) {
		t.Fatalf("wrong recovery evidence: %+v", closed)
	}
	tail := fixtureLine(cfg, time.Now())
	authority.record(t, cfg, tail, int64(len(first)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, tail)
	if r, err := s.Step(t.Context()); err != nil || r.Position != 2 {
		t.Fatalf("same-inode restoration did not resume the old offset: %+v %v", r, err)
	}
	if err := os.Rename(cfg.ExportPath, parked); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
		t.Fatalf("second missing interval was not recorded: %+v %v", r, err)
	}
	if status, err := s.Status(); err != nil || !status.ExportMissing || status.Statistics.MissingExports != 2 {
		t.Fatalf("new missing interval did not update status: %+v %v", status, err)
	}
}
