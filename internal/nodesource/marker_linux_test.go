package nodesource

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestVM34SourcesOnlyTheIndependentlyCapturedMarker(t *testing.T) {
	cfg, authority := sourceFixture(t, 3)
	cfg.PolicyUID, cfg.RedactionProfile = "", MarkerRedactionProfile
	cfg.MarkerCapture = filepath.Join(filepath.Dir(cfg.ExportPath), "spool-capture.json")
	ledger := fixtureCollector(t, &cfg, nil)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	const marker = "vm34-0123456789abcdef01234567"
	observed := time.Now().UTC().Add(-time.Second)
	line := fmt.Sprintf(" {\"process_exec\":{\"process\":{\"binary\":\"/bin/echo\",\"arguments\":%q,\"pod\":{\"namespace\":\"vm34\",\"name\":\"vm34-observer\",\"uid\":%q,\"container\":{\"id\":%q,\"name\":\"target\"}}}},\"node_name\":\"vm34-node\",\"time\":%q} \n",
		marker, cfg.Enrollment.PodUID, cfg.Enrollment.ContainerID, observed.Format(time.RFC3339Nano))
	unrelated := strings.Replace(line, marker, "private arguments should never be sent", 1)
	unredacted := strings.Replace(line, "\"binary\":", "\"cwd\":\"/private\",\"binary\":", 1)
	otherPod := strings.Replace(line, cfg.Enrollment.PodUID, "11111111-2222-4333-8444-555555555556", 1)
	labeled := strings.Replace(line, `"node_name":`, `"node_labels":{"ordinary":"label"},"node_name":`, 1)
	appendFixture(t, cfg.ExportPath, unrelated+unredacted+otherPod+labeled+line+line)
	s := openFixture(t, cfg, authority.evidence())
	defer s.Close()
	for range 4 {
		if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != 0 {
			t.Fatalf("excluded input affected the spool: %+v %v", r, err)
		}
	}
	if r, err := s.Step(t.Context()); err != nil || r.Progress || r.Position != 0 {
		t.Fatalf("marker advanced before independent capture: %+v %v", r, err)
	}
	file, err := os.Open(cfg.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := exportIdentity(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.TrimSuffix(line, "\n"))
	start := int64(len(unrelated) + len(unredacted) + len(otherPod) + len(labeled))
	ref := origin(id, start, start+int64(len(line)), raw)
	zero := 0
	capture := markerCapture{
		Before:    markerTiming(observed.Add(-40*time.Millisecond), observed.Add(-30*time.Millisecond)),
		After:     markerTiming(observed.Add(30*time.Millisecond), observed.Add(40*time.Millisecond)),
		ExecStart: observed.Add(-20 * time.Millisecond).UnixNano(), ExecEnd: observed.Add(20 * time.Millisecond).UnixNano(),
		EventUTC: observed.Format(time.RFC3339Nano), Acquired: observed.Add(80 * time.Millisecond).UnixNano(),
		IdentitiesMatched: true, Exit: &zero,
		Source: captureSource{Marker: marker, NodeUID: cfg.Enrollment.NodeUID, BootID: cfg.Enrollment.BootID,
			PodUID: cfg.Enrollment.PodUID, ContainerID: cfg.Enrollment.ContainerID, Device: ref.Device, Inode: ref.Inode,
			BirthSecond: ref.BirthSecond, BirthNano: &ref.BirthNano,
			Start: ref.Start, End: ref.End, Digest: hex.EncodeToString(ref.NativeSHA256[:])},
	}
	event, match := markerMatch(raw, cfg, time.Now())
	if !match {
		t.Fatal("fixture is not an eligible marker")
	}
	recycled := ref
	recycled.BirthNano = (recycled.BirthNano + 1) % 1_000_000_000
	if recycled.BirthNano == 0 {
		recycled.BirthSecond++
	}
	if capture.matches(cfg, recycled, event, time.Now()) {
		t.Fatal("a replacement file with recycled device and inode reused the original capture")
	}
	report, err := json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.MarkerCapture, report, 0600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []telemetry.WALPosition{1, 0} {
		if r, err := s.Step(t.Context()); err != nil || !r.Progress || r.Position != want {
			t.Fatalf("incorrect exact-range capture decision: %+v %v", r, err)
		}
	}
	if err := s.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	e, err := s.spool.Replay(1)
	if err != nil || e.Source().Fact != telemetry.Matched || !bytes.Equal(e.Source().Native, raw) {
		t.Fatalf("authorized marker changed: %+v %v", e.Source(), err)
	}
	remote, proof, err := ledger.Read(e.ID())
	if err != nil || proof.Boundary != telemetry.FinalDestinationCommit || remote.Digest() != e.Digest() {
		t.Fatalf("named collector missed exact process observation: %+v %v", proof, err)
	}
	status, err := s.Status()
	if err != nil || status.Statistics.Excluded != 5 || status.Spool.Tail != 1 || status.Spool.Retired != 0 {
		t.Fatalf("incorrect marker exclusions or retention: %+v %v", status, err)
	}
}

func markerTiming(start, end time.Time) timing {
	return timing{Start: start.UnixNano(), End: end.UnixNano(), CRIStart: start.UnixMilli(), CRIEnd: end.UnixMilli()}
}
