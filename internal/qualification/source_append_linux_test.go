package qualification

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/nodesource"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestDeliveryJoinsAppendBracketToOriginalFinalCommit(t *testing.T) {
	stream := telemetry.Stream{TenantID: "pilot", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "source", Epoch: 1}
	const destination = "final-destination"
	dir := t.TempDir()
	spoolDir, sinkDir := filepath.Join(dir, "spool"), filepath.Join(dir, "sink")
	for _, path := range []string{spoolDir, sinkDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config := telemetry.SpoolConfig{ID: "source", DestinationID: destination, Boundary: telemetry.FinalDestinationCommit,
		Stream: stream, MaxBytes: 4 << 20, MaxRecords: 2}
	if err := telemetry.InitializeSpool(spoolDir, config); err != nil {
		t.Fatal(err)
	}
	spool, err := telemetry.OpenSpool(spoolDir, config)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	native := []byte(`{"projection":"approved marker"}`)
	event, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: 1, Fact: telemetry.Matched, Native: native})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	position, err := spool.Append(event)
	end := time.Now()
	if err != nil || position != 1 {
		t.Fatalf("durable append: %d %v", position, err)
	}
	recorded := nodesource.AppendEvidence{
		Stream: stream, Sequence: 1, EventID: event.ID(), Digest: fmt.Sprintf("%x", event.Digest()),
		NativeSHA256: fmt.Sprintf("%x", sha256.Sum256(native)),
		StartedAt:    start.UTC(), CompletedAt: end.UTC(), ElapsedNS: end.Sub(start).Nanoseconds(),
	}
	if err := collector.Initialize(sinkDir, destination); err != nil {
		t.Fatal(err)
	}
	sinkStore, err := collector.Open(sinkDir, destination)
	if err != nil {
		t.Fatal(err)
	}
	delivered, err := spool.Replay(position)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sinkStore.Commit(t.Context(), delivered); err != nil {
		t.Fatal(err)
	}
	if err := sinkStore.Close(); err != nil {
		t.Fatal(err)
	}
	sinkStore, err = collector.Open(sinkDir, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer sinkStore.Close()
	stored, commit, err := sinkStore.Read(recorded.EventID)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	receipt := telemetry.DeliveryReceipt{
		EventID: commit.EventID, Fact: telemetry.ReceivedDurably, Digest: fmt.Sprintf("%x", commit.Digest),
		NativeSHA256: fmt.Sprintf("%x", sha256.Sum256(stored.Source().Native)),
		Boundary:     commit.Boundary, BoundaryID: commit.BoundaryID, AckID: commit.AckID, CommittedAt: commit.CommittedAt,
	}
	uncertainty := max(time.Duration(recorded.ElapsedNS), recorded.CompletedAt.Sub(recorded.StartedAt)) + time.Millisecond
	readbackDeadline := observed.Add(time.Minute)
	plan := operationPlan{
		ClockUncertaintyNS: uncertainty.Nanoseconds(), WindowStart: start.UTC().Add(-time.Minute), WindowEnd: readbackDeadline.Add(time.Minute),
		Delivery: deliveryPlan{Stream: stream, FirstSequence: 1, Count: 1, DestinationID: destination, HealthyStart: start.UTC().Add(-time.Second),
			HealthyEnd: observed.Add(time.Second), DrainEnd: observed.Add(31 * time.Second)},
	}
	scope := traceScope{Version: Version, ProfileDigest: digest([]byte("profile")), PlanDigest: objectDigest(plan),
		Phase: Implementation, EnvironmentID: "source-append", ClockID: "fixture-clock"}
	signer := testfixture.NewKey(t)
	key := credential{key: signer.Public().(ed25519.PublicKey)}
	confirm := postDurableConfirmation{ObservedAt: observed, ReportDigest: digest([]byte("independent reopened read"))}
	drain := sinkObservation{Readback: &sinkReadback{HealthyFrom: plan.WindowStart, HealthyThrough: readbackDeadline,
		HealthReportDigest: digest([]byte("fixture health")), ReconciledAt: readbackDeadline}}
	header := mustOperationJSON(t, scope)
	trace := func(body []byte) []byte {
		return append(append(append([]byte(nil), header...), '\n'), body...)
	}
	// The production projection retains the measured post-sync instant and
	// includes the entire bracket in the verifier's uncertainty budget.
	appendRow := appendObservation{recorded.Sequence, recorded.EventID, recorded.Digest, recorded.NativeSHA256, recorded.CompletedAt}
	b := DeliveryEvidence{Appends: trace(operationLines(t, []appendObservation{appendRow}))}
	verify := func(rows []sinkObservation, appends []byte) (deliverySummary, Status, error) {
		b.Appends = appends
		b.Sink = trace(operationLines(t, rows))
		b.SinkSignature = ed25519.Sign(signer, pae(operationsSinkMedia, b.Sink))
		return measureDelivery(plan, scope, key, b)
	}
	found := sinkObservation{Sequence: 1, Outcome: "FOUND", Receipt: &receipt, Confirmation: &confirm}
	if got, status, err := verify([]sinkObservation{found, drain}, b.Appends); err != nil ||
		status != Blocked || got.Appended != 1 || got.Verified != 1 || got.Within30 != 1 {
		t.Fatalf("one measured append and independent commit did not join: %+v %s %v", got, status, err)
	}
	confirm.ObservedAt = recorded.CompletedAt.Add(30 * time.Second)
	if got, status, err := verify([]sinkObservation{found, drain}, b.Appends); err != nil ||
		status != Fail || got.Verified != 1 || got.Within30 != 0 || got.Late != 1 {
		t.Fatalf("append uncertainty was lost at the deadline: %+v %s %v", got, status, err)
	}
	if got, status, err := verify([]sinkObservation{drain}, trace(nil)); err != nil ||
		status != Blocked || got.Expected != 1 || got.Appended != 0 || got.Unobserved != 1 {
		t.Fatalf("omitted append left the enrolled population: %+v %s %v", got, status, err)
	}
}
