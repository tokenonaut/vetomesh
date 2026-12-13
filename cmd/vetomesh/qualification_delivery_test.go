package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/qualification"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestQualificationCLIReplaysOnlyDeliveryOriginals(t *testing.T) {
	setup := testfixture.NewAudit(t, nil)
	dir, evidence := t.TempDir(), t.TempDir()
	scope := qualification.Scope{
		Version: qualification.Version, ProfileID: "cli-delivery", Kind: qualification.OfflineFixture,
		Repository: setup.Layout.Ref.Repository, ReleaseDigest: setup.Layout.Ref.Digest,
		ScenarioID: "design-only-file-observation", VariantID: "safe-fixture",
		Revision: strings.Repeat("a", 40), FixtureDigest: testfixture.Digest([]byte("inert delivery fixture")),
		Effect: domain.Observe, AdaptationScope: domain.NodeRuntime, Build: setup.Build, Dimensions: setup.Dimensions,
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	phase, environment := qualification.Implementation, "fixture-delivery"
	pub := func(k ed25519.PrivateKey) string {
		return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-time.Hour)
	stream := telemetry.Stream{TenantID: "pilot", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "source", Epoch: 1}
	sink := testfixture.NewKey(t)
	profileDigest := testfixture.Digest(encode(scope))
	plan := encode(map[string]any{
		"version": qualification.Version, "profileDigest": profileDigest, "phase": phase, "environmentId": environment, "clockId": "fixture",
		"clockUncertaintyNs": 0, "windowStart": start, "windowEnd": now.Add(-time.Minute), "rosterDigest": testfixture.Digest([]byte("pinned roster")),
		"drift": []any{}, "activation": []any{}, "recovery": []any{},
		"delivery": map[string]any{
			"stream": stream, "firstSequence": 1, "count": 1, "destinationId": "fixture-sink", "sinkPublicKey": pub(sink),
			"healthyStart": start.Add(time.Minute), "healthyEnd": start.Add(2 * time.Minute), "drainEnd": start.Add(3 * time.Minute),
		},
	})
	planDigest := testfixture.Digest(plan)
	pins := qualification.Policy{
		Version: qualification.Version, NotBefore: start, NotAfter: now.Add(time.Hour), QAKey: pub(testfixture.NewKey(t)),
		Sources: []qualification.SourcePin{{Phase: phase, EnvironmentID: environment, Key: pub(testfixture.NewKey(t)), OperationsPlanDigest: planDigest}},
	}
	scopePath, pinsPath := filepath.Join(dir, "scope.json"), filepath.Join(dir, "pins.json")
	testfixture.WriteFile(t, scopePath, encode(scope))
	testfixture.WriteFile(t, pinsPath, encode(pins))
	testfixture.WriteFile(t, filepath.Join(evidence, "plan.json"), plan)

	header := encode(map[string]any{"version": qualification.Version, "profileDigest": profileDigest,
		"planDigest": planDigest, "phase": phase, "environmentId": environment, "clockId": "fixture"})
	trace := func(rows ...any) []byte {
		body := append(bytes.Clone(header), '\n')
		for _, row := range rows {
			body = append(append(body, encode(row)...), '\n')
		}
		return body
	}
	native := []byte("inert bytes")
	event, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: 1, Fact: telemetry.Matched, Native: native})
	if err != nil {
		t.Fatal(err)
	}
	appended := start.Add(time.Minute)
	nativeDigest := strings.TrimPrefix(testfixture.Digest(native), "sha256:")
	envelopeDigest := fmt.Sprintf("%x", event.Digest())
	appends := trace(map[string]any{"sequence": 1, "eventID": event.ID(), "digest": envelopeDigest, "nativeSHA256": nativeDigest, "appendedAt": appended})
	appendPath := filepath.Join(evidence, "appends.ndjson")
	testfixture.WriteFile(t, appendPath, appends)
	writeSink := func(observed time.Time) {
		t.Helper()
		matching := map[string]any{"sequence": 1, "outcome": "FOUND", "receipt": telemetry.DeliveryReceipt{
			EventID: event.ID(), Fact: telemetry.ReceivedDurably, Digest: envelopeDigest, NativeSHA256: nativeDigest,
			Boundary: telemetry.FinalDestinationCommit, BoundaryID: "fixture-sink", AckID: "fixture-ack", CommittedAt: appended,
		}, "confirmation": map[string]any{"observedAt": observed, "reportDigest": testfixture.Digest([]byte("final readback"))}}
		drained := map[string]any{"readback": map[string]any{
			"healthyFrom": start, "healthyThrough": start.Add(3 * time.Minute), "reconciledAt": start.Add(3 * time.Minute),
			"healthReportDigest": testfixture.Digest([]byte("fixture health")),
		}}
		raw := trace(matching, drained)
		const sinkMedia = "application/vnd.vetomesh.operations-sink.v1+ndjson"
		message := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(sinkMedia), sinkMedia, len(raw))
		testfixture.WriteFile(t, filepath.Join(evidence, "sink.ndjson"), raw)
		testfixture.WriteFile(t, filepath.Join(evidence, "sink.sig"), ed25519.Sign(sink, append(message, raw...)))
	}
	base := []string{"qualification", "replay-delivery", "--layout", setup.Layout.Ref.Layout, "--scope", scopePath,
		"--pins", pinsPath, "--phase", string(phase), "--operations-dir", evidence}
	call := func(code int, flags ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		if got := run(append(append([]string{}, base...), flags...), &out); got != code {
			t.Fatalf("replay exit = %d, want %d: %s", got, code, out.String())
		}
		return out.Bytes()
	}
	pinnedAppendDigest := testfixture.Digest(appends)
	for _, status := range []qualification.Status{qualification.Blocked, qualification.Fail} {
		observed := appended.Add(30 * time.Second)
		if status == qualification.Fail {
			observed = observed.Add(time.Nanosecond)
		}
		writeSink(observed)
		out := call(0, "--append-digest", pinnedAppendDigest)
		var replay qualification.DeliveryReplayResult
		if err := json.Unmarshal(out, &replay); err != nil || replay.Status != status ||
			replay.Signed || replay.ActivationAuthorized || replay.Kind != "DELIVERY_REPLAY_ONLY" ||
			replay.Digests.Appends != pinnedAppendDigest || replay.Delivery.Expected != 1 {
			t.Fatalf("wrong delivery-only result: %s (%v)", out, err)
		}
	}
	if entries, err := os.ReadDir(evidence); err != nil || len(entries) != 4 {
		t.Fatalf("replay modified the independent originals: %v %v", entries, err)
	}
	for _, data := range [][]byte{
		call(1),
		call(1, "--append-digest", pinnedAppendDigest, "--seed", filepath.Join(dir, "unavailable")),
		call(1, "--append-digest", testfixture.Digest([]byte("unrelated append trace"))),
	} {
		if bytes.Contains(data, []byte(`"status"`)) || bytes.Contains(data, []byte(`"kind"`)) ||
			!bytes.Contains(data, []byte(`"activationAuthorized":false`)) {
			t.Fatalf("invalid replay emitted an evaluated result: %s", data)
		}
	}
}
