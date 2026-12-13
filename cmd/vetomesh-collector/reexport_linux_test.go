package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestAdministrativeReexport(t *testing.T) {
	t.Run("files", func(t *testing.T) { testAdministrativeReexport(t, false) })
	t.Run("compact", func(t *testing.T) { testAdministrativeReexport(t, true) })
}
func testAdministrativeReexport(t *testing.T, compact bool) {
	const destination = "qa-receiver"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	limits := collector.CompactLimits{MaxRecords: 32, MaxBytes: 1 << 20}
	initialize := func() error {
		if compact {
			return collector.InitializeCompact(dir, destination, limits)
		}
		return collector.Initialize(dir, destination)
	}
	type retainedStore interface {
		telemetry.Store
		io.Closer
	}
	open := func(readable bool) (retainedStore, error) {
		if !compact {
			return collector.Open(dir, destination)
		}
		st, err := collector.OpenCompact(dir, destination, limits)
		if err != nil {
			return nil, err
		}
		if readable {
			if err := st.EnableReexport(); err != nil {
				st.Close()
				return nil, err
			}
		}
		return st, nil
	}
	if err := initialize(); err != nil {
		t.Fatal(err)
	}
	base := []string{"-dir", dir, "-id", destination}
	var output bytes.Buffer
	call := func(command string, args ...string) error {
		output.Reset()
		return runAdmin(append(append([]string{command}, base...), args...), &output)
	}
	store, err := open(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stream := telemetry.Stream{
		TenantID: "tenant-a", ClusterUID: "11111111-2222-4333-8444-555555555555",
		NodeUID: "11111111-2222-4333-8444-555555555556", BootID: "11111111-2222-4333-8444-555555555557",
		AgentInstanceID: "11111111-2222-4333-8444-555555555558", Epoch: 18446744073709551615,
	}
	template, err := os.ReadFile("../../internal/exporters/testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	observation := telemetry.Observation{Stream: stream, Sequence: 7, Fact: telemetry.Matched, Native: template}
	position, err := telemetry.BuildEnvelope(observation)
	if err != nil {
		t.Fatal(err)
	}
	observation.Native = bytes.ReplaceAll(template, []byte("11111111-2222-4333-8444-555555555559"), []byte(position.ID()))
	observation.Native = append(bytes.Replace(observation.Native, []byte(`"sequence": "18446744073709551615"`), []byte(`"sequence": "7"`), 1), '\n')
	event, err := telemetry.BuildEnvelope(observation)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := store.Commit(t.Context(), event)
	if err != nil {
		t.Fatal(err)
	}
	streamJSON, err := json.Marshal(stream)
	if err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), "policy.json")
	const format = "native-envelope-json-v1"
	writePolicy := func(nativeFormat string) {
		t.Helper()
		data := fmt.Appendf(nil, `{"storeID":%q,"sources":[{"stream":%s,"format":%q}],"profiles":[
			{"id":"qa-ecs","tenantID":"tenant-a","mapping":"ecs-9.5-v1"},
			{"id":"qa-ocsf","tenantID":"tenant-a","mapping":"ocsf-1.10-v1","allowNativeRead":false},
			{"id":"qa-raw","tenantID":"tenant-a","mapping":"ecs-9.5-v1","allowNativeRead":true},
			{"id":"other","tenantID":"tenant-b","mapping":"ocsf-1.10-v1","allowNativeRead":true}
		]}`, destination, streamJSON, nativeFormat)
		if err := os.WriteFile(policy, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy(format)
	args := func(profile, selectedFormat string) []string {
		options := []string{"-policy", policy, "-profile", profile, "-event", event.ID(), "-format", selectedFormat}
		if compact {
			options = append(options, "-compact-reexport")
		}
		return options
	}
	if err := call("reexport", args("qa-ecs", format)...); err == nil || output.Len() != 0 {
		t.Fatalf("legacy live store exposed data: %q, error %v", output.String(), err)
	}
	if err := call("enable-reexport"); err == nil {
		t.Fatal("upgraded a live writer")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if !compact {
		if err := call("enable-reexport"); err != nil || output.Len() != 0 {
			t.Fatalf("enable reexport output %q, error %v", output.String(), err)
		}
	}
	store, err = open(true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := call("reexport", args("qa-ecs", format)...); err != nil {
		t.Fatal(err)
	}
	t.Run("scoped Vector delivery", func(t *testing.T) {
		want := bytes.TrimSuffix(bytes.Clone(output.Bytes()), []byte("\n"))
		testVectorDelivery(t, t.TempDir(), destination, event.ID(), want, func(config string) ([]byte, error) {
			arguments := append(args("qa-ecs", format), "-destination-config", config)
			err := call("deliver-vector", arguments...)
			return bytes.Clone(output.Bytes()), err
		})
	})
	if err := call("reexport", args("qa-ecs", format)...); err != nil {
		t.Fatal(err)
	}
	var report struct {
		VetoMesh struct {
			Source    exporters.NativeReference `json:"source"`
			Collector struct {
				Receipt struct {
					EventID      string    `json:"eventID"`
					Fact         string    `json:"fact"`
					Boundary     string    `json:"boundary"`
					BoundaryID   string    `json:"boundaryID"`
					AckID        string    `json:"ackID"`
					CommittedAt  time.Time `json:"committedAt"`
					NativeSHA256 string    `json:"nativeSHA256"`
					Digest       string    `json:"digest"`
				} `json:"receipt"`
				NativeEventID string `json:"nativeEventID"`
				SourceFact    string `json:"sourceFact"`
				Producer      struct {
					Format string `json:"format"`
					Stream struct {
						Epoch string `json:"Epoch"`
					} `json:"stream"`
				} `json:"producer"`
			} `json:"collector"`
		} `json:"vetomesh"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	meta := report.VetoMesh.Collector
	if meta.Receipt.EventID != event.ID() || meta.Receipt.Fact != "RECEIVED_DURABLY" || meta.Receipt.BoundaryID != destination ||
		meta.Receipt.Boundary != "FINAL_DESTINATION_COMMIT" || !meta.Receipt.CommittedAt.Equal(proof.CommittedAt) ||
		meta.Receipt.Digest != hex.EncodeToString(proof.Digest[:]) || meta.Receipt.AckID != proof.AckID ||
		meta.NativeEventID != position.ID() || meta.SourceFact != "MATCHED" || meta.Producer.Format != format ||
		meta.Producer.Stream.Epoch != "18446744073709551615" {
		t.Fatalf("unexpected collector provenance: %+v", meta)
	}
	expected := exporters.Reference(observation.Native, "json")
	if report.VetoMesh.Source != expected || "sha256:"+meta.Receipt.NativeSHA256 != expected.Digest {
		t.Fatalf("reference = %+v, want %+v", report.VetoMesh.Source, expected)
	}
	if err := call("reexport", args("qa-ocsf", format)...); err != nil || !bytes.Contains(output.Bytes(), []byte(`"unmapped":{"vetomesh":`)) ||
		!bytes.Contains(output.Bytes(), []byte(`"destinationProfileID":"qa-ocsf"`)) {
		t.Fatalf("OCSF projection = %q, error %v", output.String(), err)
	}
	for _, profile := range []string{"qa-ecs", "qa-ocsf"} {
		if err := call("read-native", append(args(profile, format), "-digest", expected.Digest)...); err == nil || output.Len() != 0 {
			t.Fatalf("mapping profile %s without raw permission returned %d bytes, error %v", profile, output.Len(), err)
		}
	}
	read := append(args("qa-raw", format), "-digest", expected.Digest)
	if err := call("read-native", read...); err != nil || !bytes.Equal(output.Bytes(), observation.Native) {
		t.Fatalf("source recovery produced %q, error %v", output.String(), err)
	}
	reject := func(command string, args ...string) {
		t.Helper()
		if err := call(command, args...); err == nil || output.Len() != 0 {
			t.Fatalf("%s emitted %q, error %v", command, output.String(), err)
		}
	}
	reject("reexport", args("other", format)...)
	reject("read-native", append(args("other", format), "-digest", expected.Digest)...)
	reject("reexport", args("qa-ecs", "native-envelope-protobuf-v1")...)
	reject("read-native", append(args("qa-raw", format), "-digest", exporters.Reference([]byte("other"), "json").Digest)...)
	conflict := observation
	conflict.Sequence = 8
	inconsistent, err := telemetry.BuildEnvelope(conflict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(t.Context(), inconsistent); err != nil {
		t.Fatal(err)
	}
	inconsistentArgs := args("qa-ecs", format)
	inconsistentArgs[5] = inconsistent.ID()
	if err := call("reexport", inconsistentArgs...); err == nil || !strings.Contains(err.Error(), "disagrees") || output.Len() != 0 {
		t.Fatalf("accepted inconsistent event identity: %q, error %v", output.String(), err)
	}
	conflict.Sequence, conflict.Native = 9, []byte{0, 0xff}
	opaque, err := telemetry.BuildEnvelope(conflict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(t.Context(), opaque); err != nil {
		t.Fatal(err)
	}
	writePolicy("opaque-v1")
	opaqueArgs := args("qa-ecs", "opaque-v1")
	opaqueArgs[5] = opaque.ID()
	if err := call("reexport", opaqueArgs...); err == nil || !strings.Contains(err.Error(), "opaque source format is unsupported") || output.Len() != 0 {
		t.Fatalf("accepted opaque record: %q, error %v", output.String(), err)
	}
	writePolicy(format)
	if err := runAdmin(append(append([]string{"reexport"}, base...), args("qa-ecs", format)...), rejectedOutput{}); err == nil || !strings.Contains(err.Error(), "write complete") {
		t.Fatalf("output rejection was not reported separately: %v", err)
	}
	if !compact {
		pending := filepath.Join(dir, ".collector-pending")
		if err := os.Link(filepath.Join(dir, event.ID()+".event"), pending); err != nil {
			t.Fatal(err)
		}
		reject("reexport", args("qa-ecs", format)...)
		if _, err := os.Stat(pending); err != nil {
			t.Fatalf("reader changed pending state: %v", err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := open(true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if retry, err := reopened.Commit(t.Context(), event); err != nil || retry != proof {
		t.Fatalf("replay returned %+v, error %v", retry, err)
	}
	if err := call("read-native", read...); err != nil || !bytes.Equal(output.Bytes(), observation.Native) {
		t.Fatalf("source unavailable after restart: %v", err)
	}
	if compact {
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
		// Start the ordinary receiver in a separate process against the retained ledger.
		configDir := t.TempDir()
		identity := newTestClientCertificate(t)
		cert, key := saveTLSFiles(t, configDir, "compact-server", identity)
		leafDigest := sha256.Sum256(identity.Certificate[0])
		enrollments := filepath.Join(configDir, "sources.json")
		data, _ := json.Marshal([]collector.Enrollment{{LeafSHA256: hex.EncodeToString(leafDigest[:]), Stream: stream}})
		if err := os.WriteFile(enrollments, data, 0600); err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCollectorProcess$", "--", "-dir", dir, "-id", destination, "-format", "compact", "-compact-reexport", "-compact-max-bytes", "1048576", "-compact-max-records", "32", "-listen", "127.0.0.1:0", "-cert", cert, "-key", key, "-client-ca", cert, "-enrollments", enrollments)
		child.Env = append(os.Environ(), "VETOMESH_COLLECTOR_TEST_CHILD=1")
		var stderr bytes.Buffer
		child.Stdout = &stderr
		child.Stderr = &stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- child.Wait(); close(done) }()
		defer func() { _ = child.Process.Kill(); <-done }()
		timeout := time.After(5 * time.Second)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := call("read-native", read...); err == nil {
					if !bytes.Equal(output.Bytes(), observation.Native) {
						t.Fatal("child receiver changed native bytes")
					}
					return
				}
			case err := <-done:
				t.Fatalf("collector exited: %v %s", err, stderr.String())
			case <-timeout:
				t.Fatal("compact receiver failed to expose committed data")
			}
		}
	}

}

type rejectedOutput struct{}

func (rejectedOutput) Write([]byte) (int, error) {
	return 0, errors.New("test receiver rejected output")
}
