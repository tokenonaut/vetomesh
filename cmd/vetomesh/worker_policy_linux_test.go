package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
)

func TestWorkerCompilePolicyCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "vetomesh")
	build := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-mod=readonly", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	run := func(input string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), binary, "node-runtime", "worker-compile-policy")
		cmd.Stdin = strings.NewReader(input)
		return cmd.Output()
	}
	e := compileWorkerFixture(t)
	want := `{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicyNamespaced","metadata":{"name":"vetomesh-observe-4740034abc5410991b32dd5e","namespace":"audit","annotations":{"vetomesh.security.example/observation-owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"spec":{"containerSelector":{"matchLabels":{"name":"target"}},"nodeSelector":{"matchLabels":{"kubernetes.io/hostname":"worker","vetomesh.security.example/observe-worker":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"podSelector":{"matchLabels":{"vetomesh-observe":"fixture","vetomesh.security.example/observe-workload":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"tracepoints":[{"event":"sys_enter_getpid","subsystem":"syscalls"}]}}`
	raw := marshalCompileEnrollment(t, e)
	out, err := run(raw)
	if err != nil || string(out) != want {
		t.Fatalf("worker compile stdout = %q, err = %v", out, err)
	}
	native, err := e.CompilePolicy()
	if err != nil || sha256.Sum256(out) != sha256.Sum256(native) {
		t.Fatal("CLI digest differs from the installed compiler")
	}
	t.Run("same native inputs before runtime enrollment", func(t *testing.T) {
		extra := e
		extra.SensorPodUID = "10000000-0000-4000-8000-000000000001"
		extra.WorkerSensor = &tetragon.WorkerSensorPins{ExecutableDigest: "sha256:" + strings.Repeat("b", 64), SocketDevice: 1, SocketInode: 500}
		out, err := run(marshalCompileEnrollment(t, extra))
		if err != nil || string(out) != want {
			t.Fatalf("non-policy runtime pins changed the native bytes: %q, %v", out, err)
		}
	})
	t.Run("different namespaced owner", func(t *testing.T) {
		other := e
		p := *e.Worker
		p.WorkloadNamespace = "audit-other"
		other.Worker = &p
		out, err := run(marshalCompileEnrollment(t, other))
		if err != nil || !bytes.Contains(out, []byte(`"namespace":"audit-other"`)) || bytes.Contains(out, []byte("vetomesh-observe-4740034abc5410991b32dd5e")) {
			t.Fatalf("namespace failed to change policy identity: %q, %v", out, err)
		}
	})
	for _, tc := range []struct{ name, input string }{
		{"missing explicit worker", `{"Owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
		{"null worker", `{"Owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Worker":null}`},
		{"invalid JSON", `{"Worker":`},
		{"duplicate worker", strings.TrimSuffix(raw, "}") + `,"Worker":{}}`},
		{"unknown field", strings.TrimSuffix(raw, "}") + `,"Signature":"fake"}`},
		{"second object", raw + "{}"},
		{"invalid owner", strings.Replace(raw, e.Owner, strings.Repeat("A", 32), 1)},
		{"invalid profile", strings.Replace(raw, "enrolled-worker-v1", "unknown", 1)},
		{"too large", raw + strings.Repeat(" ", 4<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := run(tc.input)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 {
				t.Fatalf("invalid input produced %d stdout bytes, err = %v", len(out), err)
			}
		})
	}
}

func TestWorkerPolicyReportsIncompleteWrite(t *testing.T) {
	e := compileWorkerFixture(t)
	input := marshalCompileEnrollment(t, e)
	if err := writeWorkerArtifact("worker-compile-policy", strings.NewReader(input), shortWorkerPolicyWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("partial artifact write returned %v", err)
	}
}

type shortWorkerPolicyWriter struct{}

func (shortWorkerPolicyWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func compileWorkerFixture(t *testing.T) tetragon.Enrollment {
	t.Helper()
	api := httptest.NewTLSServer(nil)
	t.Cleanup(api.Close)
	image := "example.com/image@sha256:" + strings.Repeat("b", 64)
	return tetragon.Enrollment{
		Owner: strings.Repeat("a", 32),
		Worker: &tetragon.WorkerProfile{
			Version: tetragon.WorkerProfileVersion, LocalHostname: "worker", NodeName: "worker", NodeHostnameLabel: "worker",
			WorkloadNamespace: "audit", WorkloadPodName: "fixture", WorkloadLabel: "fixture", WorkloadImage: image,
			SensorNamespace: "observe", SensorImage: image, APIOrigin: api.URL,
			APIServerKeyDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)),
			APICA:              pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
		},
	}
}

func marshalCompileEnrollment(t *testing.T, e tetragon.Enrollment) string {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
