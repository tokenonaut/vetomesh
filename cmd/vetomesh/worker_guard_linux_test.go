package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func TestWorkerGuardProvisioningSequence(t *testing.T) {
	api := httptest.NewTLSServer(nil)
	defer api.Close()
	digest := strings.Repeat("a", 64)
	uid := func(n int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", n) }
	e := tetragon.Enrollment{
		Owner: strings.Repeat("a", 32), NodeUID: uid(1), BootID: uid(2), PodUID: uid(3),
		ContainerID: "containerd://" + digest, SensorPodName: "sensor", SensorPodUID: uid(4),
		SensorContainerID: "containerd://" + strings.Repeat("b", 64), TetraSHA256: "3e7023ae9dcb95ad7112058102eed3c2372ac60a8a9e944d7cedd61e1562dc0b",
		Worker: &tetragon.WorkerProfile{
			Version: tetragon.WorkerProfileVersion, LocalHostname: "worker", NodeName: "worker", NodeHostnameLabel: "worker",
			WorkloadNamespace: "audit", WorkloadPodName: "fixture", WorkloadLabel: "fixture", WorkloadImage: "example.com/workload@sha256:" + digest,
			SensorNamespace: "observe", SensorImage: "example.com/sensor@sha256:" + digest, APIOrigin: api.URL,
			APIServerKeyDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)),
			APICA:              pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
		},
	}
	render := func(action string) []byte {
		t.Helper()
		wire, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := writeWorkerArtifact(action, bytes.NewReader(wire), &out); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	var list struct{ Items []json.RawMessage }
	if err := json.Unmarshal(render("worker-guard-manifests"), &list); err != nil || len(list.Items) != 4 {
		t.Fatalf("expected four admission objects, got %d: %v", len(list.Items), err)
	}
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	e.WorkerSensor = &tetragon.WorkerSensorPins{ExecutableDigest: "sha256:" + digest, SocketDevice: 1, SocketInode: 500}
	e.WorkerGuards = &tetragon.WorkerScopeGuards{NodePolicyUID: uid(5), NodeBindingUID: uid(6), PodPolicyUID: uid(7), PodBindingUID: uid(8), PublicKey: pub, NotBefore: now, ValidUntil: now.Add(time.Minute)}
	e.WorkerGuards.Signature = ed25519.Sign(secret, render("worker-guard-statement"))
	if err := e.Validate(); err != nil {
		t.Fatalf("signature over CLI bytes rejected: %v", err)
	}
	originalSnapshot := e.SnapshotDigest()
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile("../../internal/trust/oci/testdata/tetragon-v1.8.0/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const platform = "quay.io/cilium/tetragon@sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f"
	alias := &oci.PlatformImageAlias{Reference: "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d",
		Index: read("index"), Manifest: read("manifest-linux-amd64"), Config: read("image-config")}
	e.Worker.WorkloadImage, e.Worker.SensorImage = platform, platform
	e.Worker.WorkloadImageAlias, e.Worker.SensorImageAlias = alias, alias
	if e.SnapshotDigest() == originalSnapshot || e.Validate() == nil {
		t.Fatal("original signed scope accepted the new image proof")
	}
	e.WorkerGuards.Signature = ed25519.Sign(secret, render("worker-guard-statement"))
	if err := e.Validate(); err != nil {
		t.Fatalf("CLI rejected both genuine alias proofs: %v", err)
	}
	e.WorkerSensor.SocketInode++
	if err := e.Validate(); err == nil {
		t.Fatal("signature remained valid after replacing the sensor socket")
	}
}

func TestWorkerGuardRejectsMalformedEnrollmentWithoutOutput(t *testing.T) {
	for _, input := range []string{
		"{}", `{"Worker":{},"Worker":{}}`, `{"Worker":{},"unexpected":true}`,
		`{"Worker":{}} {}`, strings.Repeat(" ", (4<<20)+1),
	} {
		for _, action := range []string{"worker-guard-manifests", "worker-guard-statement"} {
			var out bytes.Buffer
			if err := writeWorkerArtifact(action, strings.NewReader(input), &out); err == nil || out.Len() != 0 {
				t.Fatalf("%s emitted %d bytes, err=%v", action, out.Len(), err)
			}
		}
	}
}
