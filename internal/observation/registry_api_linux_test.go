package observation

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestWorkerCapabilityReadsExactEnrolledKubernetesObjects(t *testing.T) {
	for _, mode := range []string{"direct", "verified alias", "readers disagree"} {
		t.Run(mode, func(t *testing.T) { checkWorkerCapabilityKubernetesObjects(t, mode) })
	}
}

func checkWorkerCapabilityKubernetesObjects(t *testing.T, mode string) {
	t.Helper()
	e, sample, change := workerRegistryFixture(t, mode)
	wantImage := sample.ImageDigest
	if mode == "readers disagree" {
		sample.ImageReport, wantImage = approvedTetragonPlatform, ""
	}
	facts, proof, err := e.read(t.Context(), BindingReaderEnrollment{NodeUID: nodeFixtureID, Slot: "target"}, sample,
		func(context.Context, registrySensorEnrollment) (*sensorProof, error) {
			return &sensorProof{version: "v1.8.0", current: func() bool { return true }, close: func() {}}, nil
		})
	if err != nil || proof == nil || facts.Sensor == nil || facts.Sensor.PodUID != e.Sensor.PodUID ||
		facts.APIServerVersion != "v1.32.0+k0s" || facts.WorkloadImageDigest != wantImage {
		t.Fatalf("incorrect independent worker API facts: %+v %v", facts, err)
	}
	defer proof.close()
	change()
	if scope, peer := proof.recheck(t.Context()); !scope || peer {
		t.Fatalf("replacement sensor survived readback: scope=%v peer=%v", scope, peer)
	}
}

func workerRegistryFixture(t *testing.T, mode string) (*registryAPIEnrollment, criSample, func()) {
	t.Helper()
	const owner = "0123456789abcdef0123456789abcdef"
	const sensorPodUID = "bbbbbbbb-2222-4333-8444-555555555555"
	container := "containerd://" + strings.Repeat("a", 64)
	sensorID := "containerd://" + strings.Repeat("b", 64)
	workloadImage := "repo.test/fixture@sha256:" + strings.Repeat("a", 64)
	sensorImage := "repo.test/tetragon@sha256:" + strings.Repeat("b", 64)
	statusWorkload, statusSensor := workloadImage, sensorImage
	if mode != "direct" {
		workloadImage, sensorImage = approvedTetragonPlatform, approvedTetragonPlatform
		statusWorkload, statusSensor = approvedTetragonIndex, approvedTetragonIndex
	}
	var changed atomic.Bool
	renewed := time.Now().UTC().Add(-time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer worker-reader" {
			t.Error("unexpected Kubernetes request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"gitVersion":"v1.32.0+k0s"}`)
		case "/api/v1/nodes/worker-1":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker-1","uid":%q,"resourceVersion":"10","labels":{"kubernetes.io/hostname":"enrolled-worker",%q:%q}},"status":{"nodeInfo":{"bootID":%q},"conditions":[{"type":"Ready","status":"True"}]}}`, nodeFixtureID, kubeinventory.WorkerNodeLabel, owner, bootFixtureID)
		case "/api/v1/namespaces/workloads/pods/fixture-pod":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"workloads","name":"fixture-pod","uid":%q,"resourceVersion":"20","labels":{"vetomesh-observe":"observe-fixture",%q:%q}},"spec":{"nodeName":"worker-1","containers":[{"name":"target","image":%q}]},"status":{"phase":"Running","containerStatuses":[{"name":"target","ready":true,"containerID":%q,"state":{"running":{}},"imageID":%q}]}}`, podFixtureID, kubeinventory.WorkerPodLabel, owner, workloadImage, container, statusWorkload)
		case "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-1":
			fmt.Fprintf(w, `{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"namespace":"kube-node-lease","name":"worker-1","uid":"lease-1","resourceVersion":"30","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker-1","uid":%q}]},"spec":{"holderIdentity":"worker-1","renewTime":%q,"leaseDurationSeconds":40}}`, nodeFixtureID, renewed.Format(time.RFC3339Nano))
		case "/api/v1/namespaces/sensors/pods/sensor-pod":
			uid := sensorPodUID
			if changed.Load() {
				uid = "aaaaaaaa-2222-4333-8444-555555555555"
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"sensors","name":"sensor-pod","uid":%q,"resourceVersion":"40"},"spec":{"nodeName":"worker-1","containers":[{"name":"tetragon","image":%q}]},"status":{"phase":"Running","containerStatuses":[{"name":"tetragon","ready":true,"containerID":%q,"state":{"running":{}},"imageID":%q}]}}`, uid, sensorImage, sensorID, statusSensor)
		default:
			t.Errorf("unexpected worker API path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	key := testfixture.Digest(server.Certificate().RawSubjectPublicKeyInfo)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	e := registryAPIEnrollment{Origin: server.URL, Bearer: "worker-reader", ServerKeyDigest: key, Roots: ca, owner: owner,
		worker: fixtureWorkerProfile(server.URL, key, ca), Sensor: &registrySensorEnrollment{PodName: "sensor-pod", PodUID: sensorPodUID, ContainerID: sensorID,
			ExecutableDigest: testfixture.Digest([]byte("sensor executable")), SocketInode: 2},
	}
	sample := criSample{criIdentity: criIdentity{Boot: bootFixtureID, Pod: podFixtureID, Container: container}, ImageDigest: imageManifest(workloadImage)}
	if mode != "direct" {
		e.worker.WorkloadImage, e.worker.SensorImage = workloadImage, sensorImage
		e.worker.WorkloadImageAlias, e.worker.SensorImageAlias = verifiedTetragonAlias(t), verifiedTetragonAlias(t)
		sample.ImageReport = statusWorkload
	}
	return &e, sample, func() { changed.Store(true) }
}

type finalRegistryDrift struct {
	mode        string
	armed       atomic.Bool
	sensorReads atomic.Int32
}

func registryFixture(t *testing.T, boot, mode string) *registryAPIEnrollment {
	t.Helper()
	return registryFixtureWithDrift(t, boot, mode, nil)
}

func registryFixtureWithDrift(t *testing.T, boot, mode string, final *finalRegistryDrift) *registryAPIEnrollment {
	t.Helper()
	renewed := time.Now().UTC().Add(-time.Second)
	if mode == "stale" {
		renewed = renewed.Add(-time.Hour)
	}
	var nodeCalls atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer readonly" {
			t.Error("wrong Kubernetes request")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			if mode == "duplicate" {
				fmt.Fprint(w, `{"gitVersion":"v1.0.0","gitVersion":"v1.2.3"}`)
				return
			}
			fmt.Fprint(w, `{"gitVersion":"v1.2.3+k3s1"}`)
		case nodeResource:
			rv := "10"
			nodeBoot := boot
			if final != nil && final.armed.Load() && final.mode == "sensor-final-node" {
				nodeBoot = "bba2082f-e20d-454f-9976-37870fb2104b"
			}
			if nodeCalls.Add(1) > 1 && mode == "revision" {
				rv = "11"
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Node","metadata":{"name":"vm37-node","uid":%q,"resourceVersion":%q,"labels":{"provider":"forged-provider","providerMode":"forged-mode"}},"spec":{"providerID":"example://invented"},"status":{"nodeInfo":{"bootID":%q,"osImage":"informational"},"conditions":[{"type":"Ready","status":"True"}]}}`, nodeFixtureID, rv, nodeBoot)
		case "/api/v1/namespaces/kube-system/pods/tet-sensor":
			revision := "50"
			containerID := "containerd://" + strings.Repeat("d", 64)
			if final != nil && final.armed.Load() {
				final.sensorReads.Add(1)
				if final.mode == "sensor-final-revision" {
					revision = "51"
				}
				if final.mode == "sensor-final-owner" {
					containerID = "containerd://" + strings.Repeat("e", 64)
				}
				if final.mode == "sensor-final-deleted" {
					http.NotFound(w, r)
					return
				}
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"kube-system","name":"tet-sensor","uid":"fe84059f-155f-4bb3-89d9-69a6648d2256","resourceVersion":%q},"spec":{"nodeName":"vm37-node","containers":[{"name":"tetragon","image":%q}]},"status":{"phase":"Running","containerStatuses":[{"name":"tetragon","ready":true,"containerID":%q,"state":{"running":{}},"imageID":%q}]}}`, revision, sensorIndexImage, containerID, sensorAMD64Image)
		case podResource:
			uid := podFixtureID
			if mode == "wrong-pod" {
				uid = "other"
			}
			img := "registry.example.invalid/workload@sha256:" + strings.Repeat("a", 64)
			if mode == "image-disagrees" {
				img = "registry.example.invalid/workload@sha256:" + strings.Repeat("e", 64)
			}
			if mode == "raw-image" {
				img = "sha256:" + strings.Repeat("a", 64)
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"vm37","name":"vm37-observer","uid":%q,"resourceVersion":"20"},"spec":{"nodeName":"vm37-node","containers":[{"name":"target"}]},"status":{"phase":"Running","containerStatuses":[{"name":"target","containerID":%q,"state":{"running":{}},"imageID":%q}]}}`, uid, "containerd://"+strings.Repeat("b", 64), img)
		case leaseResource:
			owner := nodeFixtureID
			if mode == "foreign-lease" {
				owner = "other-node"
			}
			fmt.Fprintf(w, `{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"namespace":"kube-node-lease","name":"vm37-node","uid":"lease-1","resourceVersion":"30","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"vm37-node","uid":%q}]},"spec":{"holderIdentity":"vm37-node","renewTime":%q,"leaseDurationSeconds":40}}`, owner, renewed.Format(time.RFC3339Nano))
		default:
			t.Error("unspecified resource")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	digest := testfixture.Digest(api.Certificate().RawSubjectPublicKeyInfo)
	if mode == "wrong-key" {
		digest = testfixture.Digest([]byte("other authority"))
	}
	return &registryAPIEnrollment{Origin: api.URL, Bearer: "readonly", ServerKeyDigest: digest, Roots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})}
}

func TestInstalledCapabilitySourceAuthenticatesRegistryMeasurements(t *testing.T) {
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	pin := testfixture.Digest([]byte("separately selected release"))
	for _, mode := range []string{"current", "raw-image", "image-disagrees", "wrong-key", "stale", "revision", "wrong-pod", "foreign-lease", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			c := producerConfig{IntentRevision: 1, PodUID: podFixtureID, ContainerID: "containerd://" + strings.Repeat("b", 64), Peer: BindingReaderEnrollment{SourceID: "local", TenantID: "t", ClusterUID: "c", NodeUID: nodeFixtureID, BootID: boot, SourceEpoch: 1, Slot: "target", ExpiresAt: time.Now().Add(time.Hour)}, Pin: ReleasePin{Manifest: pin, Report: pin, Variant: "chosen-provider", Record: "forged-provider"}, Kubernetes: registryFixture(t, boot, mode)}
			ch := NodeChallenge{Kind: "VMC1", BindingReadChallenge: BindingReadChallenge{NotBefore: time.Now()}, IntentRevision: 1, IntentDigest: pin}
			wire, gap, err := c.capture(t.Context(), ch, criFixture("ok"))
			if err != nil {
				t.Fatal(err)
			}
			fr, raw, ok := decodeRuntimeHeader(wire[4:], runtimeCapabilityEvidence)
			if !ok {
				t.Fatal("header")
			}
			sel := capabilityRelease{pin, c.Pin.Variant, c.Pin.Record, pin}
			report, ok := decodeNegative(raw, fr, sel)
			if !ok || !slices.Equal(report.Gap.Missing, gap.Missing) {
				t.Fatalf("invalid measured report: %+v", gap.Measurements)
			}
			if _, ok := decodeRuntimeCapabilityPayload(fr, raw); ok {
				t.Fatal("partial evidence issued support")
			}
			for _, s := range []string{"nodeOsImage", "provider", "providerMode", "qualifiedHookSupport", "startupGate", "persistentPolicyCapabilities"} {
				if !slices.Contains(gap.Missing, s) {
					t.Fatal("unmeasured dimension", s)
				}
			}
			wantVersion := mode == "current" || mode == "raw-image" || mode == "image-disagrees"
			k := gap.Measurements.Kubernetes
			if wantVersion != (k != nil) || slices.Contains(gap.Missing, "kubernetesVersion") == wantVersion || slices.Contains(gap.Missing, "workloadImageDigest") == (mode == "current") {
				t.Fatalf("unexpected observations: %+v", gap)
			}
			if wantVersion && (k.APIServerVersion != "v1.2.3+k3s1" || k.ServerKeyDigest != c.Kubernetes.ServerKeyDigest) {
				t.Fatalf("API observation: %+v", k)
			}
			if mode == "current" && k.WorkloadImageDigest != "sha256:"+strings.Repeat("a", 64) {
				t.Fatal("CRI/Pod manifest mismatch")
			}
			forged := *gap
			forged.Missing = slices.DeleteFunc(slices.Clone(gap.Missing), func(s string) bool { return s == "provider" })
			forgedWire, _ := json.Marshal(negativeCapability{sel, forged})
			if _, ok := decodeNegative(forgedWire, fr, sel); ok {
				t.Fatal("accepted fabricated provider measurement")
			}
		})
	}
}
