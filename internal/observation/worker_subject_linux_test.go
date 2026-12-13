package observation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestWorkerSubjectExportsOnlyCurrentObservedInputs(t *testing.T) {
	for _, mode := range []string{"complete", "private field", "sensor missing", "sensor changed", "sensor lost at completion", "target changed", "image changed", "host incomplete", "host changed", "config changed", "role changed"} {
		t.Run(mode, func(t *testing.T) {
			cfg, sample, changeSensor := workerSubjectFixture(t)
			raw, err := json.Marshal(workerSubjectMeasurementFixture(cfg))
			if err != nil {
				t.Fatal(err)
			}
			if mode == "private field" {
				raw = append(raw[:len(raw)-1], []byte(`,"ClientKey":"cHJpdmF0ZQ=="}`)...)
			}
			reads, samples, kernelReads, roleChecks := 0, 0, 0, 0
			readConfig := func(name string) ([]byte, error) {
				t.Helper()
				if name != workerMeasurementFile {
					t.Fatalf("unexpected configuration read %q", name)
				}
				reads++
				if mode == "config changed" && reads > 1 {
					return append(bytes.Clone(raw), '\n'), nil
				}
				return raw, nil
			}
			local := subjectTransportHost(cfg, sample)
			host, kernel := local.host, local.kernel
			local.host = func() (capabilities.HostFacts, string, error) {
				facts, compiler, err := host()
				if mode == "host incomplete" {
					facts.Status = "PARTIAL"
				}
				return facts, compiler, err
			}
			local.kernel = func() (capabilities.HostFact[string], capabilities.HostFact[string], capabilities.HostFact[string]) {
				kernelReads++
				build, config, cgroup := kernel()
				if mode == "host changed" && kernelReads > 1 {
					build.Value = strings.Repeat("b", 40)
				}
				return build, config, cgroup
			}
			local.brokerSensor = func(_ context.Context, path string, owner uint32, scope sensorIdentityScope) (*sensorProof, error) {
				if path != BrokerSensorIdentityPath || owner != 0 || scope.Peer != cfg.Peer || scope.Sensor != *cfg.Kubernetes.Sensor {
					t.Fatal("sensor proof scope changed")
				}
				if mode == "sensor missing" {
					return nil, errors.New("fixture sensor unavailable")
				}
				if mode == "sensor changed" {
					changeSensor()
				}
				return &sensorProof{version: "v1.8.0", validUntil: time.Now().UTC().Add(5 * time.Second),
					current: func() bool { return mode != "sensor lost at completion" || samples < 3 }, close: func() {}}, nil
			}
			getCRI := func(_ producerConfig, _ context.Context, _ probeHostReads) (criSample, error) {
				samples++
				result := sample
				if samples > 2 {
					switch mode {
					case "target changed":
						result.ContainerAttempt++
					case "image changed":
						result.ImageDigest = ""
					}
				}
				return result, nil
			}
			result := readWorkerSubject(t.Context(), readConfig, func() bool {
				roleChecks++
				return mode != "role changed" || roleChecks < 2
			}, local, getCRI)
			body, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if result.ActivationAuthorized || bytes.Contains(body, []byte(cfg.Kubernetes.Bearer)) || bytes.Contains(body, []byte("signature")) {
				t.Fatalf("report exposed authority or credentials: %s", body)
			}
			if mode != "complete" {
				if result.Status != "UNKNOWN" || len(result.Subject) != 0 || len(result.Live) != 0 || result.LiveDigest != "" || result.Reason == "" {
					t.Fatalf("indeterminate subject: %s", body)
				}
				if mode == "private field" && samples != 0 {
					t.Fatal("acquired observations from a file containing credential material")
				}
				if mode == "host incomplete" && result.Reason != "WORKER_INPUTS_INCOMPLETE" ||
					mode == "host changed" && result.Reason != "WORKER_INPUTS_CHANGED" {
					t.Fatalf("incorrect distinction between missing inputs and drift: %s", result.Reason)
				}
				return
			}
			if result.Status != "UNSIGNED_MEASUREMENT_INPUT" || result.ExpiresAt == nil || result.StartedAt == nil || result.ObservedAt == nil ||
				result.ObservedAt.Before(*result.StartedAt) || !result.ObservedAt.Before(*result.ExpiresAt) || samples < 3 {
				t.Fatalf("invalid measurement window or acquisition: %s", body)
			}
			assertWorkerSubject(t, cfg, sample, result)
		})
	}
}

func workerSubjectMeasurementFixture(cfg producerConfig) workerCapabilityMeasurement {
	return workerCapabilityMeasurement{
		Version: cfg.Version, ServerLeafDigest: cfg.ServerLeafDigest, WorkerEnrollment: cfg.WorkerEnrollment,
		WorkerCRI: cfg.WorkerCRI, Peer: cfg.Peer, PodUID: cfg.PodUID, ContainerID: cfg.ContainerID,
		IntentRevision: cfg.IntentRevision, Pin: cfg.Pin, Kubernetes: cfg.Kubernetes, SensorReader: cfg.SensorReader,
	}
}

func TestWorkerMeasurementTransportPinsBothFiles(t *testing.T) {
	for _, mode := range []string{"confirmed input", "mixed input", "wrong digest", "measurement replaced before write", "transport replaced before write"} {
		t.Run(mode, func(t *testing.T) {
			cfg, sample, _ := workerSubjectFixture(t)
			roots, serverPEM, serverKey, _, client := nodeFixtureCertificates(t, false)
			serverLeaf, _ := pem.Decode(serverPEM)
			cfg.ServerLeafDigest = testfixture.Digest(serverLeaf.Bytes)
			cfg.SensorReader.LeafDigest = cfg.ServerLeafDigest
			cfg.Peer.LeafDigest = testfixture.Digest(client.Certificate[0])
			clientKey, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			measurement, err := json.Marshal(workerSubjectMeasurementFixture(cfg))
			if err != nil {
				t.Fatal(err)
			}
			transport := producerConfig{
				Version: cfg.Version, Profile: cfg.Profile, ServerLeafDigest: cfg.ServerLeafDigest,
				ServerIP: "127.0.0.1", ServerName: "127.0.0.1", ServerRoots: roots,
				ClientCertificate:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}),
				ClientKey:               pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey}),
				WorkerMeasurementDigest: testfixture.Digest(measurement),
			}
			if mode == "mixed input" {
				transport.PodUID = cfg.PodUID
			}
			if mode == "wrong digest" {
				transport.WorkerMeasurementDigest = testfixture.Digest([]byte("other original"))
			}
			config, err := json.Marshal(transport)
			if err != nil {
				t.Fatal(err)
			}
			serverCert, err := tls.X509KeyPair(serverPEM, serverKey)
			if err != nil {
				t.Fatal(err)
			}
			clientRoots := x509.NewCertPool()
			clientRoots.AppendCertsFromPEM(roots)
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots,
				ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			received := make(chan []byte, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					received <- nil
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				wire, _ := io.ReadAll(io.LimitReader(conn, 64<<10))
				received <- wire
			}()
			challenge, err := json.Marshal(NodeChallenge{
				Kind: "VMC1", BindingReadChallenge: BindingReadChallenge{Address: listener.Addr().String(), NotBefore: time.Now().UTC()},
				IntentRevision: cfg.IntentRevision, IntentDigest: testfixture.Digest([]byte("fixture challenge")),
			})
			if err != nil {
				t.Fatal(err)
			}
			reads := map[string]int{}
			readConfig := func(name string) ([]byte, error) {
				reads[name]++
				switch name {
				case workerMeasurementFile:
					if mode == "measurement replaced before write" && reads[name] >= 5 {
						return append(bytes.Clone(measurement), '\n'), nil
					}
					return measurement, nil
				case "capability-producer.json":
					if mode == "transport replaced before write" && reads[name] >= 5 {
						return append(bytes.Clone(config), '\n'), nil
					}
					return config, nil
				case profileEvidenceFile:
					return nil, errors.New("no owner statements enrolled")
				default:
					t.Fatalf("unexpected file read %q", name)
					return nil, nil
				}
			}
			local := subjectTransportHost(cfg, sample)
			gap, err := publishNodeProbe(t.Context(), "VMC1", bytes.NewReader(challenge), readConfig, nil, nil, local)
			listener.Close()
			wire := <-received
			if mode == "confirmed input" {
				if err != nil || gap == nil || gap.Status != "UNKNOWN" || gap.Measurements.Kubernetes == nil ||
					gap.Measurements.Kubernetes.WorkloadImageDigest != sample.ImageDigest ||
					!bytes.Contains(wire, []byte(`"Status":"UNKNOWN"`)) {
					t.Fatalf("expected authenticated negative frame from the actual shared measurements: %+v %v", gap, err)
				}
			} else if err == nil || len(wire) != 0 {
				t.Fatalf("unsafe VMC1 input reached transport: %d bytes, %v", len(wire), err)
			}
			if mode == "measurement replaced before write" && reads[workerMeasurementFile] != 5 ||
				mode == "transport replaced before write" && reads["capability-producer.json"] != 5 {
				t.Fatalf("replacement was not exercised at final publication: %v", reads)
			}
		})
	}
}

func subjectTransportHost(cfg producerConfig, sample criSample) probeHostReads {
	fact := func(v string) capabilities.HostFact[string] {
		return capabilities.HostFact[string]{State: "OBSERVED", Value: v}
	}
	return probeHostReads{
		hostname: func() (string, error) { return cfg.WorkerEnrollment.Worker.LocalHostname, nil },
		host: func() (capabilities.HostFacts, string, error) {
			now := time.Now().UTC()
			return capabilities.HostFacts{
				Scope: "LOCAL_HOST_FACTS", Status: "COMPLETE", StartedAt: now, FinishedAt: now,
				BootID: fact(bootFixtureID), Architecture: fact("x86_64"), KernelRelease: fact("fixture-kernel"),
				BTFDigest:  fact(testfixture.Digest([]byte("btf"))),
				ActiveLSMs: capabilities.HostFact[[]string]{State: "OBSERVED", Value: []string{"fixture", "bpf"}},
			}, testfixture.Digest([]byte("compiler")), nil
		},
		kernel: func() (capabilities.HostFact[string], capabilities.HostFact[string], capabilities.HostFact[string]) {
			return fact(strings.Repeat("a", 40)), fact(testfixture.Digest([]byte("kernel config"))), fact("v2")
		},
		tracepoint: func() string { return "VISIBLE" },
		brokerSensor: func(context.Context, string, uint32, sensorIdentityScope) (*sensorProof, error) {
			return &sensorProof{version: "v1.8.0", validUntil: time.Now().UTC().Add(5 * time.Second), current: func() bool { return true }, close: func() {}}, nil
		},
		workerCRI: func(producerConfig, context.Context, probeHostReads) (criSample, error) { return sample, nil },
	}
}

func workerSubjectFixture(t *testing.T) (producerConfig, criSample, func()) {
	t.Helper()
	api, sample, change := workerRegistryFixture(t, "verified alias")
	sample.Sandbox = strings.Repeat("d", 64)
	sample.Runtime = "containerd@2.3.6"
	sample.ContainerAttempt, sample.SandboxAttempt = 2, 1
	now := time.Now().UTC()
	key := testfixture.NewKey(t)
	e := &tetragon.Enrollment{
		Owner: api.owner, NodeUID: nodeFixtureID, BootID: bootFixtureID, PodUID: sample.Pod, ContainerID: sample.Container,
		SensorPodName: api.Sensor.PodName, SensorPodUID: api.Sensor.PodUID, SensorContainerID: api.Sensor.ContainerID,
		Worker:       api.worker,
		WorkerSensor: &tetragon.WorkerSensorPins{ExecutableDigest: api.Sensor.ExecutableDigest, SocketDevice: api.Sensor.SocketDevice, SocketInode: api.Sensor.SocketInode},
		WorkerGuards: &tetragon.WorkerScopeGuards{
			NodePolicyUID: "61000000-0000-4000-8000-000000000001", NodeBindingUID: "61000000-0000-4000-8000-000000000002",
			PodPolicyUID: "61000000-0000-4000-8000-000000000003", PodBindingUID: "61000000-0000-4000-8000-000000000004",
			PublicKey: key.Public().(ed25519.PublicKey), NotBefore: now.Add(-time.Minute), ValidUntil: now.Add(time.Minute),
		},
	}
	note, err := e.ScopeGuardStatement()
	if err != nil {
		t.Fatal(err)
	}
	e.WorkerGuards.Signature = ed25519.Sign(key, note)
	server := testfixture.Digest([]byte("server identity"))
	cfg := producerConfig{
		Version: "v1alpha1", ServerLeafDigest: server, WorkerEnrollment: e,
		WorkerCRI: &workerCRIEnrollment{Socket: "/run/vetomesh-cri-read/capability/containerd.sock"},
		Profile:   &installedProfile{Profile: workerObserveProfile, Owner: e.Owner},
		Peer: BindingReaderEnrollment{SourceID: "capability", TenantID: "tenant", ClusterUID: "cluster", NodeUID: e.NodeUID, BootID: e.BootID,
			SourceEpoch: 1, EnrollmentID: "capability-enrollment", EndpointID: "capability-endpoint", PeerURI: "spiffe://lab.test/capability", Slot: "target",
			LeafDigest: testfixture.Digest([]byte("client identity")), TrustRevision: 1, ExpiresAt: now.Add(time.Minute)},
		PodUID: e.PodUID, ContainerID: e.ContainerID, IntentRevision: 2,
		Pin:        ReleasePin{Manifest: testfixture.Digest([]byte("release")), Variant: "fixture-variant", Record: "fixture-record", Report: testfixture.Digest([]byte("report"))},
		Kubernetes: api, SensorReader: &sensorReaderEnrollment{Profile: sensorReaderProfile, LeafDigest: server, BrokerIdentity: true},
	}
	return cfg, sample, change
}

func assertWorkerSubject(t *testing.T, cfg producerConfig, sample criSample, report WorkerSubjectMeasurement) {
	t.Helper()
	var subject profileSubject
	var live profileLive
	if !canonicalProfileJSON(report.Live, &live) || !canonicalProfileJSON(report.Subject, &subject) ||
		subject.LiveDigest != testfixture.Digest(report.Live) || subject.LiveDigest != report.LiveDigest {
		t.Fatalf("report does not carry the original canonical bytes: %+v", report)
	}
	if subject.Boot != sample.Boot || subject.Container != sample.Container || subject.IntentRevision != cfg.IntentRevision ||
		subject.WorkerSnapshot != string(cfg.WorkerEnrollment.SnapshotDigest()) || subject.Effect != "OBSERVE" ||
		live.Sandbox != sample.Sandbox || live.ContainerAttempt != sample.ContainerAttempt || live.SandboxAttempt != sample.SandboxAttempt ||
		live.WorkloadImageReport != sample.ImageReport || live.SensorExecutable != cfg.WorkerEnrollment.WorkerSensor.ExecutableDigest ||
		live.Build.NodeImageDigest != "" || live.Build.Provider != "" || live.Dimensions.StartupGate != "" {
		t.Fatalf("wrong measured subject %+v or live tuple %+v", subject, live)
	}
}
