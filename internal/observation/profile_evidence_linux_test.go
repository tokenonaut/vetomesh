package observation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestPlatformSigningExampleMatchesWire(t *testing.T) {
	raw, err := os.ReadFile("../../docs/development/examples/vm37-platform-input.json")
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		Live              profileLive
		PlatformStatement profileStatement[platformMeasurement]
	}
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	live, err := json.Marshal(example.Live)
	if err != nil || testfixture.Digest(live) != example.PlatformStatement.Subject.LiveDigest {
		t.Fatal("example live digest differs from the observed wire")
	}
	body, err := json.Marshal(example.PlatformStatement)
	if err != nil {
		t.Fatal(err)
	}
	message := append([]byte("vetomesh/vm37-observe-evidence/v1/platform\n"), body...)
	if len(message) != 1226 || testfixture.Digest(message) != "sha256:b85698c45b6119b861630fbb12ac2111a83d9d4fbf81a8b9db96fb3d43d50771" {
		t.Fatal("documented signing bytes differ from the verifier")
	}
}

func TestObservePlatformProofRequiresOriginalSourceAndBounds(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	scope := profileSubject{Tenant: "tenant", LiveDigest: testfixture.Digest([]byte("measured"))}
	source := platformMeasurement{"provider", "mode", testfixture.Digest([]byte("booted image"))}
	body, err := json.Marshal(profileStatement[platformMeasurement]{scope, now.Add(-time.Second), now.Add(time.Second), source})
	if err != nil {
		t.Fatal(err)
	}
	envelope := profileEnvelope{body, ed25519.Sign(signer, append([]byte("vetomesh/vm37-observe-evidence/v1/platform\n"), body...))}
	raw, _ := json.Marshal(envelope)
	pin := profileSourcePin{pub, testfixture.Digest(raw), now.Add(-time.Hour), now.Add(time.Hour)}
	v, until, ok := verifyProfileStatement[platformMeasurement]("platform", raw, pin, scope, now, now)
	if !ok || v != source || !until.Equal(now.Add(time.Second)) {
		t.Fatal("valid signed platform evidence unavailable")
	}
	for _, test := range []struct {
		role  string
		at    time.Time
		scope profileSubject
	}{{"backend", now, scope}, {"platform", now.Add(time.Second), scope}, {"platform", now, profileSubject{Tenant: "other"}}} {
		if _, _, ok := verifyProfileStatement[platformMeasurement](test.role, raw, pin, test.scope, now, test.at); ok {
			t.Fatal("wrong role, scope or expiry accepted")
		}
	}
}

func fixtureProfileValues(native []byte) (capabilities.BuildFingerprint, capabilities.CompatibilityDimensions) {
	d := func(ch string) string { return "sha256:" + strings.Repeat(ch, 64) }
	return capabilities.BuildFingerprint{Provider: "fixture-provider", ProviderMode: "fixture-mode", NodeImageDigest: d("1"), Architecture: "amd64", KernelRelease: "fixture-kernel",
			KernelBuildID: strings.Repeat("a", 40), KernelConfigDigest: d("2"), BTFDigest: d("3"), RuntimeBuild: "containerd@v1.2.3", CgroupMode: "v2", CNIBuild: "fixture-cni@1.2.3", CNIMode: "fixture-dataplane", BackendBuildDigest: d("4"), AdapterDigest: d("5"), CompilerDigest: d("6"), NativePayloadDigest: testfixture.Digest(native)},
		capabilities.CompatibilityDimensions{KubernetesVersion: "v1.2.3+k3s1", BackendName: "tetragon", BackendVersion: "v1.8.0", AdapterVersion: "v1.0", WorkloadImageDigest: d("a"), ApplicationBuildID: "fixture-app", StartupGate: "fixture-startup", ActiveLSMChain: []string{"fixture", "bpf"}, PersistentPolicyCapabilities: []string{"fixture-persistence"}}
}

func ReadProfileFixtureNode(t *testing.T, owner, mode string) (InstalledNode, string, time.Time, string, error) {
	t.Helper()
	worker := strings.HasPrefix(mode, "worker-")
	enrollment := tetragon.Enrollment{Owner: owner}
	if worker {
		api := httptest.NewTLSServer(http.NotFoundHandler())
		enrollment.Worker = fixtureWorkerProfile(api.URL, testfixture.Digest(api.Certificate().RawSubjectPublicKeyInfo),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))
		api.Close()
	}
	native, err := enrollment.CompilePolicy()
	if err != nil {
		t.Fatal(err)
	}
	build, dim := fixtureProfileValues(native)
	releaseBuild := build
	if mode == "release-mismatch" {
		releaseBuild.Provider = "other-provider"
	}
	var a testfixture.Audit
	if worker {
		dim.StartupGate, dim.PersistentPolicyCapabilities = "none", []string{"none"}
		a = testfixture.NewObservedWorkerAudit(t, native, releaseBuild, dim)
	} else {
		a = testfixture.NewObservedNodeAudit(t, native, releaseBuild, dim)
	}
	var proofUntil time.Time
	var qualificationDigest string
	makeReady := func(t *testing.T, n *nodeConfig, binding, capability tls.Certificate) func(NodeChallenge) error {
		leaf, _ := pem.Decode(n.ServerCertificate)
		config := func(peer BindingReaderEnrollment, cert tls.Certificate) producerConfig {
			pk, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			return producerConfig{Version: "v1alpha1", ServerIP: "127.0.0.1", ServerName: "127.0.0.1", ServerLeafDigest: testfixture.Digest(leaf.Bytes), K3sDigest: testfixture.Digest([]byte("fixture tool")),
				ServerRoots: n.RuntimeCA, ClientCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), ClientKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
				Peer: peer, PodUID: n.PodUID, ContainerID: n.ContainerID, IntentRevision: n.IntentRevision, Pin: n.Pin}
		}
		bind, cap := config(n.Binding, binding), config(n.Capability, capability)
		final := &finalRegistryDrift{}
		cap.Kubernetes = registryFixtureWithDrift(t, bootFixtureID, "current", final)
		version, _, released := fixtureSensorEndpoint(t, &cap, false)
		cap.Profile = &installedProfile{Profile: observeProfile, Owner: owner, ReaderLeafDigest: cap.ServerLeafDigest, BindingCertificate: binding.Certificate[0], Policy: n.Policy, Publisher: n.Publisher, Attestation: n.Attestation, Sources: map[string]profileSourcePin{}}
		if mode == "foreign-binding" {
			cap.Profile.BindingCertificate = leaf.Bytes
		}
		fact := func(v string) capabilities.HostFact[string] {
			return capabilities.HostFact[string]{State: "OBSERVED", Value: v}
		}
		traceReads := 0
		local := probeHostReads{boot: func() (string, error) { return bootFixtureID, nil }, host: func() (capabilities.HostFacts, string, error) {
			now := time.Now().UTC()
			return capabilities.HostFacts{Scope: "LOCAL_HOST_FACTS", Status: "COMPLETE", StartedAt: now, FinishedAt: now, BootID: fact(bootFixtureID), Architecture: fact("x86_64"), KernelRelease: fact("fixture-kernel"), BTFDigest: fact("sha256:" + strings.Repeat("3", 64)), ActiveLSMs: capabilities.HostFact[[]string]{State: "OBSERVED", Value: []string{"fixture", "bpf"}}}, "sha256:" + strings.Repeat("6", 64), nil
		}, kernel: func() (capabilities.HostFact[string], capabilities.HostFact[string], capabilities.HostFact[string]) {
			return fact(strings.Repeat("a", 40)), fact("sha256:" + strings.Repeat("2", 64)), fact("v2")
		}, tracepoint: func() string {
			traceReads++
			if mode == "stale-local" && traceReads > 1 {
				return "UNAVAILABLE"
			}
			return "VISIBLE"
		}}
		e := cap.Kubernetes.Sensor
		l := profileLive{Build: capabilities.BuildFingerprint{Architecture: build.Architecture, KernelRelease: build.KernelRelease, KernelBuildID: build.KernelBuildID, KernelConfigDigest: build.KernelConfigDigest, BTFDigest: build.BTFDigest, RuntimeBuild: build.RuntimeBuild, CgroupMode: build.CgroupMode, CompilerDigest: build.CompilerDigest, NativePayloadDigest: testfixture.Digest(native)},
			Dimensions: capabilities.CompatibilityDimensions{KubernetesVersion: dim.KubernetesVersion, BackendName: dim.BackendName, BackendVersion: dim.BackendVersion, WorkloadImageDigest: dim.WorkloadImageDigest, ActiveLSMChain: dim.ActiveLSMChain},
			Sensor:     RegistrySensor{Name: "tetragon", Version: "v1.8.0", PodName: e.PodName, PodUID: e.PodUID, ContainerID: e.ContainerID, PodRevision: "50"}, APIKey: cap.Kubernetes.ServerKeyDigest, SensorExecutable: e.ExecutableDigest, Tracepoint: "syscalls/sys_enter_getpid", Sandbox: strings.Repeat("a", 64)}
		signingDomain := "vetomesh/vm37-observe-evidence/v1/"
		if worker {
			w := n.WorkerEnrollment
			l.Sensor.PodName, l.Sensor.PodUID, l.Sensor.ContainerID = w.SensorPodName, w.SensorPodUID, w.SensorContainerID
			l.WorkerSnapshot, l.SensorImage = string(w.SnapshotDigest()), w.Worker.SensorImage
			l.APIKey, l.SensorExecutable = w.Worker.APIServerKeyDigest, w.WorkerSensor.ExecutableDigest
			l.SensorSocketDevice, l.SensorSocketInode = w.WorkerSensor.SocketDevice, w.WorkerSensor.SocketInode
			if mode == "worker-other-socket" {
				l.SensorSocketInode++
			}
			if mode == "worker-other-executable" {
				l.SensorExecutable = testfixture.Digest([]byte("other worker daemon"))
			}
			signingDomain = "vetomesh/enrolled-worker-observe-evidence/v1/"
		}
		live, _ := json.Marshal(l)
		scope := profileSubject{Tenant: "tenant", Cluster: "cluster", Node: nodeFixtureID, Boot: bootFixtureID, Pod: podFixtureID, Slot: "target", Container: "containerd://" + strings.Repeat("b", 64), EnrollmentID: "capability-enrollment", Source: "capability", Epoch: 1, TrustRevision: 1, IntentRevision: 1, Owner: owner,
			Release: capabilityRelease{cap.Pin.Manifest, cap.Pin.Variant, cap.Pin.Record, cap.Pin.Report}, Effect: "OBSERVE", Scope: "NODE_RUNTIME", Operation: "syscalls.sys_enter_getpid", Hook: "sys-enter-getpid", Prototype: "syscalls/sys_enter_getpid (no arguments)", LiveDigest: testfixture.Digest(live)}
		scope.WorkerSnapshot = l.WorkerSnapshot
		now := time.Now().UTC().Truncate(time.Millisecond)
		var prev ed25519.PrivateKey
		sign := func(role string, v any) json.RawMessage {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			sub := scope
			if mode == "wrong-boot" && role == "platform" {
				sub.Boot = "00000000-0000-4000-8000-000000000001"
			}
			if mode == "wrong-target" && role == "application" {
				sub.Container = "containerd://" + strings.Repeat("d", 64)
			}
			if mode == "wrong-operation" && role == "qualification" {
				sub.Operation = "fixture-other"
			}
			if mode == "substituted" && role == "dataplane" {
				pub, key = prev.Public().(ed25519.PublicKey), prev
			}
			if mode == "publisher-key" && role == "qualification" {
				key = a.Layout.PublisherKey
				pub = key.Public().(ed25519.PublicKey)
			}
			prev = key
			expires := now.Add(time.Minute)
			if (mode == "complete" || worker) && role == "adapter" {
				proofUntil = now.Add(4 * time.Second)
				expires = proofUntil
			}
			if mode == "expired" && role == "adapter" {
				expires = now
			}
			body, _ := json.Marshal(profileStatement[any]{sub, now.Add(-time.Second), expires, v})
			raw, _ := json.Marshal(profileEnvelope{body, ed25519.Sign(key, append([]byte(signingDomain+role+"\n"), body...))})
			cap.Profile.Sources[role] = profileSourcePin{pub, testfixture.Digest(raw), now.Add(-time.Hour), now.Add(time.Hour)}
			return raw
		}
		tuple, _ := json.Marshal(struct {
			Build      capabilities.BuildFingerprint
			Dimensions capabilities.CompatibilityDimensions
		}{build, dim})
		report, err := os.ReadFile(filepath.Join(a.Layout.Ref.Layout, "blobs", "sha256", strings.TrimPrefix(n.Pin.Report, "sha256:")))
		if err != nil {
			t.Fatal(err)
		}
		hook := hookMeasurement{TupleDigest: testfixture.Digest(tuple), Hook: "sys-enter-getpid", Result: "OBSERVED", ReportDigest: n.Pin.Report, Report: report, StartupGate: dim.StartupGate, PersistentPolicies: dim.PersistentPolicyCapabilities}
		if mode == "wrong-build" {
			hook.TupleDigest = testfixture.Digest([]byte("other build"))
		}
		if mode == "wrong-report" {
			hook.Report = []byte("unrelated observed report")
			hook.ReportDigest = testfixture.Digest(hook.Report)
		}
		backendImage := sensorAMD64Image
		if worker {
			backendImage = l.SensorImage
		}
		if mode == "conflicting-artifact" {
			backendImage = "different-image"
		}
		set := profileEvidenceSet{sign("platform", platformMeasurement{build.Provider, build.ProviderMode, build.NodeImageDigest}), sign("dataplane", dataplaneMeasurement{"fixture-cni", "1.2.3", build.CNIMode}), sign("backend", backendMeasurement{backendImage, l.SensorExecutable, build.BackendBuildDigest}), sign("adapter", adapterMeasurement{dim.AdapterVersion, build.AdapterDigest}), sign("application", applicationMeasurement{dim.WorkloadImageDigest, dim.ApplicationBuildID}), sign("qualification", hook)}
		if mode == "missing-hook" {
			set.Qualification = nil
		}
		qualificationDigest = testfixture.Digest(set.Qualification)
		if worker {
			n.Profile.Sources = maps.Clone(cap.Profile.Sources)
			return workerFixtureFrames(t, n, binding, capability, l, set, build, dim, proofUntil, qualificationDigest)
		}
		evidence, _ := json.Marshal(set)
		if mode != "legacy-reader" {
			n.Profile = &nodeProfileEnrollment{Profile: observeProfile, Sources: maps.Clone(cap.Profile.Sources)}
		}
		if mode == "reader-withdrawal" {
			delete(n.Profile.Sources, "application")
		}
		return func(ch NodeChallenge) error {
			active := bind
			if ch.Kind == "VMC1" {
				active = cap
			}
			conf, _ := json.Marshal(active)
			body, _ := json.Marshal(ch)
			reads, configReads := 0, 0
			read := func(name string) ([]byte, error) {
				if name == profileEvidenceFile {
					reads++
					if mode == "withdrawn" && reads > 1 {
						return nil, os.ErrNotExist
					}
					return evidence, nil
				}
				configReads++
				if ch.Kind == "VMC1" && configReads == 2 {
					final.armed.Store(true)
				}
				return conf, nil
			}
			done := make(chan error, 1)
			go func() {
				_, err := publishNodeProbe(t.Context(), ch.Kind, bytes.NewReader(body), read, func(context.Context, string) (criCommand, func(), error) {
					base := criFixture("ok")
					return func(args ...string) ([]byte, error) {
						data, err := base(args...)
						if final.sensorReads.Load() > 0 {
							switch mode {
							case "late-target":
								data = bytes.ReplaceAll(data, []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("c", 64)))
							case "late-image":
								data = bytes.ReplaceAll(data, []byte("sha256:"+strings.Repeat("a", 64)), []byte("sha256:"+strings.Repeat("e", 64)))
							}
						}
						return data, err
					}, func() {}, nil
				}, version, local)
				done <- err
			}()
			t.Cleanup(func() {
				err := <-done
				if mode == "late-target" && ch.Kind == "VMC1" {
					if !errors.Is(err, errScope) {
						t.Errorf("changed CRI target yielded %v", err)
					}
				} else if err != nil {
					t.Errorf("installed %s producer: %v", ch.Kind, err)
				}
				if ch.Kind == "VMC1" {
					released()
				}
			})
			return nil
		}
	}
	i, _, err := readFixtureNode(t, a, owner, mode, makeReady)
	return i, testfixture.Digest(native), proofUntil, qualificationDigest, err
}

// Each fixture frame travels over its own enrolled TLS identity. Only the
// acquisition of external runtime and owner evidence is synthetic here.
func workerFixtureFrames(t *testing.T, c *nodeConfig, binding, capability tls.Certificate, live profileLive, evidence profileEvidenceSet, build capabilities.BuildFingerprint, dim capabilities.CompatibilityDimensions, until time.Time, qualification string) func(NodeChallenge) error {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(c.RuntimeCA)
	return func(ch NodeChallenge) error {
		nonce, err := hex.DecodeString(strings.TrimPrefix(ch.IntentDigest, "sha256:"))
		if err != nil {
			return err
		}
		kind, peer, cert := runtimeBindingEvidence, c.Binding, binding
		var payload []byte
		if ch.Kind == "VMC1" {
			kind, peer, cert = runtimeCapabilityEvidence, c.Capability, capability
			body := runtimeCapabilityPayload{
				Effect: domain.Observe, Scope: domain.NodeRuntime, Release: capabilityRelease{c.Pin.Manifest, c.Pin.Variant, c.Pin.Record, c.Pin.Report},
				Build: build, Dimensions: dim, Facts: []capabilities.CapabilityFact{{
					ID: capabilities.FactID{Kind: capabilities.Hook, Name: "sys-enter-getpid"}, State: capabilities.Supported, EvidenceDigest: qualification,
				}},
				Profile: &transferredProfile{BindingLeafDigest: c.Binding.LeafDigest, Live: live, Evidence: evidence},
			}
			payload, err = json.Marshal(body)
			if err != nil {
				return err
			}
		}
		time.Sleep(time.Until(ch.NotBefore))
		now := time.Now().UTC().Truncate(time.Millisecond)
		w := window{now, now, until}
		claim := runtimeFrameClaim{
			scope:    runtimePeerScope{peer.SourceID, peer.TenantID, peer.ClusterUID, peer.NodeUID, peer.BootID, peer.SourceEpoch, kind},
			intent:   intent{ch.IntentRevision, workerChallenge(digest(nonce), c.WorkerEnrollment.SnapshotDigest())},
			workload: runtimeWorkload{c.PodUID, peer.Slot, c.ContainerID},
		}
		wire := encodeProbeFrame(ch.Kind, claim, 1, w, payload)
		go func() {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ch.Address, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}})
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write(wire)
		}()
		return nil
	}
}
