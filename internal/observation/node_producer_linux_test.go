package observation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

func (c producerConfig) capture(ctx context.Context, ch NodeChallenge, run criCommand) ([]byte, *ProbeGap, error) {
	return c.captureWithSensor(ctx, ch, run, localSensorVersion)
}

func (c producerConfig) captureWithSensor(ctx context.Context, ch NodeChallenge, run criCommand, version sensorVersionRead) ([]byte, *ProbeGap, error) {
	local := localProbeReads()
	p, err := c.prepare(ctx, ch, func() (criSample, error) { return sampleCRI(run, local.boot) }, version, local)
	if err != nil {
		return nil, nil, err
	}
	defer p.close()
	if p.sensor != nil {
		p.recheckSensorAPI(ctx)
	}
	return p.wire()
}

func criFixture(mode string) criCommand {
	sandbox := criRow{ID: strings.Repeat("a", 64), State: "SANDBOX_READY", Metadata: criMeta{Name: "vm37-observer", Namespace: "vm37", UID: podFixtureID}}
	container := criRow{ID: strings.Repeat("b", 64), State: "CONTAINER_RUNNING", ImageRef: "registry.example.invalid/workload@sha256:" + strings.Repeat("a", 64), Metadata: criMeta{Name: "target"}, PodSandboxID: sandbox.ID}
	sample := 0
	return func(args ...string) ([]byte, error) {
		switch args[0] {
		case "version":
			sample++
			if mode == "image-drift" && sample > 1 {
				container.ImageRef = "other.example.invalid/image@sha256:" + strings.Repeat("e", 64)
			}
			return []byte("RuntimeName: containerd\nRuntimeVersion: v1.2.3\n"), nil
		case "pods":
			return json.Marshal(map[string]any{"items": []criRow{sandbox}})
		case "ps":
			listed := container
			if mode == "image-omit-list" {
				listed.ImageRef = ""
			}
			cs := []criRow{listed}
			if mode == "extra" {
				cs = append(cs, container)
			}
			return json.Marshal(map[string]any{"containers": cs})
		case "inspect":
			if mode == "restart" {
				container.Metadata.Attempt++
			}
			inspected := container
			switch mode {
			case "image-prefix":
				inspected.ImageRef = "docker-pullable://" + container.ImageRef
			case "image-omit-status":
				inspected.ImageRef = ""
			case "image-conflict":
				inspected.ImageRef = "registry.example.invalid/workload@sha256:" + strings.Repeat("e", 64)
			}
			return json.Marshal(map[string]any{"status": inspected})
		case "inspectp":
			return json.Marshal(map[string]any{"status": sandbox})
		}
		return nil, errors.New("unexpected CRI operation")
	}
}

func TestProducerReportsRealLocalKernelAndFixtureCRI(t *testing.T) {
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	c := producerConfig{IntentRevision: 1, PodUID: podFixtureID, ContainerID: "containerd://" + strings.Repeat("b", 64),
		Peer: BindingReaderEnrollment{SourceID: "local", TenantID: "t", ClusterUID: "c", NodeUID: nodeFixtureID, BootID: boot, SourceEpoch: 1, Slot: "target", ExpiresAt: time.Now().Add(time.Hour)},
		Pin:  ReleasePin{Manifest: "sha256:" + strings.Repeat("a", 64), Report: "sha256:" + strings.Repeat("b", 64), Variant: "vm37", Record: "vm37"}}
	for _, kind := range []string{"VMR2", "VMC1"} {
		ch := NodeChallenge{Kind: kind, BindingReadChallenge: BindingReadChallenge{NotBefore: time.Now().Add(-time.Millisecond)}, IntentRevision: 1, IntentDigest: "sha256:" + strings.Repeat("c", 64)}
		wire, gap, err := c.capture(t.Context(), ch, criFixture("ok"))
		if err != nil || len(wire) < 4 || int(binary.BigEndian.Uint32(wire)) != len(wire)-4 {
			t.Fatalf("%s: %v", kind, err)
		}
		if kind == "VMR2" {
			fr, ok := decodeRuntimeBindingFrame(wire[4:])
			if !ok || fr.claim.workload.containerID != c.ContainerID || fr.claim.scope.bootID != boot || gap != nil {
				t.Fatal("unbound CRI frame")
			}
		} else {
			fr, data, ok := decodeRuntimeHeader(wire[4:], runtimeCapabilityEvidence)
			if !ok {
				t.Fatal("invalid VMC1 header")
			}
			selected := capabilityRelease{c.Pin.Manifest, c.Pin.Variant, c.Pin.Record, c.Pin.Report}
			parsed, ok := decodeNegative(data, fr, selected)
			if !ok || parsed.Gap.Runtime != "containerd@v1.2.3" || parsed.Gap.Host.BootID.Value != boot || len(parsed.Gap.Missing) == 0 || gap.CompilerDigest != parsed.Gap.CompilerDigest {
				t.Fatal("incomplete diagnostic")
			}
			if _, ok := decodeRuntimeCapabilityPayload(fr, data); ok {
				t.Fatal("negative report authorized support")
			}
			if _, ok := decodeNegative(bytes.Replace(data, []byte(`"UNKNOWN"`), []byte(`"SUPPORTED"`), 1), fr, selected); ok {
				t.Fatal("negative status escalation")
			}
		}
		for _, mode := range []string{"extra", "restart"} {
			if _, _, err := c.capture(t.Context(), ch, criFixture(mode)); err == nil {
				t.Fatalf("accepted %s", mode)
			}
		}
	}
}

func TestInstalledProbePublishesMeasuredFrameOverPinnedTLS(t *testing.T) {
	boot, err := capabilities.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	root, serverPEM, serverKey, bindingCert, capCert := nodeFixtureCertificates(t, false)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(root)
	server, err := tls.X509KeyPair(serverPEM, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	modes := []string{"VMR2", "VMC1", "VMR2-oneway", "VMC1-oneway", "VMC1-rotated", "VMC1-sensor-credential", "VMC1-sensor-current", "VMC1-sensor-cri-rotate", "VMC1-sensor-final-rotate", "VMC1-sensor-abort", "VMC1-sensor-wrong-exe", "VMC1-sensor-final-revision", "VMC1-sensor-final-deleted", "VMC1-sensor-final-node", "VMC1-sensor-final-owner", "VMC1-sensor-final-credential"}
	for _, kind := range []string{"VMR2", "VMC1"} {
		for _, variant := range []string{"image-prefix", "image-omit-status", "image-omit-list", "image-conflict", "image-drift"} {
			modes = append(modes, kind+"-"+variant)
		}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			kind, variant, _ := strings.Cut(mode, "-")
			oneway, rotated := variant == "oneway", variant == "rotated" || variant == "sensor-credential" || variant == "sensor-abort" || variant == "sensor-final-credential"
			auth := tls.RequireAndVerifyClientCert
			if oneway {
				auth = tls.NoClientCert
			}
			client := bindingCert
			name := "binding-producer.json"
			if kind == "VMC1" {
				client = capCert
				name = "capability-producer.json"
			}
			pk, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: roots, ClientAuth: auth, MinVersion: tls.VersionTLS13})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			type result struct {
				body []byte
				leaf string
				err  error
			}
			got := make(chan result, 1)
			go func() {
				c, err := l.Accept()
				if err != nil {
					got <- result{err: err}
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				body, err := io.ReadAll(io.LimitReader(c, capabilityFrameMaxBytes+5))
				if err != nil {
					got <- result{err: err}
					return
				}
				leaf := ""
				if peers := c.(*tls.Conn).ConnectionState().PeerCertificates; len(peers) > 0 {
					leaf = testfixture.Digest(peers[0].Raw)
				}
				got <- result{body, leaf, nil}
			}()
			pin := testfixture.Digest([]byte("exact"))
			cfg := producerConfig{Version: "v1alpha1", ServerIP: "127.0.0.1", ServerName: "127.0.0.1", ServerLeafDigest: testfixture.Digest(server.Certificate[0]), K3sDigest: pin,
				ServerRoots: root, ClientCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}), ClientKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
				Peer:   BindingReaderEnrollment{LeafDigest: testfixture.Digest(client.Certificate[0]), SourceID: "local", TenantID: "t", ClusterUID: "c", NodeUID: nodeFixtureID, BootID: boot, SourceEpoch: 1, Slot: "target", ExpiresAt: time.Now().Add(time.Hour)},
				PodUID: podFixtureID, ContainerID: "containerd://" + strings.Repeat("b", 64), IntentRevision: 1, Pin: ReleasePin{Manifest: pin, Report: pin, Variant: "vm37", Record: "vm37"}}
			final := &finalRegistryDrift{mode: variant}
			if kind == "VMC1" {
				cfg.Kubernetes = registryFixtureWithDrift(t, boot, "current", final)
				if variant == "sensor-credential" {
					cfg.Kubernetes.Sensor = &registrySensorEnrollment{PodName: "tet-sensor", PodUID: "fe84059f-155f-4bb3-89d9-69a6648d2256", ContainerID: "containerd://" + strings.Repeat("d", 64), SocketDevice: ^uint64(0), SocketInode: 1}
				}
			}
			version := sensorVersionRead(localSensorVersion)
			var rotate, checkRelease func()
			if strings.HasPrefix(variant, "sensor-") && variant != "sensor-credential" {
				version, rotate, checkRelease = fixtureSensorEndpoint(t, &cfg, variant == "sensor-wrong-exe")
			}
			reads := 0
			wire, _ := json.Marshal(NodeChallenge{Kind: kind, BindingReadChallenge: BindingReadChallenge{Address: l.Addr().String(), NotBefore: time.Now()}, IntentRevision: 1, IntentDigest: pin})
			_, err = publishNodeProbe(t.Context(), kind, bytes.NewReader(wire), func(n string) ([]byte, error) {
				if n != name {
					t.Fatal(n)
				}
				reads++
				if reads == 2 {
					final.armed.Store(true)
				}
				if variant == "sensor-final-rotate" && reads == 2 {
					rotate()
				}
				if variant == "sensor-credential" && reads > 1 {
					cfg.Kubernetes.Bearer = "rotated"
				} else if variant == "sensor-final-credential" {
					if reads > 2 {
						cfg.Kubernetes.Bearer = "rotated"
					}
				} else if rotated && reads > 1 {
					cfg.Peer.SourceEpoch++
				}
				return json.Marshal(cfg)
			}, func(context.Context, string) (criCommand, func(), error) {
				run := criFixture(variant)
				count := 0
				return func(args ...string) ([]byte, error) {
					if args[0] == "version" {
						count++
						if variant == "sensor-cri-rotate" && count == 2 {
							rotate()
						}
					}
					return run(args...)
				}, func() {}, nil
			}, version, localProbeReads())
			if checkRelease != nil {
				checkRelease()
			}
			if rotated {
				reply := <-got
				if err == nil || len(reply.body) != 0 {
					t.Fatal("rotated enrollment sent evidence")
				}
				return
			}
			if oneway {
				reply := <-got
				if err == nil || reply.err != nil || len(reply.body) != 0 || reply.leaf != "" {
					t.Fatalf("one-way TLS received %d measurement bytes: send=%v receive=%v", len(reply.body), err, reply.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			reply := <-got
			if reply.err != nil || reply.leaf != cfg.Peer.LeafDigest || len(reply.body) < 8 || string(reply.body[4:8]) != kind {
				t.Fatalf("measured TLS frame: %v", reply.err)
			}
			if kind == "VMC1" {
				fr, raw, ok := decodeRuntimeHeader(reply.body[4:], runtimeCapabilityEvidence)
				if !ok {
					t.Fatal("header")
				}
				partial, ok := decodeNegative(raw, fr, capabilityRelease{pin, "vm37", "vm37", pin})
				if variant == "sensor-final-revision" || variant == "sensor-final-deleted" || variant == "sensor-final-owner" {
					if n := final.sensorReads.Load(); n != 1 {
						t.Fatalf("final sensor Pod GETs %d, want one", n)
					}
				}
				if variant == "sensor-final-node" {
					if !ok || partial.Gap.Status != "UNKNOWN" || partial.Gap.Measurements.Kubernetes != nil || partial.Gap.Measurements.KubernetesStatus != "UNVERIFIED" || !slices.Contains(partial.Gap.Missing, "kubernetesVersion") || !slices.Contains(partial.Gap.Missing, "backendName") {
						t.Fatal("changed boot retained scoped API evidence")
					}
					return
				}
				if !ok || partial.Gap.Measurements.Kubernetes == nil || partial.Gap.Measurements.Kubernetes.APIServerVersion != "v1.2.3+k3s1" {
					t.Fatal("installed writer lost measured API and CRI evidence")
				}
				if checkRelease != nil {
					wantSensor := variant == "sensor-current"
					if (partial.Gap.Measurements.Kubernetes.Sensor != nil) != wantSensor || slices.Contains(partial.Gap.Missing, "backendVersion") == wantSensor || slices.Contains(partial.Gap.Missing, "backendName") == wantSensor || partial.Gap.Status != "UNKNOWN" {
						t.Fatal("stale backend identity or changed diagnostic strength")
					}
				}
				want := ""
				if variant == "" || variant == "image-prefix" || checkRelease != nil {
					want = "sha256:" + strings.Repeat("a", 64)
				}
				if got := partial.Gap.Measurements.Kubernetes.WorkloadImageDigest; got != want || slices.Contains(partial.Gap.Missing, "workloadImageDigest") != (want == "") {
					t.Fatalf("workload image %q, want %q", got, want)
				}
			}
		})
	}
}
