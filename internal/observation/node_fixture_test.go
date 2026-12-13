package observation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

const bootFixtureID = "cccccccc-2222-4333-8444-555555555555"
const podFixtureID = "aaaaaaaa-2222-4333-8444-555555555555"
const nodeFixtureID = "11111111-2222-4333-8444-555555555555"

// NodeFixtureInput replaces only the operating system's configuration and
// host reads. The real T02 verifier and both network intakes run normally.
type NodeFixtureInput struct {
	Host     capabilities.HostFacts
	Compiler string
	Raw      []byte
	Cancel   context.CancelFunc
}

type nodeProducerFixture func(*testing.T, *nodeConfig, tls.Certificate, tls.Certificate) func(NodeChallenge) error

func ReadFixtureNode(t *testing.T, a testfixture.Audit, owner, mode string) (InstalledNode, *NodeFixtureInput, error) {
	return readFixtureNode(t, a, owner, mode, nil)
}
func readFixtureNode(t *testing.T, a testfixture.Audit, owner, mode string, factory nodeProducerFixture) (InstalledNode, *NodeFixtureInput, error) {
	t.Helper()
	container := "containerd://" + strings.Repeat("a", 64)
	if factory != nil {
		container = "containerd://" + strings.Repeat("b", 64)
	}
	node, namespace, pod, nodeLabel, podLabel := "vm37-node", "vm37", "vm37-observer", "vm37-node", "vm37"
	worker := strings.HasPrefix(mode, "worker-")
	if worker {
		node, namespace, pod, nodeLabel, podLabel = "worker-1", "workloads", "fixture-pod", "enrolled-worker", "observe-fixture"
	}
	nodeReservation, podReservation := "", ""
	if worker {
		nodeReservation = fmt.Sprintf(",%q:%q", kubeinventory.WorkerNodeLabel, owner)
		podReservation = fmt.Sprintf(",%q:%q", kubeinventory.WorkerPodLabel, owner)
		if mode == "worker-no-reservation" {
			podReservation = ""
		}
	}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, row := "", ""
		switch r.URL.Path {
		case "/api/v1/namespaces/" + namespace + "/pods":
			if r.Header.Get("Authorization") != "Bearer ptoken" {
				w.WriteHeader(403)
				return
			}
			kind = "PodList"
			row = fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q,"uid":%q,"labels":{"vetomesh-observe":%q%s}},"spec":{"nodeName":%q,"containers":[{"name":"target"}]},"status":{"containerStatuses":[{"name":"target","containerID":%q}]}}`, namespace, pod, podFixtureID, podLabel, podReservation, node, container)
			if mode == "extra-target" || mode == "worker-extra-target" {
				row += "," + strings.NewReplacer(pod, "other", podFixtureID, "another-uid", container, "containerd://different").Replace(row)
			}
		case "/api/v1/nodes":
			if r.Header.Get("Authorization") != "Bearer ntoken" {
				w.WriteHeader(403)
				return
			}
			kind = "NodeList"
			row = fmt.Sprintf(`{"metadata":{"name":%q,"uid":%q,"labels":{"kubernetes.io/hostname":%q%s}},"status":{"nodeInfo":{"bootID":%q}}}`, node, nodeFixtureID, nodeLabel, nodeReservation, bootFixtureID)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") == "true" {
			w.WriteHeader(200)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":"73"},"items":[%s]}`, kind, row)
	}))
	t.Cleanup(api.Close)
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	roots, serverCert, serverKey, bindingCert, capCert := nodeFixtureCertificates(t, mode == "shared-key")
	makeEnrollment := func(name string, cert tls.Certificate) BindingReaderEnrollment {
		return BindingReaderEnrollment{SourceID: name, TenantID: "tenant", ClusterUID: "cluster", NodeUID: nodeFixtureID, BootID: bootFixtureID, SourceEpoch: 1, EnrollmentID: name + "-enrollment", EndpointID: name, PeerURI: "spiffe://lab.test/" + name, LeafDigest: testfixture.Digest(cert.Certificate[0]), TrustRevision: 1, ExpiresAt: time.Now().UTC().Add(time.Hour), Slot: "target"}
	}
	sig := a.Layout.Snapshot(t, time.Now())
	e := a.Release.Evidence()
	ref := a.Release.Reference()
	c := nodeConfig{
		Version: "v1alpha1", Owner: owner, Revision: 1, IntentRevision: 1,
		IntentDigest: testfixture.Digest([]byte("vm37 intent")), Layout: a.Layout.Ref.Layout,
		Origin: api.URL, PodUID: podFixtureID, ContainerID: container, Listen: "127.0.0.1:0",
		PodToken: "ptoken", NodeToken: "ntoken",
		KubernetesCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
		RuntimeCA:    roots, ServerCertificate: serverCert, ServerKey: serverKey,
		Policy: sig.Policy, Publisher: sig.Publisher, Attestation: sig.Attestation,
		Binding: makeEnrollment("binding", bindingCert), Capability: makeEnrollment("capability", capCert),
		Pin: ReleasePin{ref.GetRegistry(), ref.GetRepository(), ref.GetDigest(), e.PolicyDigest,
			e.AttestationDigest, e.EvidenceDigest, "safe-fixture", "exact-fixture", 1},
		Build: a.Build,
	}
	if worker {
		apiKey := testfixture.Digest(api.Certificate().RawSubjectPublicKeyInfo)
		if mode == "worker-other-api-key" {
			apiKey = testfixture.Digest([]byte("other serving key"))
		}
		c.WorkerEnrollment = &tetragon.Enrollment{
			Owner: owner, NodeUID: nodeFixtureID, BootID: bootFixtureID, PodUID: podFixtureID, ContainerID: container,
			SensorPodName: "sensor-pod", SensorPodUID: "bbbbbbbb-2222-4333-8444-555555555555",
			SensorContainerID: "containerd://" + strings.Repeat("d", 64),
			Worker:            fixtureWorkerProfile(api.URL, apiKey, c.KubernetesCA),
			WorkerSensor:      &tetragon.WorkerSensorPins{ExecutableDigest: testfixture.Digest([]byte("worker daemon")), SocketDevice: 1, SocketInode: 2},
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		if mode == "worker-expired-guard" {
			now = now.Add(-time.Hour)
		}
		guards := &tetragon.WorkerScopeGuards{
			NodePolicyUID: "61000000-0000-4000-8000-000000000001", NodeBindingUID: "61000000-0000-4000-8000-000000000002",
			PodPolicyUID: "61000000-0000-4000-8000-000000000003", PodBindingUID: "61000000-0000-4000-8000-000000000004",
			PublicKey: pub, NotBefore: now.Add(-time.Minute), ValidUntil: now.Add(15 * time.Minute),
		}
		c.WorkerEnrollment.WorkerGuards = guards
		statement, err := c.WorkerEnrollment.ScopeGuardStatement()
		if err != nil {
			t.Fatal(err)
		}
		guards.Signature = ed25519.Sign(key, statement)
		c.Profile = &nodeProfileEnrollment{Profile: workerObserveProfile}
	}
	hostString := func(s string) capabilities.HostFact[string] {
		return capabilities.HostFact[string]{State: "OBSERVED", Value: s}
	}
	host := capabilities.HostFacts{Status: "COMPLETE", BootID: hostString(bootFixtureID), Architecture: hostString("x86_64"), KernelRelease: hostString(a.Build.KernelRelease), BTFDigest: hostString(a.Build.BTFDigest), ActiveLSMs: capabilities.HostFact[[]string]{State: "OBSERVED", Value: a.Dimensions.ActiveLSMChain}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	input := &NodeFixtureInput{host, a.Build.CompilerDigest, raw, stop}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(roots)
	ready := func(ch NodeChallenge) error {
		kind, name, cert := runtimeBindingEvidence, "binding", bindingCert
		if ch.Kind == "VMC1" {
			kind, name, cert = runtimeCapabilityEvidence, "capability", capCert
		}
		id, err := hex.DecodeString(strings.TrimPrefix(ch.IntentDigest, "sha256:"))
		if err != nil {
			return err
		}
		attemptDigest := digest(id)
		if worker && mode != "worker-other-snapshot" {
			attemptDigest = workerChallenge(attemptDigest, c.WorkerEnrollment.SnapshotDigest())
		}
		claim := runtimeFrameClaim{runtimePeerScope{name, "tenant", "cluster", nodeFixtureID, bootFixtureID, 1, kind}, intent{ch.IntentRevision, attemptDigest}, runtimeWorkload{podFixtureID, "target", container}}
		time.Sleep(time.Until(ch.NotBefore))
		now := time.Now().UTC().Truncate(time.Millisecond)
		w := window{now, now, now.Add(time.Minute)}
		body := frameBody(claim, 1, w, "VMR2")
		if kind == runtimeCapabilityEvidence {
			state := capabilities.Supported
			if mode == "missing-hook" {
				state = capabilities.Unsupported
			}
			p := runtimeCapabilityPayload{Effect: domain.Observe, Scope: domain.NodeRuntime, Release: capabilityRelease{c.Pin.Manifest, c.Pin.Variant, c.Pin.Record, c.Pin.Report}, Build: a.Build, Dimensions: a.Dimensions, Facts: []capabilities.CapabilityFact{{ID: capabilities.FactID{Kind: capabilities.Hook, Name: "sys-enter-getpid"}, State: state, EvidenceDigest: c.Pin.Report}}}
			if mode == "unobserved-hook" {
				p.Facts[0].ID.Name = "another-hook"
			}
			if mode == "forged-profile" {
				p.Profile = &transferredProfile{BindingLeafDigest: c.Binding.LeafDigest}
			}
			body = capabilityBody(t, claim, 1, w, p)
			if mode == "negative-capability" || worker {
				host.Scope = "LOCAL_HOST_FACTS"
				host.StartedAt = now
				host.FinishedAt = now
				n, err := json.Marshal(negativeCapability{p.Release, ProbeGap{Status: "UNKNOWN", Host: host,
					Runtime: "containerd@v1", CompilerDigest: a.Build.CompilerDigest, Tracepoint: "UNAVAILABLE", Missing: platformDimensions}})
				if err != nil {
					t.Fatal(err)
				}
				body = encodeFixtureNegative(claim, w, n)
			}
		}
		wire := append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
		go func() {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second * 3}, "tcp", ch.Address, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}})
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write(wire)
		}()
		return nil
	}
	if factory != nil {
		legacyReady := ready
		installedReady := factory(t, &c, bindingCert, capCert)
		ready = func(ch NodeChallenge) error {
			if ch.Kind == "VMC1" && (mode == "legacy-for-new" || mode == "forged-profile") {
				return legacyReady(ch)
			}
			return installedReady(ch)
		}
		input.Raw, err = json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
	}
	i, err := readNodeInstallation(ctx, ready, func() ([]byte, error) { return input.Raw, nil }, func() (capabilities.HostFacts, string, error) { return input.Host, input.Compiler, nil }, func() (string, error) { return "fixture-worker", nil })
	return i, input, err
}

func fixtureWorkerProfile(origin, key string, ca []byte) *tetragon.WorkerProfile {
	return &tetragon.WorkerProfile{
		Version: tetragon.WorkerProfileVersion, LocalHostname: "fixture-worker", NodeName: "worker-1", NodeHostnameLabel: "enrolled-worker",
		WorkloadNamespace: "workloads", WorkloadPodName: "fixture-pod", WorkloadLabel: "observe-fixture",
		WorkloadImage:   "repo.test/fixture@sha256:" + strings.Repeat("a", 64),
		SensorNamespace: "sensors", SensorImage: "repo.test/tetragon@sha256:" + strings.Repeat("b", 64),
		APIOrigin: origin, APIServerKeyDigest: key, APICA: ca,
	}
}

func nodeFixtureCertificates(t *testing.T, shared bool) ([]byte, []byte, []byte, tls.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	caPub, caKey := newKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	makePEM := func(leaf, parent *x509.Certificate, pub ed25519.PublicKey, key ed25519.PrivateKey) []byte {
		raw, err := x509.CreateCertificate(rand.Reader, leaf, parent, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	}
	root := makePEM(ca, ca, caPub, caKey)
	var server, key []byte
	var peers []tls.Certificate
	var priorPub ed25519.PublicKey
	var priorPriv ed25519.PrivateKey
	for idx, name := range []string{"server", "binding", "capability"} {
		pub, priv := newKey()
		if idx == 1 {
			priorPub, priorPriv = pub, priv
		}
		if idx == 2 && shared {
			pub, priv = priorPub, priorPriv
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(idx + 2)), KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		if idx == 0 {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			leaf.URIs = []*url.URL{{Scheme: "spiffe", Host: "lab.test", Path: "/" + name}}
		}
		cert := makePEM(leaf, ca, pub, caKey)
		pk, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
		if idx == 0 {
			server, key = cert, p
			continue
		}
		pair, err := tls.X509KeyPair(cert, p)
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, pair)
	}
	return root, server, key, peers[0], peers[1]
}

func encodeFixtureNegative(claim runtimeFrameClaim, w window, payload []byte) []byte {
	header := frameBody(claim, 1, w, "VMR2")
	copy(header, "VMC1")
	return append(header, payload...)
}
