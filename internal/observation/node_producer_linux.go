package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

// Enroll extended negative diagnostics only for this exact receiving TLS leaf.
const sensorReaderProfile = "vmc1-negative-tetragon-v1"

type sensorReaderEnrollment struct {
	Profile, LeafDigest string
	BrokerIdentity      bool `json:",omitempty"`
}

type producerConfig struct {
	Profile                                                    *installedProfile    `json:",omitempty"`
	WorkerEnrollment                                           *tetragon.Enrollment `json:",omitempty"`
	WorkerCRI                                                  *workerCRIEnrollment `json:",omitempty"`
	Version, ServerIP, ServerName, ServerLeafDigest, K3sDigest string
	ServerRoots, ClientCertificate, ClientKey                  []byte
	Peer                                                       BindingReaderEnrollment
	PodUID, ContainerID                                        string
	IntentRevision                                             uint64
	Pin                                                        ReleasePin
	Kubernetes                                                 *registryAPIEnrollment  `json:",omitempty"`
	SensorReader                                               *sensorReaderEnrollment `json:",omitempty"`
	WorkerMeasurementDigest                                    string                  `json:",omitempty"`
}

func probeTracepoint() string {
	f, err := os.OpenFile("/sys/kernel/tracing/events/syscalls/sys_enter_getpid/id", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "UNAVAILABLE"
	}
	defer f.Close()
	var fs syscall.Statfs_t
	if syscall.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.TRACEFS_MAGIC {
		return "UNAVAILABLE"
	}
	raw, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil || len(raw) > 32 {
		return "UNAVAILABLE"
	}
	id, err := strconv.ParseUint(strings.TrimSuffix(string(raw), "\n"), 10, 32)
	if err != nil || id == 0 {
		return "UNAVAILABLE"
	}
	return "VISIBLE"
}

func encodeProbeFrame(magic string, c runtimeFrameClaim, generation uint64, w window, data []byte) []byte {
	be := binary.BigEndian
	b := append([]byte(magic), byte(c.scope.kind))
	b = be.AppendUint64(b, c.scope.sourceEpoch)
	b = be.AppendUint64(b, c.intent.revision)
	b = append(b, c.intent.digest[:]...)
	b = be.AppendUint64(b, generation)
	for _, t := range []time.Time{w.startedAt, w.observedAt, w.expiresAt} {
		b = be.AppendUint64(b, uint64(t.UnixMilli()))
	}
	for _, v := range []string{c.scope.source, c.scope.tenant, c.scope.clusterUID, c.scope.nodeUID, c.scope.bootID, c.workload.podUID, c.workload.containerSlot, c.workload.containerID} {
		b = be.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	b = append(b, data...)
	return append(be.AppendUint32(nil, uint32(len(b))), b...)
}

type preparedProbe struct {
	cri        criSample
	kind       string
	claim      runtimeFrameClaim
	generation uint64
	window     window
	release    capabilityRelease
	gap        *ProbeGap
	sensor     *registrySensorProof
}

func (p *preparedProbe) close() {
	if p.sensor != nil {
		p.sensor.close()
	}
}

// A changed target, node, boot or lease invalidates the combined Kubernetes
// observation. Sensor-only drift leaves the independent target facts available.
func (p *preparedProbe) recheckSensorAPI(ctx context.Context) {
	budget := min(500*time.Millisecond, time.Until(p.window.expiresAt)/2)
	final, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	scopeCurrent, podCurrent := p.sensor.recheck(final)
	m := p.gap.Measurements
	if !scopeCurrent {
		m.Kubernetes = nil
		m.KubernetesStatus = "UNVERIFIED"
	} else if !podCurrent {
		m.Kubernetes.Sensor = nil
	}
}

// Finalize the original measurement window after all external reads. A changed
// optional peer removes just the two backend fields from the authenticated gap.
func (p *preparedProbe) wire() ([]byte, *ProbeGap, error) {
	var data []byte
	if p.gap != nil {
		m := p.gap.Measurements
		if m.Kubernetes != nil && m.Kubernetes.Sensor != nil && !p.sensor.current() {
			m.Kubernetes.Sensor = nil
		}
		p.gap.Missing = m.missing()
		var err error
		data, err = json.Marshal(negativeCapability{p.release, *p.gap})
		if err != nil {
			return nil, nil, err
		}
	}
	return encodeProbeFrame(p.kind, p.claim, p.generation, p.window, data), p.gap, nil
}

type probeHostReads struct {
	boot         func() (string, error)
	host         func() (capabilities.HostFacts, string, error)
	kernel       func() (capabilities.HostFact[string], capabilities.HostFact[string], capabilities.HostFact[string])
	tracepoint   func() string
	hostname     func() (string, error)
	brokerSensor func(context.Context, string, uint32, sensorIdentityScope) (*sensorProof, error)
	workerCRI    func(producerConfig, context.Context, probeHostReads) (criSample, error)
}

func localProbeReads() probeHostReads {
	return probeHostReads{
		boot: capabilities.LocalBootID, host: readLocalNodeHost, kernel: capabilities.LocalRegistryKernel,
		tracepoint: probeTracepoint, hostname: os.Hostname, brokerSensor: acquireSensorIdentity, workerCRI: producerConfig.sampleWorker,
	}
}

func (c producerConfig) prepare(ctx context.Context, ch NodeChallenge, sample func() (criSample, error), version sensorVersionRead, local probeHostReads) (*preparedProbe, error) {
	if ch.Kind != "VMC1" && ch.Kind != "VMR2" {
		return nil, errScope
	}
	id, err := hex.DecodeString(strings.TrimPrefix(ch.IntentDigest, "sha256:"))
	if err != nil || !capabilityDigest.MatchString(ch.IntentDigest) || ch.IntentRevision != c.IntentRevision || ch.NotBefore.IsZero() ||
		time.Until(ch.NotBefore) > time.Second || time.Since(ch.NotBefore) > 10*time.Second {
		return nil, errScope
	}
	if delay := time.Until(ch.NotBefore); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	frameIntent := digest(id)
	return c.observeProbe(ctx, ch.Kind, time.Now(), ch.NotBefore.Add(10*time.Second), &frameIntent, sample, version, local)
}

// A local measurement has no frame intent and cannot supply a VMR2 or VMC1 claim.
func (c producerConfig) observeProbe(ctx context.Context, kind string, start, limit time.Time, frameIntent *digest, sample func() (criSample, error), version sensorVersionRead, local probeHostReads) (_ *preparedProbe, err error) {
	if w := c.WorkerEnrollment; w != nil && !w.GuardsCover(start.UTC(), start.UTC()) {
		return nil, errScope
	}
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil || ts.Nano() <= 0 {
		return nil, errTime
	}
	measured, err := sample()
	if err != nil {
		return nil, err
	}
	e := c.Peer
	if measured.Boot != e.BootID || measured.Pod != c.PodUID || measured.Container != c.ContainerID || e.Slot != "target" {
		return nil, errScope
	}
	p := &preparedProbe{cri: measured, kind: kind, generation: uint64(ts.Nano())}
	if frameIntent != nil {
		evidence := runtimeBindingEvidence
		if kind == "VMC1" {
			evidence = runtimeCapabilityEvidence
		}
		intentDigest := *frameIntent
		if w := c.WorkerEnrollment; w != nil {
			intentDigest = workerChallenge(intentDigest, w.SnapshotDigest())
		}
		p.claim = runtimeFrameClaim{runtimePeerScope{e.SourceID, e.TenantID, e.ClusterUID, e.NodeUID, measured.Boot, e.SourceEpoch, evidence}, intent{c.IntentRevision, intentDigest}, runtimeWorkload{measured.Pod, e.Slot, measured.Container}}
		if !p.claim.validFor(evidence) {
			return nil, errScope
		}
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	var gap *ProbeGap
	if kind == "VMC1" {
		host, compiler, err := local.host()
		if err != nil || host.BootID.Value != measured.Boot {
			return nil, errScope
		}
		m := &RegistryMeasurements{KubernetesStatus: "UNENROLLED"}
		m.KernelBuildID, m.KernelConfigDigest, m.CgroupVersion = local.kernel()
		if c.Kubernetes != nil {
			m.KubernetesStatus = "UNVERIFIED"
			// Reserve time to report the local observations if the API is unavailable.
			apiCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			api := *c.Kubernetes
			if w := c.WorkerEnrollment; w != nil {
				api.worker, api.owner = w.Worker, w.Owner
			}
			if c.SensorReader == nil || c.SensorReader.Profile != sensorReaderProfile || !capabilityDigest.MatchString(c.SensorReader.LeafDigest) ||
				c.SensorReader.LeafDigest != c.ServerLeafDigest || c.WorkerEnrollment != nil && !c.SensorReader.BrokerIdentity {
				api.Sensor = nil
			} else if c.SensorReader.BrokerIdentity {
				version = func(ctx context.Context, sensor registrySensorEnrollment) (*sensorProof, error) {
					return local.brokerSensor(ctx, BrokerSensorIdentityPath, 0, sensorIdentityScope{Peer: c.Peer, PodUID: c.PodUID, ContainerID: c.ContainerID, Sensor: sensor})
				}
			}
			k, proof, err := api.read(apiCtx, e, measured, version)
			cancel()
			if err == nil {
				p.sensor = proof
				m.Kubernetes = k
				m.KubernetesStatus = "OBSERVED"
			}
		}
		again, err := sample()
		if err != nil || again.criIdentity != measured.criIdentity {
			return nil, errScope
		}
		if m.Kubernetes != nil && !again.sameImage(measured) {
			m.Kubernetes.WorkloadImageDigest = ""
		}
		gap = &ProbeGap{Status: "UNKNOWN", Host: host, CompilerDigest: compiler, Runtime: measured.Runtime, Tracepoint: local.tracepoint(), Measurements: m, Missing: m.missing()}
		sel := capabilityRelease{c.Pin.Manifest, c.Pin.Variant, c.Pin.Record, c.Pin.Report}
		if !sel.valid() {
			return nil, errScope
		}
		p.release = sel
		p.gap = gap
	}
	end := time.Now()
	if !end.Before(start.Add(10*time.Second)) || end.UTC().Before(start.UTC()) || !end.Before(e.ExpiresAt) || ctx.Err() != nil {
		return nil, errTime
	}
	until := earlier(limit, e.ExpiresAt)
	if w := c.WorkerEnrollment; w != nil {
		until = earlier(until, w.WorkerGuards.ValidUntil)
	}
	if gap != nil && gap.Measurements.Kubernetes != nil {
		until = earlier(until, gap.Measurements.Kubernetes.LeaseUntil)
	}
	if p.sensor != nil && !p.sensor.validUntil.IsZero() {
		until = earlier(until, p.sensor.validUntil)
	}
	if !end.Before(until) {
		return nil, errTime
	}
	p.window = window{start.UTC(), end.UTC(), until.UTC()}
	return p, nil
}

func (c producerConfig) validWorker(hostname, role string) bool {
	w := c.WorkerEnrollment
	if w.Worker == nil || w.Validate() != nil || w.Worker.LocalHostname != hostname || c.WorkerCRI == nil ||
		c.WorkerCRI.Socket != "/run/vetomesh-cri-read/"+role+"/containerd.sock" || c.K3sDigest != "" ||
		w.NodeUID != c.Peer.NodeUID || w.BootID != c.Peer.BootID || w.PodUID != c.PodUID || w.ContainerID != c.ContainerID {
		return false
	}
	if c.Profile != nil && (!profileMatchesEnrollment(c.Profile.Profile, w) || w.Owner != c.Profile.Owner) {
		return false
	}
	if k := c.Kubernetes; k != nil {
		if k.Origin != w.Worker.APIOrigin || k.ServerKeyDigest != w.Worker.APIServerKeyDigest || !bytes.Equal(k.Roots, w.Worker.APICA) {
			return false
		}
		if s := k.Sensor; s != nil {
			pins := w.WorkerSensor
			if s.PodName != w.SensorPodName || s.PodUID != w.SensorPodUID || s.ContainerID != w.SensorContainerID ||
				s.ExecutableDigest != pins.ExecutableDigest || s.SocketDevice != pins.SocketDevice || s.SocketInode != pins.SocketInode {
				return false
			}
		}
	}
	return true
}

func (c producerConfig) sampleWorker(ctx context.Context, local probeHostReads) (criSample, error) {
	name, err := local.hostname()
	if err != nil || name != c.WorkerEnrollment.Worker.LocalHostname {
		return criSample{}, errScope
	}
	return c.WorkerCRI.sample(ctx, *c.WorkerEnrollment, local.boot)
}

// PublishInstalledProbe measures the enrolled local CRI instance for one
// fresh challenge. No request parameter can supply a path or capability fact.
func PublishInstalledProbe(ctx context.Context, kind string, input io.Reader) (*ProbeGap, error) {
	return publishNodeProbe(ctx, kind, input, nodeinstall.Read, criTool, localSensorVersion, localProbeReads())
}

func publishNodeProbe(ctx context.Context, kind string, input io.Reader, readConfig func(string) ([]byte, error), tool func(context.Context, string) (criCommand, func(), error), version sensorVersionRead, local probeHostReads) (*ProbeGap, error) {
	name := "binding-producer.json"
	role := "binding"
	if kind == "VMC1" {
		name = "capability-producer.json"
		role = "capability"
	} else if kind != "VMR2" {
		return nil, errScope
	}
	raw, err := readConfig(name)
	if err != nil {
		return nil, err
	}
	var c producerConfig
	if issues, err := kjson.UnmarshalStrict(raw, &c); err != nil || len(issues) > 0 || c.Version != "v1alpha1" || !capabilityDigest.MatchString(c.ServerLeafDigest) ||
		c.ServerName == "" || net.ParseIP(c.ServerIP) == nil {
		return nil, errScope
	}
	configDigest := sha256.Sum256(raw)
	if c.WorkerMeasurementDigest != "" {
		c, err = c.loadWorkerMeasurement(kind, readConfig)
		if err != nil {
			return nil, err
		}
	}
	worker := c.WorkerEnrollment
	if worker != nil {
		name, err := local.hostname()
		if err != nil || !c.validWorker(name, role) || c.WorkerMeasurementDigest != "" && !c.validSubjectEnrollment(name, time.Now().UTC()) {
			return nil, errScope
		}
	} else if c.WorkerCRI != nil || !capabilityDigest.MatchString(c.K3sDigest) {
		return nil, errScope
	}
	wire, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(wire) > 4096 {
		return nil, errScope
	}
	var ch NodeChallenge
	if issues, err := kjson.UnmarshalStrict(wire, &ch); err != nil || len(issues) > 0 || ch.Kind != kind {
		return nil, errScope
	}
	host, port, err := net.SplitHostPort(ch.Address)
	if err != nil || !net.ParseIP(host).Equal(net.ParseIP(c.ServerIP)) {
		return nil, errScope
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, errScope
	}
	cert, err := tls.X509KeyPair(c.ClientCertificate, c.ClientKey)
	if err != nil {
		return nil, errRuntimePeer
	}
	if c.Kubernetes != nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if kind != "VMC1" || err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo)) == c.Kubernetes.ServerKeyDigest {
			return nil, errScope
		}
	}
	clientDigest := sha256.Sum256(cert.Certificate[0])
	if c.Peer.LeafDigest != "sha256:"+hex.EncodeToString(clientDigest[:]) {
		return nil, errRuntimePeer
	}
	roots, err := enrolledAPIRoots(c.ServerRoots)
	if err != nil {
		return nil, errRuntimePeer
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var sample func() (criSample, error)
	if worker != nil {
		sample = func() (criSample, error) { return local.workerCRI(c, ctx, local) }
	} else {
		run, closeTool, err := tool(ctx, c.K3sDigest)
		if err != nil {
			return nil, err
		}
		defer closeTool()
		sample = func() (criSample, error) { return sampleCRI(run, local.boot) }
	}
	anchor := time.Now()
	var original []byte
	var evidence profileEvidenceSet
	extended := kind == "VMC1" && c.Profile != nil && profileMatchesEnrollment(c.Profile.Profile, worker)
	if extended {
		original, err = readConfig(profileEvidenceFile)
		extended = err == nil && canonicalProfileJSON(original, &evidence)
	}
	p, err := c.prepare(ctx, ch, sample, version, local)
	if err != nil {
		return nil, err
	}
	defer p.close()
	presented := false
	dial := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: c.ServerName, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		GetClientCertificate: func(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := r.SupportsCertificate(&cert); err != nil {
				return nil, err
			}
			presented = true
			return &cert, nil
		},
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errRuntimePeer
			}
			if c.Kubernetes != nil && fmt.Sprintf("sha256:%x", sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)) == c.Kubernetes.ServerKeyDigest {
				return errRuntimePeer
			}
			d := sha256.Sum256(s.PeerCertificates[0].Raw)
			if "sha256:"+hex.EncodeToString(d[:]) != c.ServerLeafDigest {
				return errRuntimePeer
			}
			return nil
		}}}
	conn, err := dial.DialContext(ctx, "tcp", ch.Address)
	if err != nil {
		return nil, errRuntimePeer
	}
	defer conn.Close()
	if !presented || conn.(*tls.Conn).ConnectionState().DidResume {
		return nil, errRuntimePeer
	}
	if limit, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(limit); err != nil {
			return nil, err
		}
	}
	enrolled := func() bool {
		current, err := readConfig(name)
		return err == nil && configDigest == sha256.Sum256(current) &&
			(c.WorkerMeasurementDigest == "" || workerMeasurementCurrent(readConfig, c.WorkerMeasurementDigest))
	}
	if !enrolled() {
		return nil, errScope
	}
	var body []byte
	until := p.window.expiresAt
	if p.sensor != nil {
		extended, err = p.recheckProfile(ctx, c, sample, local, extended)
		if err != nil {
			return nil, err
		}
		if extended {
			body, until = p.profileFrame(c, evidence, cert, conn.(*tls.Conn).ConnectionState(), profileTime(anchor))
			if len(body) > 0 {
				active, err := readConfig(profileEvidenceFile)
				if err != nil || !bytes.Equal(original, active) {
					body = nil
				}
			}
		}
		if !enrolled() {
			return nil, errScope
		}
	}
	var gap *ProbeGap
	if len(body) == 0 || !p.sensor.current() || !profileTime(anchor).Before(until) {
		if worker != nil {
			again, err := sample()
			if err != nil || again.criIdentity != p.cri.criIdentity || !enrolled() {
				return nil, errScope
			}
			if p.gap != nil && p.gap.Measurements.Kubernetes != nil && !again.sameImage(p.cri) {
				p.gap.Measurements.Kubernetes.WorkloadImageDigest = ""
			}
		}
		body, gap, err = p.wire()
		if err != nil {
			return nil, err
		}
		until = p.window.expiresAt
	}
	if c.WorkerMeasurementDigest != "" && !enrolled() {
		return nil, errScope
	}
	if ctx.Err() != nil || !profileTime(anchor).Before(until) {
		return nil, errTime
	}
	n, err := conn.Write(body)
	if err != nil || n != len(body) {
		return nil, errRuntimeFrame
	}
	return gap, nil
}
