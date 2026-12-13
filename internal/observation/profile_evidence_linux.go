package observation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

func (cfg *installedProfile) authorities(c producerConfig, client, receiver *x509.Certificate, now time.Time) (time.Time, bool) {
	if cfg == nil || !profileMatchesEnrollment(cfg.Profile, c.WorkerEnrollment) || cfg.ReaderLeafDigest != c.ServerLeafDigest || c.SensorReader == nil || c.SensorReader.Profile != sensorReaderProfile ||
		c.SensorReader.LeafDigest != c.ServerLeafDigest || c.Kubernetes == nil || c.Kubernetes.Sensor == nil || len(cfg.Sources) != len(profileRoles) {
		return time.Time{}, false
	}
	if c.WorkerEnrollment != nil && !c.SensorReader.BrokerIdentity {
		return time.Time{}, false
	}
	binding, err := x509.ParseCertificate(cfg.BindingCertificate)
	if err != nil || binding.IsCA || now.Before(binding.NotBefore) || !now.Before(binding.NotAfter) {
		return time.Time{}, false
	}
	signed, err := signatures.Verify(strings.TrimPrefix(c.Pin.Registry, "https://")+"/"+c.Pin.Repository, c.Pin.Manifest, cfg.Policy, cfg.Publisher, cfg.Attestation, now)
	if err != nil || signed.PolicyDigest != c.Pin.Policy || signed.AttestationDigest != c.Pin.Attestation || signed.EvidenceDigest != c.Pin.Report {
		return time.Time{}, false
	}
	if !separateProfileAuthorities(c.WorkerEnrollment, cfg.Sources, signed, profileDigest(binding.RawSubjectPublicKeyInfo), profileDigest(client.RawSubjectPublicKeyInfo), profileDigest(receiver.RawSubjectPublicKeyInfo), c.Kubernetes.ServerKeyDigest) {
		return time.Time{}, false
	}
	return earlier(binding.NotAfter, earlier(signed.ValidUntil, signed.RevocationNextUpdate)), true
}

func (p *preparedProbe) liveProfile(c producerConfig) (profileLive, profileSubject, bool) {
	var l profileLive
	var subject profileSubject
	if c.Profile == nil || p.sensor == nil || p.gap == nil || p.gap.Measurements.Kubernetes == nil || p.gap.Measurements.Kubernetes.Sensor == nil {
		return l, subject, false
	}
	g := p.gap
	h, m := g.Host, g.Measurements
	k := m.Kubernetes
	if h.Scope != "LOCAL_HOST_FACTS" || h.Status != "COMPLETE" || h.BootID.State != "OBSERVED" || h.BootID.Value != c.Peer.BootID || h.Architecture.State != "OBSERVED" ||
		h.Architecture.Value != "x86_64" && h.Architecture.Value != "amd64" || h.KernelRelease.State != "OBSERVED" || h.BTFDigest.State != "OBSERVED" || h.ActiveLSMs.State != "OBSERVED" ||
		m.KernelBuildID.State != "OBSERVED" || m.KernelConfigDigest.State != "OBSERVED" || m.CgroupVersion.State != "OBSERVED" || g.Tracepoint != "VISIBLE" ||
		k.WorkloadImageDigest == "" || p.cri.ImageDigest != k.WorkloadImageDigest || !m.valid(p.window) ||
		!tetragon.ValidObservationTarget(c.Profile.Owner, c.Peer.NodeUID, c.Peer.BootID, c.PodUID, c.ContainerID) {
		return l, subject, false
	}
	enrollment := tetragon.Enrollment{Owner: c.Profile.Owner}
	if c.WorkerEnrollment != nil {
		enrollment = *c.WorkerEnrollment
	}
	raw, err := enrollment.CompilePolicy()
	if err != nil {
		return l, subject, false
	}
	l = profileLive{Build: capabilities.BuildFingerprint{Architecture: "amd64", KernelRelease: h.KernelRelease.Value, KernelBuildID: m.KernelBuildID.Value, KernelConfigDigest: m.KernelConfigDigest.Value,
		BTFDigest: h.BTFDigest.Value, RuntimeBuild: g.Runtime, CgroupMode: m.CgroupVersion.Value, CompilerDigest: g.CompilerDigest, NativePayloadDigest: profileDigest(raw)},
		Dimensions: capabilities.CompatibilityDimensions{KubernetesVersion: k.APIServerVersion, BackendName: k.Sensor.Name, BackendVersion: k.Sensor.Version, WorkloadImageDigest: k.WorkloadImageDigest, ActiveLSMChain: h.ActiveLSMs.Value},
		Sensor:     *k.Sensor, APIKey: k.ServerKeyDigest, SensorExecutable: c.Kubernetes.Sensor.ExecutableDigest, Tracepoint: "syscalls/sys_enter_getpid", Sandbox: p.cri.Sandbox, ContainerAttempt: p.cri.ContainerAttempt, SandboxAttempt: p.cri.SandboxAttempt}
	if w := c.WorkerEnrollment; w != nil {
		if k.WorkloadImageDigest != imageManifest(w.Worker.WorkloadImage) {
			return profileLive{}, subject, false
		}
		l.WorkerSnapshot, l.SensorImage = string(w.SnapshotDigest()), w.Worker.SensorImage
		l.WorkloadImageReport = p.cri.ImageReport
		l.SensorSocketDevice, l.SensorSocketInode = c.Kubernetes.Sensor.SocketDevice, c.Kubernetes.Sensor.SocketInode
	}
	subject = observedSubject(l, c.Peer, runtimeWorkload{p.cri.Pod, c.Peer.Slot, p.cri.Container}, c.IntentRevision, c.Profile.Owner, p.release)
	return l, subject, true
}

func (p *preparedProbe) assembled(c producerConfig, set profileEvidenceSet, now time.Time) (runtimeCapabilityPayload, time.Time, bool) {
	l, s, ok := p.liveProfile(c)
	if !ok {
		return runtimeCapabilityPayload{}, time.Time{}, false
	}
	out, until, ok := assembleObservedProfile(l, s, c.Profile.Sources, set, runtimeBoundFrame{claim: p.claim, window: p.window}, now)
	if ok {
		out.Profile = &transferredProfile{profileDigest(c.Profile.BindingCertificate), l, set}
	}
	return out, until, ok
}

// Bound every original expiry by both wall time and elapsed time since the
// active evidence was first read. A clock correction cannot extend a grant.
func profileTime(anchor time.Time) time.Time {
	now := time.Now()
	elapsed := anchor.UTC().Add(now.Sub(anchor))
	if now.UTC().After(elapsed) {
		return now.UTC()
	}
	return elapsed
}

func (p *preparedProbe) recheckProfile(ctx context.Context, c producerConfig, sample func() (criSample, error), local probeHostReads, extended bool) (bool, error) {
	p.recheckSensorAPI(ctx)
	if !extended || p.gap.Measurements.Kubernetes == nil || p.gap.Measurements.Kubernetes.Sensor == nil {
		return false, nil
	}
	// Recheck the exact CRI target and image after the last remote read.
	return p.sameProfileHost(c, sample, local)
}

func (p *preparedProbe) sameProfileHost(c producerConfig, sample func() (criSample, error), local probeHostReads) (bool, error) {
	again, err := sample()
	if err != nil || again.criIdentity != p.cri.criIdentity {
		return false, errScope
	}
	if !again.sameImage(p.cri) {
		p.gap.Measurements.Kubernetes.WorkloadImageDigest = ""
		return false, nil
	}
	host, compiler, err := local.host()
	build, config, cgroup := local.kernel()
	m := p.gap.Measurements
	if err != nil || host.BootID.Value != c.Peer.BootID {
		return false, errScope
	}
	h := p.gap.Host
	return host.Status == "COMPLETE" && host.BootID == h.BootID && host.Architecture == h.Architecture && host.KernelRelease == h.KernelRelease && host.BTFDigest == h.BTFDigest && host.ActiveLSMs.State == h.ActiveLSMs.State && slices.Equal(host.ActiveLSMs.Value, h.ActiveLSMs.Value) && compiler == p.gap.CompilerDigest && build == m.KernelBuildID && config == m.KernelConfigDigest && cgroup == m.CgroupVersion && local.tracepoint() == p.gap.Tracepoint, nil
}

func (p *preparedProbe) profileFrame(c producerConfig, set profileEvidenceSet, cert tls.Certificate, state tls.ConnectionState, now time.Time) ([]byte, time.Time) {
	client, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || len(state.PeerCertificates) == 0 {
		return nil, time.Time{}
	}
	receiver := state.PeerCertificates[0]
	trustUntil, ok := c.Profile.authorities(c, client, receiver, now)
	if !ok {
		return nil, time.Time{}
	}
	payload, until, ok := p.assembled(c, set, now)
	if !ok {
		return nil, time.Time{}
	}
	w := p.window
	w.expiresAt = earlier(until, earlier(trustUntil, earlier(client.NotAfter, receiver.NotAfter))).Truncate(time.Millisecond)
	if !now.Before(w.expiresAt) {
		return nil, time.Time{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, time.Time{}
	}
	wire := encodeProbeFrame(p.kind, p.claim, p.generation, w, raw)
	if len(wire) > capabilityFrameMaxBytes+4 {
		return nil, time.Time{}
	}
	return wire, w.expiresAt
}
