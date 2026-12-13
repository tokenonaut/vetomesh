package observation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

const sensorAMD64Image = "quay.io/cilium/tetragon@sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f"
const observeProfile = "vm37-observe-profile-v1"
const workerObserveProfile = "enrolled-worker-observe-profile-v1"
const profileEvidenceFile = "observe-profile-evidence.json"

var profileRoles = [...]string{"platform", "dataplane", "backend", "adapter", "application", "qualification"}

type profileSourcePin struct {
	PublicKey            []byte
	EnvelopeDigest       string
	NotBefore, ExpiresAt time.Time
}

type installedProfile struct {
	Profile, Owner, ReaderLeafDigest string
	BindingCertificate               []byte // public DER of the independently enrolled binding peer
	Policy, Publisher, Attestation   []byte // original T02 trust inputs
	Sources                          map[string]profileSourcePin
}

type profileSubject struct {
	Tenant, Cluster, Node, Boot, Pod, Slot, Container string
	EnrollmentID, Source                              string
	Epoch, TrustRevision, IntentRevision              uint64
	Owner                                             string
	Release                                           capabilityRelease
	Effect, Scope, Operation, Hook, Prototype         string
	LiveDigest                                        string
	WorkerSnapshot                                    string `json:",omitempty"`
}

type profileStatement[T any] struct {
	Subject               profileSubject
	ObservedAt, ExpiresAt time.Time
	Measurement           T
}

type profileEnvelope struct {
	Payload   json.RawMessage
	Signature []byte
}
type platformMeasurement struct{ Provider, Mode, BootedImageDigest string }
type dataplaneMeasurement struct{ Name, Version, Mode string }
type backendMeasurement struct{ SensorImage, SensorExecutableDigest, BuildDigest string }
type adapterMeasurement struct{ Version, Digest string }
type applicationMeasurement struct{ ImageDigest, BuildID string }
type hookMeasurement struct {
	TupleDigest, Hook, Result, ReportDigest, StartupGate string
	Report                                               []byte
	PersistentPolicies                                   []string
}

func profileDigest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func canonicalProfileJSON(raw []byte, dst any) bool {
	if len(raw) == 0 || len(raw) > 128<<10 || json.Unmarshal(raw, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(canonical, raw)
}

func verifyProfileStatement[T any](role string, raw []byte, pin profileSourcePin, subject profileSubject, started, now time.Time) (T, time.Time, bool) {
	var zero T
	var e profileEnvelope
	var s profileStatement[T]
	signingScope := "vetomesh/vm37-observe-evidence/v1/"
	if subject.WorkerSnapshot != "" {
		if !capabilityDigest.MatchString(subject.WorkerSnapshot) {
			return zero, time.Time{}, false
		}
		signingScope = "vetomesh/enrolled-worker-observe-evidence/v1/"
	}
	if !signatures.ValidEd25519Key(pin.PublicKey) || profileDigest(raw) != pin.EnvelopeDigest || !canonicalProfileJSON(raw, &e) ||
		!ed25519.Verify(pin.PublicKey, append([]byte(signingScope+role+"\n"), e.Payload...), e.Signature) ||
		!canonicalProfileJSON(e.Payload, &s) || s.Subject != subject || pin.NotBefore.IsZero() || s.ObservedAt.IsZero() || s.ObservedAt.Before(pin.NotBefore) ||
		s.ObservedAt.After(started) || now.Before(started) || !now.Before(pin.ExpiresAt) || !now.Before(s.ExpiresAt) ||
		s.ExpiresAt.After(s.ObservedAt.Add(5*time.Minute)) {
		return zero, time.Time{}, false
	}
	return s.Measurement, earlier(s.ExpiresAt, pin.ExpiresAt), true
}

// This digest contains only locally observed inputs and the compiler output.
// The signed compatibility record never supplies a value here.
type profileLive struct {
	Build                                 capabilities.BuildFingerprint
	Dimensions                            capabilities.CompatibilityDimensions
	Sensor                                RegistrySensor
	APIKey, SensorExecutable, Tracepoint  string
	Sandbox                               string
	ContainerAttempt, SandboxAttempt      uint32
	WorkerSnapshot, SensorImage           string `json:",omitempty"`
	WorkloadImageReport                   string `json:",omitempty"`
	SensorSocketDevice, SensorSocketInode uint64 `json:",omitempty"`
}

type profileEvidenceSet struct {
	Platform, Dataplane, Backend, Adapter, Application, Qualification json.RawMessage
}

type transferredProfile struct {
	BindingLeafDigest string
	Live              profileLive
	Evidence          profileEvidenceSet
}

type nodeProfileEnrollment struct {
	Profile string
	Sources map[string]profileSourcePin
}

func profileMatchesEnrollment(profile string, worker *tetragon.Enrollment) bool {
	if worker != nil {
		return profile == workerObserveProfile
	}
	return profile == observeProfile
}

func assembleObservedProfile(l profileLive, s profileSubject, pins map[string]profileSourcePin, set profileEvidenceSet, frame runtimeBoundFrame, now time.Time) (runtimeCapabilityPayload, time.Time, bool) {
	var none runtimeCapabilityPayload
	at := frame.window.startedAt
	plat, t1, ok1 := verifyProfileStatement[platformMeasurement]("platform", set.Platform, pins["platform"], s, at, now)
	dp, t2, ok2 := verifyProfileStatement[dataplaneMeasurement]("dataplane", set.Dataplane, pins["dataplane"], s, at, now)
	backend, t3, ok3 := verifyProfileStatement[backendMeasurement]("backend", set.Backend, pins["backend"], s, at, now)
	adapter, t4, ok4 := verifyProfileStatement[adapterMeasurement]("adapter", set.Adapter, pins["adapter"], s, at, now)
	app, t5, ok5 := verifyProfileStatement[applicationMeasurement]("application", set.Application, pins["application"], s, at, now)
	hook, t6, ok6 := verifyProfileStatement[hookMeasurement]("qualification", set.Qualification, pins["qualification"], s, at, now)
	sensorImage := sensorAMD64Image
	if s.WorkerSnapshot != "" {
		sensorImage = l.SensorImage
		if imageManifest(sensorImage) == "" || hook.StartupGate != "none" || !slices.Equal(hook.PersistentPolicies, []string{"none"}) {
			return none, time.Time{}, false
		}
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || backend.SensorImage != sensorImage || backend.SensorExecutableDigest != l.SensorExecutable || app.ImageDigest != l.Dimensions.WorkloadImageDigest ||
		hook.Hook != s.Hook || hook.Result != "OBSERVED" || len(hook.Report) == 0 || hook.ReportDigest != s.Release.ReportDigest || profileDigest(hook.Report) != hook.ReportDigest {
		return none, time.Time{}, false
	}
	b, d := l.Build, l.Dimensions
	b.Provider, b.ProviderMode, b.NodeImageDigest = plat.Provider, plat.Mode, plat.BootedImageDigest
	b.CNIBuild, b.CNIMode = dp.Name+"@"+dp.Version, dp.Mode
	b.BackendBuildDigest, b.AdapterDigest = backend.BuildDigest, adapter.Digest
	d.AdapterVersion, d.ApplicationBuildID = adapter.Version, app.BuildID
	d.StartupGate, d.PersistentPolicyCapabilities = hook.StartupGate, hook.PersistentPolicies
	tuple, _ := json.Marshal(struct {
		Build      capabilities.BuildFingerprint
		Dimensions capabilities.CompatibilityDimensions
	}{b, d})
	if profileDigest(tuple) != hook.TupleDigest {
		return none, time.Time{}, false
	}
	fact := capabilities.CapabilityFact{ID: capabilities.FactID{Kind: capabilities.Hook, Name: s.Hook}, State: capabilities.Supported, EvidenceDigest: profileDigest(set.Qualification)}
	out := runtimeCapabilityPayload{Effect: domain.Observe, Scope: domain.NodeRuntime, Release: s.Release, Build: b, Dimensions: d, Facts: []capabilities.CapabilityFact{fact}}
	until := frame.window.expiresAt
	for _, t := range []time.Time{t1, t2, t3, t4, t5, t6} {
		until = earlier(until, t)
	}
	frame.window.expiresAt = until
	return out, until, out.valid(frame) && now.Before(until)
}

func observedSubject(l profileLive, peer BindingReaderEnrollment, target runtimeWorkload, revision uint64, owner string, release capabilityRelease) profileSubject {
	live, _ := json.Marshal(l)
	return profileSubject{Tenant: peer.TenantID, Cluster: peer.ClusterUID, Node: peer.NodeUID, Boot: peer.BootID, Pod: target.podUID, Slot: peer.Slot, Container: target.containerID,
		EnrollmentID: peer.EnrollmentID, Source: peer.SourceID, Epoch: peer.SourceEpoch, TrustRevision: peer.TrustRevision, IntentRevision: revision, Owner: owner, Release: release,
		Effect: "OBSERVE", Scope: "NODE_RUNTIME", Operation: "syscalls.sys_enter_getpid", Hook: "sys-enter-getpid", Prototype: "syscalls/sys_enter_getpid (no arguments)", LiveDigest: profileDigest(live), WorkerSnapshot: l.WorkerSnapshot}
}

func separateAuthorities(sources map[string]profileSourcePin, signed signatures.Verified, reserved ...string) bool {
	if len(sources) != len(profileRoles) {
		return false
	}
	keys := map[string]bool{}
	for _, k := range reserved {
		if keys[k] {
			return false
		}
		keys[k] = true
	}
	for _, role := range profileRoles {
		pin := sources[role]
		spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pin.PublicKey))
		id := profileDigest(pin.PublicKey)
		if err != nil || !signatures.ValidEd25519Key(pin.PublicKey) || keys[profileDigest(spki)] || id == signed.Publisher.KeyID || id == signed.Validator.KeyID ||
			signed.IsRevoked(id) || signed.IsRevoked(pin.EnvelopeDigest) || !capabilityDigest.MatchString(pin.EnvelopeDigest) {
			return false
		}
		keys[profileDigest(spki)] = true
	}
	return true
}

func separateProfileAuthorities(worker *tetragon.Enrollment, sources map[string]profileSourcePin, signed signatures.Verified, reserved ...string) bool {
	if worker != nil {
		key := worker.WorkerGuards.PublicKey
		id := profileDigest(key)
		spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(key))
		if err != nil || id == signed.Publisher.KeyID || id == signed.Validator.KeyID ||
			signed.IsRevoked(id) {
			return false
		}
		reserved = append(reserved, profileDigest(spki))
	}
	return separateAuthorities(sources, signed, reserved...)
}

func (c *nodeConfig) verifyTransferred(frame runtimeBoundFrame, p runtimeCapabilityPayload, now time.Time, bindingKey, capabilityKey digest, serverSPKI string) bool {
	e := p.Profile
	if !profileMatchesEnrollment(c.Profile.Profile, c.WorkerEnrollment) || e == nil || e.BindingLeafDigest != c.Binding.LeafDigest || !e.Live.Sensor.valid() || e.Live.Sensor.Name != e.Live.Dimensions.BackendName || e.Live.Sensor.Version != e.Live.Dimensions.BackendVersion ||
		e.Live.Build.Architecture != "amd64" || e.Live.Tracepoint != "syscalls/sys_enter_getpid" || !capabilityDigest.MatchString(e.Live.SensorExecutable) || !capabilityDigest.MatchString(e.Live.APIKey) || e.Live.Sensor.ContainerID == c.ContainerID || e.Live.Sensor.PodUID == c.PodUID {
		return false
	}
	live := e.Live
	if w := c.WorkerEnrollment; w != nil {
		pins := w.WorkerSensor
		if live.WorkerSnapshot != string(w.SnapshotDigest()) || live.APIKey != w.Worker.APIServerKeyDigest ||
			live.Sensor.PodName != w.SensorPodName || live.Sensor.PodUID != w.SensorPodUID || live.Sensor.ContainerID != w.SensorContainerID ||
			live.SensorExecutable != pins.ExecutableDigest || live.SensorImage != w.Worker.SensorImage ||
			live.SensorSocketDevice != pins.SocketDevice || live.SensorSocketInode != pins.SocketInode ||
			live.Dimensions.WorkloadImageDigest != imageManifest(w.Worker.WorkloadImage) ||
			w.Worker.WorkloadImageAlias != nil && (live.WorkloadImageReport == "" || !w.Worker.MatchesWorkloadImage(live.WorkloadImageReport)) ||
			w.Worker.WorkloadImageAlias == nil && live.WorkloadImageReport != "" ||
			!w.GuardsCover(frame.window.startedAt, frame.window.expiresAt) || !now.Before(w.WorkerGuards.ValidUntil) {
			return false
		}
	} else if live.WorkerSnapshot != "" || live.SensorImage != "" || live.WorkloadImageReport != "" || live.SensorSocketDevice != 0 || live.SensorSocketInode != 0 {
		return false
	}
	signed, err := signatures.Verify(strings.TrimPrefix(c.Pin.Registry, "https://")+"/"+c.Pin.Repository, c.Pin.Manifest, c.Policy, c.Publisher, c.Attestation, now)
	if err != nil || signed.PolicyDigest != c.Pin.Policy || signed.AttestationDigest != c.Pin.Attestation || signed.EvidenceDigest != c.Pin.Report ||
		frame.window.expiresAt.After(signed.ValidUntil) || frame.window.expiresAt.After(signed.RevocationNextUpdate) ||
		!separateProfileAuthorities(c.WorkerEnrollment, c.Profile.Sources, signed, fmt.Sprintf("sha256:%x", bindingKey), fmt.Sprintf("sha256:%x", capabilityKey), serverSPKI, e.Live.APIKey) {
		return false
	}
	subject := observedSubject(e.Live, c.Capability, frame.claim.workload, c.IntentRevision, c.Owner, p.Release)
	expected, until, ok := assembleObservedProfile(e.Live, subject, c.Profile.Sources, e.Evidence, frame, now)
	return ok && !frame.window.expiresAt.After(until) && expected.Build == p.Build && expected.Dimensions.Equal(p.Dimensions) && slices.Equal(expected.Facts, p.Facts)
}
