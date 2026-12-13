package observation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust"
	kjson "sigs.k8s.io/json"
)

var (
	ErrNodeInstallation = errors.New("node plan installation unavailable or changed")
	ErrNodeSelector     = errors.New("native policy selectors do not identify the enrolled instance")
	ErrNodeBuild        = errors.New("measured runtime build differs from the enrolled build")
)

// NodeChallenge lets the two separately enrolled producers start a fresh acquisition.
type NodeChallenge struct {
	Kind string `json:"kind"`
	BindingReadChallenge
	IntentRevision uint64 `json:"intentRevision"`
	IntentDigest   string `json:"intentDigest"`
}

type nodeConfig struct {
	Profile                                               *nodeProfileEnrollment `json:",omitempty"`
	WorkerEnrollment                                      *tetragon.Enrollment   `json:",omitempty"`
	Version, Owner                                        string
	Revision, IntentRevision                              uint64
	IntentDigest, Layout                                  string
	Origin, PodUID, ContainerID, Listen                   string
	PodToken, NodeToken                                   string
	KubernetesCA, RuntimeCA, ServerCertificate, ServerKey []byte
	Policy, Publisher, Attestation                        []byte
	Binding, Capability                                   BindingReaderEnrollment
	Pin                                                   ReleasePin
	Build                                                 capabilities.BuildFingerprint
}

// InstalledNode is issued by the installed filesystem policy and the concrete
// Kubernetes and mTLS readers. A request cannot install an observation source.
type InstalledNode struct {
	readConfig     func() ([]byte, error)
	localHost      func() (capabilities.HostFacts, string, error)
	tenant         string
	sources        DiagnosticSources
	release        domain.VerifiedBundle
	owner          string
	policyDigest   [32]byte
	intentRevision uint64
	intentDigest   string
	ctx            context.Context
	worker         *tetragon.Enrollment
	hostname       func() (string, error)
}

func (i InstalledNode) Sources() DiagnosticSources     { return i.sources }
func (i InstalledNode) Release() domain.VerifiedBundle { return i.release }
func (i InstalledNode) Owner() string                  { return i.owner }
func (i InstalledNode) Intent() (uint64, string)       { return i.intentRevision, i.intentDigest }

func (i InstalledNode) Tenant() string { return i.tenant }
func (i InstalledNode) CompilePolicy() ([]byte, error) {
	if i.worker != nil {
		return i.worker.CompilePolicy()
	}
	return tetragon.CompileObservationPolicy(i.owner)
}

func (i InstalledNode) WorkerScope() (snapshot, sensorExecutable string) {
	if i.worker != nil {
		return string(i.worker.SnapshotDigest()), i.worker.WorkerSensor.ExecutableDigest
	}
	return "", ""
}

func (i InstalledNode) Host() (capabilities.HostFacts, string, error) {
	if i.localHost == nil {
		return capabilities.HostFacts{}, "", ErrNodeInstallation
	}
	return i.localHost()
}
func (i InstalledNode) Current() bool {
	if i.ctx == nil || i.ctx.Err() != nil || i.readConfig == nil {
		return false
	}
	raw, err := i.readConfig()
	if err != nil || sha256.Sum256(raw) != i.policyDigest {
		return false
	}
	if i.worker != nil {
		name, err := i.hostname()
		if err != nil || name != i.worker.Worker.LocalHostname {
			return false
		}
		now := time.Now().UTC()
		if !i.worker.GuardsCover(now, now) {
			return false
		}
	}
	return i.ctx.Err() == nil
}

// ReadInstalledNode reads one administrator selection and verifies its exact
// local OCI layout. The listener accepts a binding followed by a VMC1 report.
func ReadInstalledNode(ctx context.Context, ready func(NodeChallenge) error) (InstalledNode, error) {
	return readNodeInstallation(ctx, ready, readNodeConfig, readLocalNodeHost, os.Hostname)
}

func readNodeInstallation(ctx context.Context, ready func(NodeChallenge) error, readConfig func() ([]byte, error), host func() (capabilities.HostFacts, string, error), hostname func() (string, error)) (InstalledNode, error) {
	if ctx == nil || ready == nil {
		return InstalledNode{}, ErrNodeInstallation
	}
	raw, err := readConfig()
	if err != nil {
		return InstalledNode{}, ErrNodeInstallation
	}
	var c nodeConfig
	problems, err := kjson.UnmarshalStrict(raw, &c)
	if err != nil || len(problems) != 0 || c.Version != "v1alpha1" || !capabilityDigest.MatchString(c.IntentDigest) ||
		!filepath.IsAbs(c.Layout) || !tetragon.ValidObservationTarget(c.Owner, c.Binding.NodeUID, c.Binding.BootID, c.PodUID, c.ContainerID) || c.IntentRevision == 0 || c.Revision == 0 || !exactBuild(c.Build) {
		return InstalledNode{}, ErrNodeInstallation
	}
	if w := c.WorkerEnrollment; w != nil {
		name, err := hostname()
		if err != nil || !c.validWorker(w, name) {
			return InstalledNode{}, ErrNodeInstallation
		}
	}
	repo := strings.TrimPrefix(c.Pin.Registry, "https://") + "/" + c.Pin.Repository
	release, err := trust.VerifyBundle(trust.BundleRef{Layout: c.Layout, Repository: repo, Digest: c.Pin.Manifest},
		trust.TrustSnapshot{Policy: c.Policy, Publisher: c.Publisher, Attestation: c.Attestation, Now: time.Now})
	if err != nil {
		return InstalledNode{}, err
	}
	e := release.Evidence()
	if e.PolicyDigest != c.Pin.Policy || e.AttestationDigest != c.Pin.Attestation || e.EvidenceDigest != c.Pin.Report {
		return InstalledNode{}, ErrNodeInstallation
	}
	sources, err := c.acquire(ctx, ready)
	if err != nil {
		return InstalledNode{}, err
	}
	i := InstalledNode{
		ctx: ctx, readConfig: readConfig, localHost: host, tenant: c.Binding.TenantID,
		sources: sources, release: release, owner: c.Owner, policyDigest: sha256.Sum256(raw),
		intentRevision: c.IntentRevision, intentDigest: c.IntentDigest,
		hostname: hostname, worker: c.WorkerEnrollment,
	}
	if !i.Current() {
		return InstalledNode{}, ErrNodeInstallation
	}
	return i, nil
}

func (c *nodeConfig) validWorker(w *tetragon.Enrollment, hostname string) bool {
	now := time.Now().UTC()
	return w.Worker != nil && w.Validate() == nil && w.Worker.LocalHostname == hostname &&
		w.Owner == c.Owner && w.NodeUID == c.Binding.NodeUID && w.NodeUID == c.Capability.NodeUID &&
		w.BootID == c.Binding.BootID && w.BootID == c.Capability.BootID && w.PodUID == c.PodUID && w.ContainerID == c.ContainerID &&
		c.Origin == w.Worker.APIOrigin && bytes.Equal(c.KubernetesCA, w.Worker.APICA) &&
		c.Profile != nil && c.Profile.Profile == workerObserveProfile &&
		w.GuardsCover(now, now)
}

// Each worker producer commits its own protected snapshot to the attempt.
func workerChallenge(nonce digest, snapshot domain.Digest) digest {
	return sha256.Sum256(append(append([]byte("vetomesh/enrolled-worker/challenge/v1\n"), nonce[:]...), []byte(snapshot)...))
}

func (c *nodeConfig) acquire(ctx context.Context, ready func(NodeChallenge) error) (DiagnosticSources, error) {
	cert, err := tls.X509KeyPair(c.ServerCertificate, c.ServerKey)
	if err != nil {
		return DiagnosticSources{}, ErrNodeInstallation
	}
	roots, err := enrolledAPIRoots(c.RuntimeCA)
	if err != nil {
		return DiagnosticSources{}, err
	}
	z := c.Capability
	pin, err := hex.DecodeString(strings.TrimPrefix(z.LeafDigest, "sha256:"))
	if err != nil || len(pin) != 32 || z.LeafDigest != "sha256:"+hex.EncodeToString(pin) || z.Slot != "target" || c.Binding.Slot != "target" {
		return DiagnosticSources{}, errScope
	}
	scope := runtimePeerScope{z.SourceID, z.TenantID, z.ClusterUID, z.NodeUID, z.BootID, z.SourceEpoch, runtimeCapabilityEvidence}
	peer, err := newRuntimeEnrollmentOwner(runtimePeerEnrollment{scope: scope, peerURI: z.PeerURI, enrollmentID: z.EnrollmentID, endpointID: z.EndpointID,
		leafSHA256: digest(pin), trustRevision: z.TrustRevision, expiresAt: z.ExpiresAt})
	if err != nil {
		return DiagnosticSources{}, err
	}
	// A new process or retry never reuses a previous observation challenge.
	challenge := sha256.Sum256([]byte("vetomesh/node-plan/v1\n" + c.IntentDigest + "\n" + rand.Text()))
	frameIntent := digest(challenge)
	namespace, nodeName, apiKey := "vm37", "vm37-node", ""
	bindingUntil := c.Binding.ExpiresAt
	if w := c.WorkerEnrollment; w != nil {
		namespace, nodeName, apiKey = w.Worker.WorkloadNamespace, w.Worker.NodeName, w.Worker.APIServerKeyDigest
		frameIntent = workerChallenge(challenge, w.SnapshotDigest())
		bindingUntil = earlier(bindingUntil, w.WorkerGuards.ValidUntil)
	}
	notify := func(kind string) func(BindingReadChallenge) error {
		return func(r BindingReadChallenge) error {
			return ready(NodeChallenge{kind, r, c.IntentRevision, "sha256:" + hex.EncodeToString(challenge[:])})
		}
	}
	b, err := ReadEnrolledBinding(ctx, BindingReadConfig{Enrollment: c.Binding, Origin: c.Origin, Namespace: namespace, PodToken: c.PodToken, NodeToken: c.NodeToken,
		KubernetesCA: c.KubernetesCA, Listen: c.Listen, RuntimeCA: c.RuntimeCA, ServerCertificate: cert, IntentRevision: c.IntentRevision, IntentDigest: frameIntent,
		PodUID: c.PodUID, AssignedNode: nodeName, ContainerID: c.ContainerID, ValidUntil: bindingUntil, apiServerKey: apiKey}, notify("VMR2"))
	if err != nil {
		return DiagnosticSources{}, err
	}
	rows, err := b.Read()
	if err != nil {
		return DiagnosticSources{}, err
	}
	if !matchesNodeSelectors(rows, c.WorkerEnrollment) {
		return DiagnosticSources{}, ErrNodeSelector
	}
	claim := runtimeFrameClaim{scope: scope, intent: intent{c.IntentRevision, frameIntent}, workload: runtimeWorkload{c.PodUID, z.Slot, c.ContainerID}}
	source, err := newRuntimeCapabilitySource(peer, claim, c.Build, capabilityRelease{c.Pin.Manifest, c.Pin.Variant, c.Pin.Record, c.Pin.Report}, 10*time.Second)
	if err != nil {
		return DiagnosticSources{}, err
	}
	var bindingKey digest
	if err := b.guard.publisher.peer.whileCurrent(func(time.Time) error {
		bindingKey = b.guard.publisher.peer.verifiedSPKI
		if bindingKey == (digest{}) {
			return errRuntimePeer
		}
		return nil
	}); err != nil {
		return DiagnosticSources{}, err
	}
	if c.Profile != nil {
		server, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil || !profileMatchesEnrollment(c.Profile.Profile, c.WorkerEnrollment) {
			return DiagnosticSources{}, errScope
		}
		source.verifyProfile = func(f runtimeBoundFrame, p runtimeCapabilityPayload, now time.Time) bool {
			return c.verifyTransferred(f, p, now, bindingKey, peer.verifiedSPKI, profileDigest(server.RawSubjectPublicKeyInfo))
		}
	}
	var policy diagnosticPolicy
	sources, err := policy.install(c.Revision, b.guard.publisher, source, c.Pin)
	if err != nil {
		return DiagnosticSources{}, err
	}
	attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = readRuntimeConnection(attempt, c.Listen, cert, roots, notify("VMC1"), func(conn *tls.Conn, notBefore time.Time) error {
		receipt, err := source.read(conn)
		if err != nil {
			var gap *ProbeUnavailable
			if errors.As(err, &gap) {
				if gap.started.Before(notBefore) {
					return errTime
				}
				if err := peer.whileCurrent(func(time.Time) error {
					if peer.verifiedSPKI == (digest{}) || peer.verifiedSPKI == bindingKey {
						return errRuntimePeer
					}
					return nil
				}); err != nil {
					return err
				}
			}
			return err
		}
		return source.withCurrent(receipt, func(o runtimeCapabilityObservation) error {
			if peer.verifiedSPKI == (digest{}) || peer.verifiedSPKI == bindingKey {
				return errRuntimePeer
			}
			if o.window.startedAt.Before(notBefore) {
				return errTime
			}
			return nil
		})
	})
	if err != nil || attempt.Err() != nil {
		policy.revoke()
		peer.revoke()
		if err != nil {
			return DiagnosticSources{}, err
		}
		return DiagnosticSources{}, attempt.Err()
	}
	context.AfterFunc(ctx, func() { policy.revoke(); peer.revoke() })
	return sources, nil
}

// The backend selects labels, while the enrolled target names one instance.
// Check every original LIST row so an additional matching target fails closed.
func matchesNodeSelectors(r RosterInputs, worker *tetragon.Enrollment) bool {
	nodeName, hostname, namespace, podName, podLabel := "vm37-node", "vm37-node", "vm37", "vm37-observer", "vm37"
	if worker != nil {
		w := worker.Worker
		nodeName, hostname = w.NodeName, w.NodeHostnameLabel
		namespace, podName, podLabel = w.WorkloadNamespace, w.WorkloadPodName, w.WorkloadLabel
	}
	nodes, pods := 0, 0
	for _, n := range r.Nodes {
		selected := n.HostnameLabel == hostname
		if worker != nil {
			selected = n.WorkerReservationLabel == worker.Owner
		}
		if !selected {
			continue
		}
		if n.HostnameLabel != hostname || n.Deleting || n.Name != nodeName || n.UID != r.NodeUID || n.BootID != r.BootID {
			return false
		}
		nodes++
	}
	for _, p := range r.Pods {
		selected := p.ObservationLabel == podLabel
		if worker != nil {
			selected = p.WorkerReservationLabel == worker.Owner
		}
		if !selected {
			continue
		}
		if p.ObservationLabel != podLabel || p.Deleting || p.UID != r.PodUID || p.Name != podName || p.Namespace != namespace || p.NodeName != nodeName || len(p.Slots) != 1 {
			return false
		}
		s := p.Slots[0]
		if s.Kind != "regular" || s.Name != "target" || s.ContainerID != r.ContainerID {
			return false
		}
		pods++
	}
	return nodes == 1 && pods == 1 && r.Slot == "target"
}
