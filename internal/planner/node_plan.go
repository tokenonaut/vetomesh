package planner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

const (
	NodeInstallationUnavailable Rejection = "NODE_INSTALLATION_UNAVAILABLE"
	NodeHostUnavailable         Rejection = "LOCAL_HOST_UNAVAILABLE"
	NativePolicyMismatch        Rejection = "NATIVE_POLICY_MISMATCH"
)

var errNativePolicy = errors.New("signed native policy differs from enrolled observation template")

// NodePlanData describes an exact serialized proposal. The public copy cannot
// be used to mint a NodePlan or authorize an attachment.
type NodePlanData struct {
	Candidate                                                   Candidate
	Tenant, Owner, Slot                                         string
	IntentDigest, PolicyDigest, AttestationDigest, ReportDigest string
	NativePolicyDigest, PlanDigest                              string
	IntentRevision                                              uint64
	Host                                                        capabilities.HostFacts
	Dimensions                                                  capabilities.CompatibilityDimensions
	Capabilities                                                capabilities.CapabilitySnapshot
	NativePolicy                                                json.RawMessage
	ValidUntil                                                  time.Time
	WorkerSnapshot, SensorExecutableDigest                      string `json:",omitempty"`
}

// NodePlan retains the installed source owners and verified release. It is
// process-local. A zero value, a stale observation or a replaced selection fails.
type NodePlan struct {
	installed observation.InstalledNode
	d         Diagnostics
	candidate Candidate
	body      []byte
	digest    string
}

func compileNative(release domain.VerifiedBundle, layer string, compile func() ([]byte, error)) ([]byte, error) {
	native, err := compile()
	if err != nil {
		return nil, errNativePolicy
	}
	raw, found := release.Layer(layer)
	if !found || !bytes.Equal(raw, native) || fmt.Sprintf("sha256:%x", sha256.Sum256(native)) != layer {
		return nil, errNativePolicy
	}
	return native, nil
}

// NodeDecision preserves a measured compatibility rejection for diagnostics.
type NodeDecision struct {
	ProbeGap      *observation.ProbeGap
	Plan          NodePlan
	Rejection     Rejection
	Compatibility *capabilities.CompatibilityResult
}

// PlanNode uses fixed administrator provisioning and process-owned host reads.
// The caller only receives public challenges for independently enrolled peers.
func PlanNode(ctx context.Context, ready func(observation.NodeChallenge) error) (NodePlan, Rejection) {
	r := PlanNodeDecision(ctx, ready)
	return r.Plan, r.Rejection
}

// PlanNodeDecision exposes the fact and reason for a verified incompatibility.
func PlanNodeDecision(ctx context.Context, ready func(observation.NodeChallenge) error) NodeDecision {
	i, err := observation.ReadInstalledNode(ctx, ready)
	if err != nil {
		var releaseErr *domain.Error
		var missing *observation.ProbeUnavailable
		switch {
		case errors.As(err, &missing):
			return NodeDecision{Rejection: CapabilitiesNotConfirmed, ProbeGap: &missing.Gap}
		case errors.Is(err, observation.ErrNodeSelector):
			return NodeDecision{Rejection: TargetNotInRoster}
		case errors.Is(err, observation.ErrNodeBuild):
			return NodeDecision{Rejection: BuildMismatch}
		case errors.Is(err, observation.ErrNodeInstallation):
			return NodeDecision{Rejection: NodeInstallationUnavailable}
		case errors.As(err, &releaseErr):
			return NodeDecision{Rejection: InvalidRelease}
		default:
			return NodeDecision{Rejection: CapabilitiesUntrusted}
		}
	}
	return CompileNodeDecision(i)
}

// CompileNode consumes a live installation issued by ReadInstalledNode.
func CompileNode(i observation.InstalledNode) (NodePlan, Rejection) {
	r := CompileNodeDecision(i)
	return r.Plan, r.Rejection
}

// CompileNodeDecision checks the process-owned installation and selected release.
func CompileNodeDecision(i observation.InstalledNode) NodeDecision {
	if !i.Current() {
		return NodeDecision{Rejection: NodeInstallationUnavailable}
	}
	d, ok := NewDiagnostics(i.Sources())
	if !ok {
		return NodeDecision{Rejection: CapabilitiesUntrusted}
	}
	snapshot, executable := i.WorkerScope()
	result := d.evaluateCurrent(i.Release(), i.Owner(), snapshot != "")
	if result.Candidate == nil {
		out := NodeDecision{Rejection: result.Rejection}
		if result.Compatibility.State != "" {
			out.Compatibility = &result.Compatibility
		}
		return out
	}
	c := *result.Candidate
	body, err := compileNative(i.Release(), c.Build.NativePayloadDigest, i.CompilePolicy)
	if err != nil {
		return NodeDecision{Rejection: NativePolicyMismatch}
	}
	rev, intent := i.Intent()
	e := i.Release().Evidence()
	version := "vm37-observe-v1"
	if snapshot != "" {
		version = "enrolled-worker-observe-v1"
	}
	identity, err := json.Marshal(struct {
		Version, Tenant, Owner, Intent, Policy, Attestation, Report string
		Revision                                                    uint64
		Candidate                                                   Candidate
		WorkerSnapshot, SensorExecutableDigest                      string `json:",omitempty"`
	}{version, i.Tenant(), i.Owner(), intent, e.PolicyDigest, e.AttestationDigest, e.EvidenceDigest, rev, c, snapshot, executable})
	if err != nil {
		return NodeDecision{Rejection: InvalidRequest}
	}
	p := NodePlan{installed: i, d: d, candidate: c, body: body, digest: fmt.Sprintf("sha256:%x", sha256.Sum256(identity))}
	err = p.WithCurrent(func(NodePlanData) error { return nil })
	var rejected nodeRejection
	if errors.As(err, &rejected) {
		return NodeDecision{Rejection: Rejection(rejected)}
	}
	if err != nil {
		return NodeDecision{Rejection: CapabilitiesUntrusted}
	}
	return NodeDecision{Plan: p}
}

type nodeRejection Rejection

func (e nodeRejection) Error() string { return string(e) }

// WithCurrent remeasures the visible Linux host, rereads installed policy,
// and holds the original release, observation and selection guards through a
// short callback. The callback must not perform I/O or reenter the guards.
func (p NodePlan) WithCurrent(use func(NodePlanData) error) error {
	if p.d.owner == nil || use == nil {
		return nodeRejection(CapabilitiesUntrusted)
	}
	s := p.d.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.last
	if !s.live || last.candidate != p.candidate {
		return nodeRejection(PublicationConflict)
	}
	rev, id := p.installed.Intent()
	e := last.release.Evidence()
	result := error(nodeRejection(ReleaseNotCurrent))
	err := last.view.WithCurrent(func(m observation.DiagnosticMeasurement) error {
		// Sample after queuing on all observation guards. The release guard
		// samples time again after these bounded filesystem reads.
		h, compiler, err := p.installed.Host()
		if !p.installed.Current() {
			return nodeRejection(NodeInstallationUnavailable)
		}
		if err != nil || h.Status != "COMPLETE" {
			return nodeRejection(NodeHostUnavailable)
		}
		if !hostMatches(h, m) || compiler != m.Snapshot.Build.CompilerDigest {
			s.live = false
			return nodeRejection(BuildMismatch)
		}
		if !last.release.TryWithCurrent(func(now time.Time) {
			until := minTime(last.until, m.UTCUntil)
			local := minTime(last.localUntil, m.LocalUntil)
			if !s.inWindow(now, m, until, local) {
				s.live = false
				result = nodeRejection(RosterNotCurrent)
				return
			}
			until = minTime(until, now.UTC().Add(local.Sub(now)))
			h.ActiveLSMs.Value = slices.Clone(h.ActiveLSMs.Value)
			snapshot, executable := p.installed.WorkerScope()
			result = use(NodePlanData{
				Candidate: p.candidate, Tenant: p.installed.Tenant(), Owner: p.installed.Owner(), Slot: m.Slot,
				IntentDigest: id, IntentRevision: rev, PolicyDigest: e.PolicyDigest, PlanDigest: p.digest,
				AttestationDigest: e.AttestationDigest, ReportDigest: e.EvidenceDigest,
				Host: h, Dimensions: m.Dimensions, Capabilities: m.Snapshot,
				NativePolicyDigest: p.candidate.Build.NativePayloadDigest, NativePolicy: bytes.Clone(p.body), ValidUntil: until,
				WorkerSnapshot: snapshot, SensorExecutableDigest: executable,
			})
		}) {
			s.live = false
		}
		return nil
	})
	if err != nil {
		s.live = false
		var rejected nodeRejection
		if errors.As(err, &rejected) {
			return err
		}
		return nodeRejection(RosterNotCurrent)
	}
	return result
}

func hostMatches(h capabilities.HostFacts, m observation.DiagnosticMeasurement) bool {
	b := m.Snapshot.Build
	arch := h.Architecture.Value
	if arch == "x86_64" && b.Architecture == "amd64" {
		arch = "amd64"
	}
	if arch == "aarch64" && b.Architecture == "arm64" {
		arch = "arm64"
	}
	return h.Status == "COMPLETE" && h.BootID.Value == m.Target.BootID && arch == b.Architecture && h.KernelRelease.Value == b.KernelRelease &&
		h.BTFDigest.Value == b.BTFDigest && slices.Equal(h.ActiveLSMs.Value, m.Dimensions.ActiveLSMChain)
}
