package roster

import (
	"encoding/hex"
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	issuer "github.com/tokenonaut/vetomesh/internal/observation"
)

// JoinCurrent derives a diagnostic from an exact, currently guarded
// publication. Each Pod contributes its own declared slots or one unresolved
// Pod-level member if it has none. A binding can resolve at most one member.
func JoinCurrent(view issuer.RosterView) (*Result, error) {
	if view.Revision() == 0 {
		return nil, ErrUntrusted
	}
	in, err := view.Read()
	if err != nil {
		return nil, err
	}
	r, err := joinCurrentInputs(in)
	if err != nil {
		return nil, err
	}
	if err := r.recheck(view.WithCurrentUntil); err != nil {
		return nil, err
	}
	r.view = view
	return r, nil
}

// JoinExpected derives the same expected membership without a runtime source.
// Each member is unresolved. The result has no runtime publication identity.
func JoinExpected(view issuer.ExpectedRosterView) (*Result, error) {
	in, err := view.Read()
	if err != nil {
		return nil, err
	}
	r, err := joinCurrentInputs(in)
	if err != nil {
		return nil, err
	}
	if err := r.recheck(view.WithCurrentUntil); err != nil {
		return nil, err
	}
	return r, nil
}

func joinCurrentInputs(in issuer.RosterInputs) (*Result, error) {
	p, n := currentInput("pods", in.PodSource), currentInput("nodes", in.NodeSource)
	var b sourceInput
	if in.RuntimeSource.Generation != 0 {
		b = currentInput("bindings", in.RuntimeSource)
		b.Scope.NodeUID, b.Scope.BootID = in.NodeUID, in.BootID
	}
	j, err := newJoiner(joinPolicy{
		Pods: p.Scope, Nodes: n.Scope, Runtime: b.Scope, UseDeclaredSlots: true,
		// A Pod without slots contributes one Pod-level member.
		MaxMembers: kubeinventory.MaxOriginalRows + kubeinventory.MaxOriginalSlots, MaxNodes: kubeinventory.MaxOriginalRows, MaxBindings: 1,
		// The guarded publisher already checked the precise age and skew.
		// Ceil the limits for the join's millisecond projection, then clamp
		// the result to the original publication's exact cutoff below.
		MaxAgeMS: ceilMilliseconds(in.MaxAge), MaxSkewMS: ceilMilliseconds(in.MaxSkew),
	})
	if err != nil {
		return nil, err
	}
	ps := make([]podRow, 0, len(in.Pods))
	for _, row := range in.Pods {
		pod := podRow{UID: row.UID, Name: row.Name, Namespace: row.Namespace, NodeName: row.NodeName}
		for _, c := range row.Slots {
			container := containerRef{Slot: c.Name}
			if b.Generation != 0 {
				container.ID = c.ContainerID
			}
			pod.Containers = append(pod.Containers, container)
		}
		ps = append(ps, pod)
	}
	ns := make([]nodeRow, 0, len(in.Nodes))
	for _, row := range in.Nodes {
		ns = append(ns, nodeRow{UID: row.UID, Name: row.Name, BootID: row.BootID})
	}
	pods, err := j.issuePods(p, ps)
	if err != nil {
		return nil, err
	}
	nodes, err := j.issueNodes(n, ns)
	if err != nil {
		return nil, err
	}
	var bindings *observation[bindingRow]
	if b.Generation != 0 {
		// The frame records observer presence only at its original acquisition.
		bindings, err = j.issueBindings(b, []bindingRow{{
			ClusterUID: b.Scope.ClusterUID, NodeUID: in.NodeUID, BootID: in.BootID, PodUID: in.PodUID,
			Slot: in.Slot, ContainerID: in.ContainerID, AgentOnline: true, Window: b.Window,
		}})
		if err != nil {
			return nil, err
		}
	}
	r, err := j.join(uint64(in.EvaluatedAt.UnixMilli()), pods, nodes, bindings)
	if err != nil {
		return nil, err
	}
	r.expiresAt = min(r.expiresAt, uint64(in.ValidUntil.UnixMilli()))
	return r, nil
}

func (r *Result) recheck(withCurrent func(func(time.Time, time.Time) error) error) error {
	return withCurrent(func(now, until time.Time) error {
		r.expiresAt = min(r.expiresAt, uint64(until.UnixMilli()))
		if uint64(now.UnixMilli()) >= r.expiresAt {
			return ErrStale
		}
		return nil
	})
}

func ceilMilliseconds(d time.Duration) uint64 {
	ms := uint64(d.Milliseconds())
	if d%time.Millisecond != 0 {
		ms++
	}
	return ms
}

func currentInput(kind string, v issuer.RosterSource) sourceInput {
	w := v.Window
	return sourceInput{
		Scope: sourceScope{
			Kind: kind, SourceID: v.SourceID, Reader: v.Reader, Epoch: strconv.FormatUint(v.Epoch, 10),
			ClusterUID: v.ClusterUID, Enrollment: v.Enrollment, Endpoint: v.EndpointID, Tenant: v.Tenant,
			Namespace: v.Namespace, Selector: v.Selector, IntentRevision: strconv.FormatUint(v.IntentRevision, 10),
			IntentDigest: "sha256:" + hex.EncodeToString(v.IntentDigest[:]), TrustRevision: v.TrustRevision,
		},
		ResourceVersion: v.ResourceVersion, OriginalDigest: "sha256:" + hex.EncodeToString(v.ContentDigest[:]),
		Generation: v.Generation, Complete: true, OriginalWindow: w,
		Window: ObservationWindow{uint64(w.StartedAt.UnixMilli()), uint64(w.ObservedAt.UnixMilli()), uint64(w.ExpiresAt.UnixMilli())},
	}
}
