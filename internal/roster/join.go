package roster

import (
	"slices"

	"github.com/tokenonaut/vetomesh/internal/inventory"
	issuer "github.com/tokenonaut/vetomesh/internal/observation"
)

// ExpectedKey identifies a roster member even when its placement is unknown.
type ExpectedKey struct {
	ClusterUID, PodUID, Slot string
}

type Reason string

const (
	Unassigned             Reason = "UNASSIGNED"
	MissingNode            Reason = "MISSING_NODE"
	MissingRuntimeEvidence Reason = "MISSING_RUNTIME_EVIDENCE"
	StaleRuntimeEvidence   Reason = "STALE_RUNTIME_EVIDENCE"
	InstanceConflict       Reason = "INSTANCE_CONFLICT"
)

type Member struct {
	Expected   ExpectedKey
	Resolved   bool
	RuntimeKey inventory.TargetKey // Zero when unresolved; never fabricated.
	Reason     Reason
}

// Result is an immutable join, not an atomic Pod/Node observation or evidence
// of enforcement. The snapshot is diagnostic while any member is unresolved.
// It has no publication side effects and cannot refresh a previous result.
type Result struct {
	pods, nodes, runtime   SourceVector
	evaluatedAt, expiresAt uint64
	digest                 string
	ready                  bool
	members                []Member
	view                   issuer.RosterView
}

func (r *Result) Pods() SourceVector    { return r.pods }
func (r *Result) Nodes() SourceVector   { return r.nodes }
func (r *Result) Runtime() SourceVector { return r.runtime }
func (r *Result) EvaluatedAt() uint64   { return r.evaluatedAt }
func (r *Result) ExpiresAt() uint64     { return r.expiresAt }
func (r *Result) Digest() string        { return r.digest }
func (r *Result) Members() []Member     { return slices.Clone(r.members) }

// AccountingReady says all expected members have a corroborated runtime key
// at evaluation time. It does not publish coverage or certify agent receipts.
func (r *Result) AccountingReady() bool { return r.ready }

// Matches compares issuer and revision. WithCurrent checks continued validity.
func (r *Result) Matches(view issuer.RosterView) bool {
	return r != nil && view.Revision() != 0 && r.view == view
}

func (r *Result) PublicationRevision() uint64 { return r.view.Revision() }

func (j *joiner) join(now uint64, pods *observation[podRow], nodes *observation[nodeRow], runtime *observation[bindingRow]) (*Result, error) {
	if j == nil || pods == nil || nodes == nil ||
		pods.issuer != j || nodes.issuer != j || (runtime != nil && runtime.issuer != j) {
		return nil, ErrUntrusted
	}
	pw, nw := pods.source.Window, nodes.source.Window
	age := j.policy.MaxAgeMS
	if !pw.current(now, age) || !nw.current(now, age) || !withinSkew(j.policy.MaxSkewMS, pw, nw) {
		return nil, ErrStale
	}
	result := &Result{
		pods: pods.source, nodes: nodes.source, evaluatedAt: now,
		expiresAt: min(pw.validUntil(age), nw.validUntil(age)), ready: runtime != nil,
		members: make([]Member, 0, len(pods.rows)*len(j.policy.Slots)),
	}
	var runtimeFresh bool
	if runtime != nil {
		result.runtime = runtime.source
		rw := runtime.source.Window
		runtimeFresh = rw.current(now, age) && withinSkew(j.policy.MaxSkewMS, pw, nw, rw)
	}
	nodesByName := make(map[string]nodeRow, len(nodes.rows))
	for _, n := range nodes.rows {
		nodesByName[n.Name] = n
	}
	if !uniqueRuntimeHints(pods.rows, nodesByName) {
		return nil, ErrInvalidRows
	}
	type bindingKey struct{ pod, slot string }
	bindings := make(map[bindingKey][]bindingRow)
	if runtime != nil {
		for _, proof := range runtime.rows {
			if proof.ClusterUID == j.policy.Pods.ClusterUID {
				key := bindingKey{proof.PodUID, proof.Slot}
				bindings[key] = append(bindings[key], proof)
			}
		}
	}
	for _, pod := range pods.rows {
		node, exists := nodesByName[pod.NodeName]
		slots := j.policy.Slots
		if j.policy.UseDeclaredSlots && len(pod.Containers) != 0 {
			slots = make([]string, 0, len(pod.Containers))
			for _, c := range pod.Containers {
				slots = append(slots, c.Slot)
			}
		}
		if len(slots) > j.policy.MaxMembers-len(result.members) {
			return nil, ErrLimits
		}
		for _, slot := range slots {
			member, expiry := j.member(now, pw, nw, result.runtime.Window, runtimeFresh, pod, node, exists, slot, bindings[bindingKey{pod.UID, slot}])
			result.members = append(result.members, member)
			if !member.Resolved {
				result.ready = false
			} else {
				result.expiresAt = min(result.expiresAt, expiry, result.runtime.Window.validUntil(age))
			}
		}
	}
	digest, err := canonicalDigest(struct {
		Sources [3]SourceVector
		Members []Member
	}{Sources: [3]SourceVector{result.pods, result.nodes, result.runtime}, Members: result.members})
	if err != nil {
		return nil, err
	}
	result.digest = digest
	return result, nil
}

// A node/boot/container instance can belong to at most one Pod. Detect
// contradictory hints before checking receipts so evidence availability cannot
// silently select a winner or shrink the expected roster.
func uniqueRuntimeHints(pods []podRow, nodesByName map[string]nodeRow) bool {
	type instanceKey struct{ nodeUID, bootID, containerID string }
	seen := make(map[instanceKey]string)
	for _, pod := range pods {
		node, ok := nodesByName[pod.NodeName]
		if !ok || node.BootID == "" {
			continue
		}
		for _, container := range pod.Containers {
			if container.ID == "" {
				continue
			}
			key := instanceKey{node.UID, node.BootID, container.ID}
			if previous := seen[key]; previous != "" && previous != pod.UID {
				return false
			}
			seen[key] = pod.UID
		}
	}
	return true
}

func (j *joiner) member(now uint64, pw, nw, rw ObservationWindow, runtimeFresh bool, pod podRow, node nodeRow, nodeExists bool, slot string, bindings []bindingRow) (Member, uint64) {
	key := ExpectedKey{ClusterUID: j.policy.Pods.ClusterUID, PodUID: pod.UID, Slot: slot}
	unresolved := func(reason Reason) (Member, uint64) {
		return Member{Expected: key, Reason: reason}, 0
	}
	switch {
	case pod.NodeName == "":
		return unresolved(Unassigned)
	case !nodeExists:
		return unresolved(MissingNode)
	case len(bindings) == 0 || node.BootID == "":
		return unresolved(MissingRuntimeEvidence)
	case len(bindings) != 1:
		return unresolved(InstanceConflict)
	}
	proof := bindings[0]
	var container string
	switch {
	case slot == "" && len(pod.Containers) == 1:
		// Pod-level accounting uses only a single unambiguous container.
		container = pod.Containers[0].ID
	case slot != "":
		for _, c := range pod.Containers {
			if c.Slot == slot {
				container = c.ID
				break
			}
		}
	}
	switch {
	case !proof.AgentOnline || container == "":
		return unresolved(MissingRuntimeEvidence)
	case proof.NodeUID != node.UID || proof.BootID != node.BootID || proof.ContainerID != container:
		return unresolved(InstanceConflict)
	case !runtimeFresh || !proof.Window.current(now, j.policy.MaxAgeMS) ||
		!withinSkew(j.policy.MaxSkewMS, pw, nw, rw, proof.Window):
		return unresolved(StaleRuntimeEvidence)
	}
	return Member{
		Expected: key, Resolved: true,
		RuntimeKey: inventory.WorkloadKey(key.ClusterUID, node.UID, node.BootID, pod.UID, container),
	}, proof.Window.validUntil(j.policy.MaxAgeMS)
}

// Temporal proximity validates freshness only. It does not assert an atomic
// cross-resource read or compare any resource versions.
func withinSkew(maxSkew uint64, windows ...ObservationWindow) bool {
	earliest, latest := windows[0].StartedAt, windows[0].ObservedAt
	for _, w := range windows[1:] {
		earliest, latest = min(earliest, w.StartedAt), max(latest, w.ObservedAt)
	}
	return latest-earliest <= maxSkew
}
