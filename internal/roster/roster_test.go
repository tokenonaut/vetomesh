package roster

import (
	"errors"
	"testing"
)

type fixture struct {
	j       *joiner
	p, n, b sourceInput
	pods    []podRow
	nodes   []nodeRow
	binds   []bindingRow
	now     uint64
}

func makeFixture(t *testing.T) fixture {
	t.Helper()
	pod := sourceScope{Kind: "pods", SourceID: "api-pods", Reader: "pod-reader", Epoch: "p1",
		ClusterUID: "cluster-1", Enrollment: "enrolled", Endpoint: "api", Namespace: "apps", Selector: "app=web", IntentRevision: "intent-1", Tenant: "tenant", IntentDigest: "intent-digest", TrustRevision: 1}
	node := sourceScope{Kind: "nodes", SourceID: "api-nodes", Reader: "node-reader", Epoch: "n1",
		ClusterUID: "cluster-1", Enrollment: "enrolled", Endpoint: "api", IntentRevision: "intent-1", Tenant: "tenant", IntentDigest: "intent-digest", TrustRevision: 1}
	runtime := sourceScope{Kind: "bindings", SourceID: "verified-runtime", Reader: "runtime-reader", Epoch: "r1",
		ClusterUID: "cluster-1", Enrollment: "runtime-enrolled", Endpoint: "runtime", Namespace: "apps", IntentRevision: "intent-1", Tenant: "tenant", IntentDigest: "intent-digest", TrustRevision: 1}
	j, err := newJoiner(joinPolicy{Pods: pod, Nodes: node, Runtime: runtime, Slots: []string{"worker"},
		MaxMembers: 30, MaxNodes: 10, MaxBindings: 40, MaxAgeMS: 100, MaxSkewMS: 20})
	if err != nil {
		t.Fatal(err)
	}
	withScope := func(scope sourceScope, rv string) sourceInput {
		return sourceInput{Scope: scope, ResourceVersion: rv, Generation: 1, Complete: true,
			Window: ObservationWindow{StartedAt: 100, ObservedAt: 105, ExpiresAt: 200}}
	}
	binding := withScope(runtime, "")
	binding.Window.ObservedAt = 107
	return fixture{
		j: j, p: withScope(pod, "opaque/Pod"), n: withScope(node, "independent+node@version"),
		b: binding, now: 110,
		pods: []podRow{{UID: "pod-1", Name: "web", Namespace: "apps", NodeName: "node-name",
			Containers: []containerRef{{Slot: "worker", ID: "container-1"}}}},
		nodes: []nodeRow{{UID: "node-1", Name: "node-name", BootID: "boot-1"}},
		binds: []bindingRow{{ClusterUID: "cluster-1", PodUID: "pod-1", NodeUID: "node-1", BootID: "boot-1",
			Slot: "worker", ContainerID: "container-1", AgentOnline: true,
			Window: ObservationWindow{StartedAt: 104, ObservedAt: 106, ExpiresAt: 150}}},
	}
}

func (f fixture) evaluate() (*Result, error) {
	pods, err := f.j.issuePods(f.p, f.pods)
	if err != nil {
		return nil, err
	}
	nodes, err := f.j.issueNodes(f.n, f.nodes)
	if err != nil {
		return nil, err
	}
	bindings, err := f.j.issueBindings(f.b, f.binds)
	if err != nil {
		return nil, err
	}
	return f.j.join(f.now, pods, nodes, bindings)
}

func TestIndependentOpaqueVersionsResolveOnlyCorroboratedRuntimeIdentity(t *testing.T) {
	f := makeFixture(t)
	got, err := f.evaluate()
	if err != nil {
		t.Fatal(err)
	}
	members := got.Members()
	if len(members) != 1 || !members[0].Resolved || members[0].RuntimeKey.NodeUID != "node-1" ||
		members[0].RuntimeKey.PodUID != "pod-1" || members[0].RuntimeKey.BootID != "boot-1" ||
		members[0].RuntimeKey.ContainerID != "container-1" {
		t.Fatalf("unexpected joined roster: %#v", members)
	}
	if got.Pods().ResourceVersion != "opaque/Pod" || got.Nodes().ResourceVersion != "independent+node@version" ||
		got.ExpiresAt() != 150 || got.Digest() == "" || !got.AccountingReady() {
		t.Fatal("joined provenance, limits or disposition not preserved")
	}
}

func TestUnresolvedExpectedMemberNeverGetsAFabricatedRuntimeKey(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*fixture)
		reason Reason
	}{
		"unassigned":              {func(f *fixture) { f.pods[0].NodeName = "" }, Unassigned},
		"missing node":            {func(f *fixture) { f.nodes = nil }, MissingNode},
		"replacement node":        {func(f *fixture) { f.nodes[0].UID = "replacement" }, InstanceConflict},
		"rebooted node":           {func(f *fixture) { f.nodes[0].BootID = "reboot" }, InstanceConflict},
		"missing agent":           {func(f *fixture) { f.binds = nil }, MissingRuntimeEvidence},
		"offline agent":           {func(f *fixture) { f.binds[0].AgentOnline = false }, MissingRuntimeEvidence},
		"replaced pod":            {func(f *fixture) { f.pods[0].UID = "pod-2" }, MissingRuntimeEvidence},
		"container replacement":   {func(f *fixture) { f.pods[0].Containers[0].ID = "replacement" }, InstanceConflict},
		"expired runtime proof":   {func(f *fixture) { f.binds[0].Window.ExpiresAt = f.now }, StaleRuntimeEvidence},
		"skewed runtime proof":    {func(f *fixture) { f.binds[0].Window.StartedAt = 70 }, StaleRuntimeEvidence},
		"wrong cluster proof":     {func(f *fixture) { f.binds[0].ClusterUID = "other-cluster" }, MissingRuntimeEvidence},
		"wrong slot":              {func(f *fixture) { f.binds[0].Slot = "sidecar" }, MissingRuntimeEvidence},
		"duplicate runtime proof": {func(f *fixture) { f.binds = append(f.binds, f.binds[0]) }, InstanceConflict},
		"missing slot hint":       {func(f *fixture) { f.pods[0].Containers = nil }, MissingRuntimeEvidence},
	} {
		t.Run(name, func(t *testing.T) {
			f := makeFixture(t)
			tc.change(&f)
			got, err := f.evaluate()
			if err != nil {
				t.Fatal(err)
			}
			members := got.Members()
			if len(members) != 1 || members[0].Expected.PodUID != f.pods[0].UID || members[0].Expected.Slot != "worker" ||
				got.AccountingReady() || members[0].Resolved || members[0].RuntimeKey.NodeUID != "" ||
				members[0].Reason != tc.reason {
				t.Fatalf("expected unresolved reason %s with no key, got %#v", tc.reason, members)
			}
		})
	}
}

func TestRejectsInputVectorWithoutFreshCompleteAuthority(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*fixture)
		err    error
	}{
		"partial nodes":      {func(f *fixture) { f.n.Complete = false }, ErrIncomplete},
		"partial pods":       {func(f *fixture) { f.p.Complete = false }, ErrIncomplete},
		"wrong cluster":      {func(f *fixture) { f.n.Scope.ClusterUID = "cluster-2" }, ErrScope},
		"wrong namespace":    {func(f *fixture) { f.p.Scope.Namespace = "other" }, ErrScope},
		"narrowed nodes":     {func(f *fixture) { f.n.Scope.Selector = "selected=true" }, ErrScope},
		"wrong epoch":        {func(f *fixture) { f.n.Scope.Epoch = "new-unenrolled-epoch" }, ErrScope},
		"expired nodes":      {func(f *fixture) { f.n.Window.ExpiresAt = f.now }, ErrStale},
		"future pods":        {func(f *fixture) { f.p.Window.ObservedAt = f.now + 1 }, ErrStale},
		"skewed sources":     {func(f *fixture) { f.n.Window.StartedAt = 70 }, ErrStale},
		"mixed node mapping": {func(f *fixture) { f.nodes = append(f.nodes, nodeRow{UID: "node-2", Name: "node-name"}) }, ErrInvalidRows},
		"duplicate pod UID":  {func(f *fixture) { f.pods = append(f.pods, f.pods[0]) }, ErrInvalidRows},
	} {
		t.Run(name, func(t *testing.T) {
			f := makeFixture(t)
			tc.change(&f)
			got, err := f.evaluate()
			if got != nil || !errors.Is(err, tc.err) {
				t.Fatalf("got %#v, %v; want no result and %v", got, err, tc.err)
			}
		})
	}
}

func TestMissingRuntimeSourceKeepsDiagnosticExpectedMembership(t *testing.T) {
	f := makeFixture(t)
	pods, err := f.j.issuePods(f.p, f.pods)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := f.j.issueNodes(f.n, f.nodes)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.j.join(f.now, pods, nodes, &observation[bindingRow]{}); result != nil || !errors.Is(err, ErrUntrusted) {
		t.Fatalf("forged runtime source: %#v %v", result, err)
	}
	result, err := f.j.join(f.now, pods, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	roster := result.Members()
	if len(roster) != 1 || result.AccountingReady() || roster[0].Reason != MissingRuntimeEvidence {
		t.Fatalf("lost expected member without a runtime source: %#v", roster)
	}
}

func TestCanonicalJoinAndCopiedObservations(t *testing.T) {
	f := makeFixture(t)
	f.pods = append(f.pods, podRow{UID: "pod-0", Name: "idle", Namespace: "apps"})
	f.nodes = append(f.nodes, nodeRow{UID: "node-0", Name: "unused"})
	first, err := f.evaluate()
	if err != nil {
		t.Fatal(err)
	}
	f.pods[0], f.pods[1] = f.pods[1], f.pods[0]
	f.nodes[0], f.nodes[1] = f.nodes[1], f.nodes[0]
	reordered, err := f.evaluate()
	if err != nil || reordered.Digest() != first.Digest() || reordered.Members()[0].Expected.PodUID != "pod-0" {
		t.Fatalf("order affected join: %v %v", reordered, err)
	}

	pods, err := f.j.issuePods(f.p, f.pods)
	if err != nil {
		t.Fatal(err)
	}
	f.pods[1].Containers[0].ID = "changed"
	nodes, err := f.j.issueNodes(f.n, f.nodes)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := f.j.issueBindings(f.b, f.binds)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := f.j.join(f.now, pods, nodes, bindings)
	if err != nil || copied.Digest() != first.Digest() {
		t.Fatalf("mutated caller-owned data changed issued observation: %v %v", copied, err)
	}
	members := copied.Members()
	members[1].RuntimeKey.ContainerID = "another-change"
	if copied.Members()[1].RuntimeKey.ContainerID != "container-1" {
		t.Fatal("returned member slice was mutable")
	}
	changed, err := f.evaluate()
	if err != nil || changed.Pods().Generation != first.Pods().Generation ||
		changed.Pods().ContentDigest == first.Pods().ContentDigest || changed.Digest() == first.Digest() {
		t.Fatalf("row changes within one generation were not distinguished: %v %v", changed, err)
	}
}

func TestUnresolvedSlotAndPartialRefreshCannotShrinkExpectedRoster(t *testing.T) {
	f := makeFixture(t)
	for _, id := range []string{"2", "3", "4", "5", "6", "7", "8", "9", "10"} {
		pod := f.pods[0]
		pod.UID, pod.Name = "pod-"+id, "pod-"+id
		binding := f.binds[0]
		binding.PodUID = pod.UID
		if id == "9" || id == "10" {
			pod.Containers = []containerRef{{Slot: "worker"}}
		} else {
			binding.ContainerID = "container-" + id
			pod.Containers = []containerRef{{Slot: "worker", ID: binding.ContainerID}}
			f.binds = append(f.binds, binding)
		}
		f.pods = append(f.pods, pod)
	}
	first, err := f.evaluate()
	if err != nil {
		t.Fatal(err)
	}
	resolved := 0
	for _, member := range first.Members() {
		if member.Resolved {
			resolved++
		}
	}
	if len(first.Members()) != 10 || resolved != 8 || first.AccountingReady() {
		t.Fatalf("unresolved members vanished from ten expected targets: %#v", first.Members())
	}
	f.p.Complete = false
	f.pods = f.pods[:8]
	result, err := f.evaluate()
	if result != nil || !errors.Is(err, ErrIncomplete) {
		t.Fatalf("lost page yielded a narrowed roster: %v %v", result, err)
	}
	if len(first.Members()) != 10 || first.EvaluatedAt() != f.now {
		t.Fatal("failed refresh modified older result")
	}
}

func TestOneRuntimeInstanceCannotResolveMultipleExpectedPods(t *testing.T) {
	f := makeFixture(t)
	second := f.pods[0]
	second.UID, second.Name = "pod-2", "web-2"
	f.pods = append(f.pods, second)
	binding := f.binds[0]
	binding.PodUID = second.UID
	f.binds = append(f.binds, binding)
	for _, reverse := range []bool{false, true} {
		if reverse {
			f.pods[0], f.pods[1] = f.pods[1], f.pods[0]
			f.binds[0], f.binds[1] = f.binds[1], f.binds[0]
		}
		if result, err := f.evaluate(); result != nil || !errors.Is(err, ErrInvalidRows) {
			t.Fatalf("shared node/boot/container resolved twice or narrowed roster: %#v %v", result, err)
		}
	}
	// The conflicting Pod hint is a contradiction even when its independent
	// receipt is missing. Do not select the other candidate by availability.
	f.binds = f.binds[1:]
	if result, err := f.evaluate(); result != nil || !errors.Is(err, ErrInvalidRows) {
		t.Fatalf("receipt availability picked a winner from contradictory hints: %#v %v", result, err)
	}
}

func TestContainerIdentifiersOnDistinctNodesRemainDistinct(t *testing.T) {
	f := makeFixture(t)
	second := f.pods[0]
	second.UID, second.Name, second.NodeName = "pod-2", "web-2", "node-2-name"
	f.pods = append(f.pods, second)
	f.nodes = append(f.nodes, nodeRow{UID: "node-2", Name: second.NodeName, BootID: "boot-2"})
	binding := f.binds[0]
	binding.PodUID, binding.NodeUID, binding.BootID = second.UID, "node-2", "boot-2"
	f.binds = append(f.binds, binding)
	result, err := f.evaluate()
	if err != nil || !result.AccountingReady() || len(result.Members()) != 2 {
		t.Fatalf("distinct node-bounded instances did not resolve: %v %v", result, err)
	}
}
