package observation_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

func TestCurrentJoinPreservesIndependentExpectedMembers(t *testing.T) {
	view, stop := observation.RosterFixture(t,
		`{"metadata":{"namespace":"lab","name":"pending","uid":"pending"},"spec":{"containers":[{"name":"worker"}],"initContainers":[{"name":"setup"}]}}`,
		`{"metadata":{"namespace":"lab","name":"other","uid":"other"},"spec":{"nodeName":"host","ephemeralContainers":[{"name":"debug"}]}}`,
		`{"metadata":{"namespace":"lab","name":"empty","uid":"empty"},"spec":{"nodeName":"host"}}`)
	data, err := view.Read()
	if err != nil {
		t.Fatal(err)
	}
	// A diagnostic consumer can edit its copy, even while the exact LIST
	// remains current and the join still needs it.
	for i := range data.Pods {
		for k := range data.Pods[i].Slots {
			data.Pods[i].Slots[k].Name = "changed"
		}
		data.Pods[i].Name = ""
	}
	data.Nodes[0].UID = ""
	data.Pods = data.Pods[:0]
	r, err := roster.JoinCurrent(view)
	if err != nil {
		t.Fatal(err)
	}
	want := map[[2]string]roster.Reason{
		{"pod-uid", "worker"}: "",
		{"pending", "worker"}: roster.Unassigned, {"pending", "setup"}: roster.Unassigned,
		{"other", "debug"}: roster.MissingRuntimeEvidence, {"empty", ""}: roster.MissingRuntimeEvidence,
	}
	if r.AccountingReady() || !r.Matches(view) || r.PublicationRevision() != 1 {
		t.Fatal("joined roster lost publication identity or omitted unresolved members")
	}
	for _, m := range r.Members() {
		key := [2]string{m.Expected.PodUID, m.Expected.Slot}
		reason, ok := want[key]
		if !ok || m.Reason != reason || m.Resolved != (reason == "") {
			t.Fatalf("unexpected member %+v", m)
		}
		delete(want, key)
		if m.Resolved && (m.RuntimeKey.ContainerID != "containerd://abc" || m.RuntimeKey.BootID != "boot-uid") {
			t.Fatalf("wrong runtime identity %+v", m)
		}
	}
	if len(want) != 0 {
		t.Fatalf("lost independently expected slots: %v", want)
	}
	p, n, b := r.Pods(), r.Nodes(), r.Runtime()
	if p.ResourceVersion != "shared-rv" || n.ResourceVersion != "shared-rv" || b.ResourceVersion != "" ||
		p.Tenant != "tenant" || p.Enrollment != "api-enrollment" || b.Enrollment != "runtime-enrollment" ||
		b.IntentDigest == "" || b.TrustRevision != 1 || r.ExpiresAt() >= b.Window.ExpiresAt {
		t.Fatalf("incomplete or extended source provenance: %+v %+v %+v", p, n, b)
	}
	for _, pair := range []struct {
		got  roster.SourceVector
		want observation.RosterSource
	}{{p, data.PodSource}, {n, data.NodeSource}, {b, data.RuntimeSource}} {
		if pair.got.ContentDigest != fmt.Sprintf("sha256:%x", pair.want.ContentDigest) ||
			pair.got.OriginalWindow != pair.want.Window || pair.got.Generation != pair.want.Generation {
			t.Fatalf("source content or original bounds changed in join: %+v", pair.got)
		}
	}
	other, _ := observation.RosterFixture(t)
	if r.Matches(other) {
		t.Fatal("equal local revision from another issuer matched")
	}
	stop()
	if stale, err := roster.JoinCurrent(view); stale != nil || err == nil {
		t.Fatal("accepted a superseded original LIST")
	}
	if forged, err := roster.JoinCurrent(observation.RosterView{}); forged != nil || err == nil {
		t.Fatal("zero view minted a roster")
	}
}

func TestCurrentJoinRejectsConflictingSlotsOutsideCorroboratedPod(t *testing.T) {
	view, _ := observation.RosterFixture(t,
		`{"metadata":{"namespace":"lab","name":"other","uid":"other"},"spec":{"nodeName":"host","containers":[{"name":"a"},{"name":"b"}]},"status":{"containerStatuses":[{"name":"a","containerID":"containerd://other"},{"name":"b","containerID":"containerd://other"}]}}`)
	if r, err := roster.JoinCurrent(view); r != nil || !errors.Is(err, roster.ErrInvalidRows) {
		t.Fatalf("conflicting unrelated slots: got %v, %v", r, err)
	}
}

func TestJoinExpiryClampedAtFinalGuard(t *testing.T) {
	view, want := observation.RosterFixtureWithPeerCutoff(t)
	result, err := roster.JoinCurrent(view)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExpiresAt() != uint64(want.UnixMilli()) {
		t.Fatalf("join expiry %d, want final guarded cutoff %d", result.ExpiresAt(), want.UnixMilli())
	}
}
