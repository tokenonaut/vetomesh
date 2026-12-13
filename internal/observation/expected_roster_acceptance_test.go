package observation_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

func TestExpectedRosterBeforeRuntime(t *testing.T) {
	cfg := observation.ExpectedRosterFixture(t,
		`{"metadata":{"namespace":"lab","name":"pending","uid":"pending"},"spec":{"containers":[{"name":"worker"}],"initContainers":[{"name":"setup"}]}}`,
		`{"metadata":{"namespace":"lab","name":"missing","uid":"missing"},"spec":{"nodeName":"absent","containers":[{"name":"worker"}]}}`,
		`{"metadata":{"namespace":"lab","name":"empty","uid":"empty"},"spec":{"nodeName":"host"}}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	view, err := observation.ReadExpectedRoster(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := roster.JoinExpected(view)
	if err != nil {
		t.Fatal(err)
	}
	want := map[[2]string]roster.Reason{
		{"pod-uid", "worker"}: roster.MissingRuntimeEvidence,
		{"pending", "worker"}: roster.Unassigned, {"pending", "setup"}: roster.Unassigned,
		{"missing", "worker"}: roster.MissingNode, {"empty", ""}: roster.MissingRuntimeEvidence,
	}
	if result.AccountingReady() || result.Runtime() != (roster.SourceVector{}) || result.PublicationRevision() != 0 {
		t.Fatal("an inventory-only result reported runtime evidence")
	}
	for _, member := range result.Members() {
		key := [2]string{member.Expected.PodUID, member.Expected.Slot}
		reason, ok := want[key]
		if !ok || member.Expected.ClusterUID != cfg.ClusterUID || member.Reason != reason ||
			member.Resolved || member.RuntimeKey != (inventory.TargetKey{}) {
			t.Fatalf("unexpected member %+v", member)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing expected members: %v", want)
	}
	for _, source := range []roster.SourceVector{result.Pods(), result.Nodes()} {
		if source.ResourceVersion != "shared-rv" || source.Generation != 1 || source.ContentDigest == "" ||
			source.Tenant != cfg.TenantID || source.TrustRevision != cfg.TrustRevision ||
			time.UnixMilli(int64(result.ExpiresAt())).After(cfg.ValidUntil) {
			t.Fatalf("invalid provenance or duration: %+v", source)
		}
	}
	cancel()
	if stale, err := roster.JoinExpected(view); stale != nil || err == nil {
		t.Fatal("accepted retired inventory watches")
	}
	if forged, err := roster.JoinExpected(observation.ExpectedRosterView{}); forged != nil || err == nil {
		t.Fatal("zero-value view minted an expected roster")
	}
}

func TestExpectedRosterRetiresOnPodWatchChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
	}{{"EOF", false}, {"same-name replacement", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, retire := observation.ExpectedRosterWatchFixture(t, tc.replace)
			view, err := observation.ReadExpectedRoster(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			before, err := roster.JoinExpected(view)
			if err != nil || len(before.Members()) != 1 || before.Members()[0].Expected.PodUID != "pod-uid" {
				t.Fatalf("initial expected roster: %v, %v", before, err)
			}
			retire()
			deadline := time.Now().Add(time.Second)
			for {
				result, err := roster.JoinExpected(view)
				if errors.Is(err, kubeinventory.ErrListChanged) && result == nil {
					return
				}
				if err != nil || time.Now().After(deadline) {
					t.Fatalf("original LIST did not retire on WATCH event: %v, %v", result, err)
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestExpectedRosterRejectsSwappedReadCredentials(t *testing.T) {
	cfg := observation.ExpectedRosterFixture(t)
	cfg.PodToken, cfg.NodeToken = cfg.NodeToken, cfg.PodToken
	view, err := observation.ReadExpectedRoster(t.Context(), cfg)
	var status *kubeinventory.StatusError
	if !errors.As(err, &status) || status.Code != 403 {
		t.Fatalf("wrong roles for enrolled readers: %v", err)
	}
	if result, err := roster.JoinExpected(view); result != nil || err == nil {
		t.Fatal("a partial unauthorized read minted an expected roster")
	}
}

func TestEmptyExpectedRosterCannotBeAccountingReady(t *testing.T) {
	view, err := observation.ReadExpectedRoster(t.Context(), observation.ExpectedEmptyRosterFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := roster.JoinExpected(view)
	if err != nil || len(result.Members()) != 0 || result.AccountingReady() {
		t.Fatalf("empty expected roster implied runtime evidence: %v, %v", result, err)
	}
}

func TestExpectedRosterUsesDeclaredSlotsWithConflictingRuntimeHints(t *testing.T) {
	cfg := observation.ExpectedRosterFixture(t,
		`{"metadata":{"namespace":"lab","name":"other","uid":"other"},"spec":{"nodeName":"host","containers":[{"name":"worker"}]},"status":{"containerStatuses":[{"name":"worker","containerID":"containerd://abc"}]}}`)
	view, err := observation.ReadExpectedRoster(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := roster.JoinExpected(view)
	if err != nil {
		t.Fatal(err)
	}
	members := result.Members()
	if len(members) != 2 || members[0].Expected.PodUID != "other" || members[1].Expected.PodUID != "pod-uid" {
		t.Fatalf("runtime hints changed expected membership: %v", members)
	}
	for _, member := range members {
		if member.Resolved || member.Reason != roster.MissingRuntimeEvidence {
			t.Fatalf("runtime hints resolved an expected member: %v", member)
		}
	}
}
