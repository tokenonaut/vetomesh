package main

import (
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

func consoleMatchFixture() (model.Snapshot, observation.RosterInputs) {
	host := func(id, name, uid, boot string) model.Host {
		return model.Host{ID: id, Name: name, Kind: "KUBERNETES", ClusterUID: "cluster", NodeUID: uid, BootID: boot,
			Status: "UNKNOWN", EntitiesState: "PARTIAL", SoftwareState: "UNKNOWN", UsagesState: "UNKNOWN", Gaps: []string{"agent unavailable"}}
	}
	container := func(id, host, pod, role, name, cid string) model.Entity {
		return model.Entity{ID: id, HostID: host, PlacementID: pod, Kind: "CONTAINER", Role: role, Name: name,
			ContainerID: cid, Root: "/", ImageDigest: "sha256:" + strings.Repeat("a", 64)}
	}
	s := model.Snapshot{
		APIVersion: "v1alpha1", TenantID: "tenant", SourceID: "src", SnapshotID: "cut", Revision: 1,
		AsOf: time.Unix(100, 0), ExpiresAt: time.Unix(160, 0), Completeness: "COMPLETE", Systems: []model.System{},
		Hosts: []model.Host{host("ha", "east", "n1", "b1"), host("hb", "west", "n2", "b2")},
		Entities: []model.Entity{
			container("ca", "ha", "pa", "REGULAR", "web", "containerd://a"),
			{ID: "pa", HostID: "ha", Kind: "POD", Name: "first", Namespace: "apps", UID: "u1"},
			container("cb", "hb", "pb", "REGULAR", "web", "containerd://a"),
			{ID: "pb", HostID: "hb", Kind: "POD", Name: "second", Namespace: "apps", UID: "u2"},
			{ID: "owner", HostID: "ha", Kind: "WORKLOAD", Name: "sample", Namespace: "apps", UID: "owner-uid"},
			container("ci", "ha", "pa", "INIT", "setup", "cri-o://b"),
			container("ce", "ha", "pa", "EPHEMERAL", "debug", "containerd://c"),
		},
	}
	in := observation.RosterInputs{
		NodeSource: observation.RosterSource{Tenant: "tenant", ClusterUID: "cluster"},
		PodSource:  observation.RosterSource{Tenant: "tenant", ClusterUID: "cluster", Namespace: "apps"},
		Nodes: []kubeinventory.OriginalRow{
			{Row: kubeinventory.Row{Name: "west", UID: "n2", BootID: "b2"}},
			{Row: kubeinventory.Row{Name: "east", UID: "n1", BootID: "b1"}},
		},
		Pods: []kubeinventory.OriginalRow{
			{Row: kubeinventory.Row{Name: "first", Namespace: "apps", UID: "u1", NodeName: "east"}, Slots: []kubeinventory.OriginalSlot{
				{Kind: "ephemeral", Name: "debug", ContainerID: "containerd://c"},
				{Kind: "init", Name: "setup", ContainerID: "cri-o://b"},
				{Kind: "regular", Name: "web", ContainerID: "containerd://a"},
			}},
			{Row: kubeinventory.Row{Name: "second", Namespace: "apps", UID: "u2", NodeName: "west"}, Slots: []kubeinventory.OriginalSlot{
				{Kind: "regular", Name: "web", ContainerID: "containerd://a"},
			}},
		},
	}
	return s, in
}

func TestMatchConsoleRoster(t *testing.T) {
	s, in := consoleMatchFixture()
	s.Entities[0].Namespace = "apps"
	if err := inventory.Validate(s); err != nil {
		t.Fatal(err)
	}
	if err := matchConsoleRoster(s, in); err != nil {
		t.Fatal(err)
	}
}

func TestMatchConsoleRosterEmptyNamespace(t *testing.T) {
	s, in := consoleMatchFixture()
	in.Pods = []kubeinventory.OriginalRow{}
	s.Entities = []model.Entity{}
	if err := matchConsoleRoster(s, in); err != nil {
		t.Fatal(err)
	}
	s.Entities = nil
	if err := matchConsoleRoster(s, in); err == nil {
		t.Fatal("treated absent entities as an empty list")
	}
	s.Entities = []model.Entity{}
	s.Hosts[0].BootID, in.Nodes[1].BootID = "", ""
	if err := matchConsoleRoster(s, in); err == nil {
		t.Fatal("accepted a node with no boot identity")
	}
}

func TestMatchConsoleRosterRejectsConflict(t *testing.T) {
	var s model.Snapshot
	var in observation.RosterInputs
	for name, change := range map[string]func(){
		"partial roster":      func() { s.Completeness, s.Gaps = "PARTIAL", []string{"incomplete"} },
		"tenant":              func() { s.TenantID = "another" },
		"cluster":             func() { s.Hosts[0].ClusterUID = "another" },
		"missing namespace":   func() { in.PodSource.Namespace = "" },
		"conflicting sources": func() { in.NodeSource.ClusterUID = "another" },
		"missing host": func() {
			in.Nodes = append(in.Nodes, kubeinventory.OriginalRow{Row: kubeinventory.Row{Name: "new", UID: "n3", BootID: "b3"}})
		},
		"extra host": func() { in.Nodes = in.Nodes[:1] },
		"mixed hosts": func() {
			s.Hosts = append(s.Hosts, model.Host{ID: "other", Kind: "LINUX", Name: "local", Status: "UNKNOWN",
				EntitiesState: "UNKNOWN", SoftwareState: "UNKNOWN", UsagesState: "UNKNOWN", Gaps: []string{"offline"}})
		},
		"replaced node":       func() { in.Nodes[0].UID = "replacement" },
		"reboot":              func() { in.Nodes[1].BootID = "new-boot" },
		"deleting node":       func() { in.Nodes[1].Deleting = true },
		"ambiguous host name": func() { s.Hosts[1].Name = "east" },
		"deleting Pod":        func() { in.Pods[0].Deleting = true },
		"unscheduled Pod":     func() { in.Pods[0].NodeName = "" },
		"moved Pod":           func() { in.Pods[0].NodeName = "west" },
		"replaced Pod":        func() { in.Pods[0].UID = "replacement" },
		"renamed Pod":         func() { in.Pods[1].Name = "other" },
		"missing Pod":         func() { s.Entities = append(s.Entities[:2], s.Entities[4:]...) },
		"extra Pod":           func() { in.Pods = in.Pods[:1] },
		"Pod namespace":       func() { s.Entities[1].Namespace = "other" },
		"workload namespace":  func() { s.Entities[4].Namespace = "other" },
		"container namespace": func() { s.Entities[0].Namespace = "other" },
		"no slots": func() {
			in.Pods[1].Slots = nil
			s.Entities = append(s.Entities[:2], s.Entities[3:]...)
		},
		"missing container": func() { s.Entities = s.Entities[:6] },
		"extra container":   func() { in.Pods[0].Slots = in.Pods[0].Slots[:2] },
		"duplicate slot": func() {
			extra := s.Entities[0]
			extra.ID, extra.ContainerID = "duplicate", "containerd://other"
			s.Entities = append([]model.Entity{extra}, s.Entities...)
		},
		"other role":      func() { s.Entities[6].Role = "INIT" },
		"sidecar":         func() { s.Entities[5].Role = "SIDECAR" },
		"standalone":      func() { s.Entities[0].Role, s.Entities[0].PlacementID = "STANDALONE", "" },
		"other slot":      func() { s.Entities[6].Name = "other" },
		"missing status":  func() { in.Pods[0].Slots[0].ContainerID = "" },
		"runtime changed": func() { s.Entities[6].ContainerID = "cri-o://c" },
		"restarted":       func() { s.Entities[6].ContainerID = "containerd://new" },
	} {
		t.Run(name, func(t *testing.T) {
			s, in = consoleMatchFixture()
			change()
			if err := inventory.Validate(s); err != nil {
				t.Fatalf("invalid console fixture: %v", err)
			}
			if err := matchConsoleRoster(s, in); err == nil {
				t.Fatal("accepted a conflicting roster")
			}
		})
	}
}

func TestMatchConsoleRosterRequiresQualifiedID(t *testing.T) {
	for _, id := range []string{"bare", "cri://", "://id", "invalid_://id", "cri://nested://id", "cri://" + strings.Repeat("x", 257)} {
		s, in := consoleMatchFixture()
		s.Entities[6].ContainerID = id
		in.Pods[0].Slots[0].ContainerID = id
		if err := matchConsoleRoster(s, in); err == nil {
			t.Errorf("accepted unqualified container ID %q", id)
		}
	}
}
