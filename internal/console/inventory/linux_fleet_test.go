package inventory_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func linuxCut() model.Snapshot {
	start := roster().AsOf.Add(time.Minute)
	return model.Snapshot{
		APIVersion: "v1alpha1", TenantID: "tenant", SourceID: "fleet", SnapshotID: "cut", Revision: 5,
		AsOf: start, ExpiresAt: start.Add(time.Hour), Completeness: "COMPLETE",
	}
}

func linuxLeaf(id string) model.Snapshot {
	s := roster()
	s.SourceID = "source-" + id
	s.SnapshotID = "report-" + id
	s.Hosts = s.Hosts[:1]
	s.Hosts[0].ID = id
	s.Hosts[0].BootID = "boot-" + id
	s.Entities = []model.Entity{{
		ID: "process-" + id, HostID: id, Kind: "PROCESS", Name: "server", PID: 35, StartedAt: at,
	}}
	s.Software = []model.Software{{
		ID: "lib-" + id, HostID: id, Root: "/", Kind: "INSTALLED", Name: "lib", Version: "1:2-3", Provenance: "dpkg",
	}}
	s.Usages = []model.Usage{{
		EntityID: "process-" + id, SoftwareID: "lib-" + id, Kind: "LOADED", Version: "1:2-1",
		Source: "maps", ObservedAt: at, Quality: "exact",
	}}
	return s
}

func linuxOffline() model.Host {
	return model.Host{
		ID: "missing", Name: "linux", Kind: "LINUX", Status: "OFFLINE",
		EntitiesState: "UNKNOWN", SoftwareState: "UNKNOWN", UsagesState: "UNKNOWN", Gaps: []string{"agent unreachable"},
	}
}

func TestJoinLinuxRetainsEvidenceAndCutOrder(t *testing.T) {
	left, right := linuxLeaf("z"), linuxLeaf("a")
	left.Hosts[0].SoftwareState = "PARTIAL"
	left.Hosts[0].Gaps = []string{"image metadata missing"}
	left.ExpiresAt = left.AsOf.Add(5 * time.Minute)
	right.Hosts[0].UsagesState = "DENIED"
	right.Hosts[0].Gaps = []string{"usage collection denied"}
	right.Usages = nil
	systems := []inventory.LinuxSystem{
		{ID: "shared", Name: "App", Owner: "ops", Scope: "prod", SelectorRevision: "r1",
			Members: []inventory.LinuxMember{{HostID: "a", EntityID: "process-a"}, {HostID: "z", EntityID: "process-z"}}},
		{ID: "other", Name: "DB", Owner: "db", Scope: "test", SelectorRevision: "r2",
			Members: []inventory.LinuxMember{{HostID: "a", EntityID: "process-a"}}},
	}
	want := linuxCut()
	want.ExpiresAt = left.ExpiresAt
	want.Hosts = []model.Host{left.Hosts[0], right.Hosts[0], linuxOffline()}
	want.Entities = []model.Entity{left.Entities[0], right.Entities[0]}
	want.Software = []model.Software{left.Software[0], right.Software[0]}
	want.Usages = []model.Usage{left.Usages[0]}
	want.Systems = []model.System{
		{ID: "shared", Name: "App", Owner: "ops", Scope: "prod", SelectorRevision: "r1", EntityIDs: []string{"process-a", "process-z"}},
		{ID: "other", Name: "DB", Owner: "db", Scope: "test", SelectorRevision: "r2", EntityIDs: []string{"process-a"}},
	}
	got, err := inventory.JoinLinux(linuxCut(), []model.Host{linuxOffline()}, systems, []model.Snapshot{left, right})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected fleet snapshot: %+v", got)
	}
}

func TestJoinLinuxDistinguishesEmptyFromUnreported(t *testing.T) {
	cut := linuxCut()
	cut.ExpiresAt = cut.AsOf.Add(time.Minute)
	systems := []inventory.LinuxSystem{{
		ID: "app", Name: "App", Owner: "ops", Scope: "prod", SelectorRevision: "r1", Members: []inventory.LinuxMember{},
	}}
	empty := linuxLeaf("z")
	empty.Entities, empty.Software, empty.Usages = []model.Entity{}, []model.Software{}, []model.Usage{}
	got, err := inventory.JoinLinux(cut, []model.Host{}, systems, []model.Snapshot{empty})
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt != cut.ExpiresAt || got.Entities == nil || got.Software == nil || got.Usages == nil ||
		len(got.Systems) != 1 || got.Systems[0].EntityIDs == nil {
		t.Fatal("extended the roster deadline or lost explicit empty collections")
	}
	got, err = inventory.JoinLinux(cut, []model.Host{linuxOffline()}, []inventory.LinuxSystem{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Hosts, []model.Host{linuxOffline()}) || got.Systems == nil || got.Entities != nil || got.Software != nil || got.Usages != nil {
		t.Fatal("invented inventory for an offline host")
	}
}

func rejectLinux(t *testing.T, cut model.Snapshot, offline []model.Host, systems []inventory.LinuxSystem, leaves []model.Snapshot) {
	t.Helper()
	got, err := inventory.JoinLinux(cut, offline, systems, leaves)
	if err == nil || !reflect.DeepEqual(got, model.Snapshot{}) {
		t.Fatal("expected rejection without a partial snapshot")
	}
}

func TestJoinLinuxBindsRoster(t *testing.T) {
	leaves := []model.Snapshot{linuxLeaf("a"), linuxLeaf("b")}
	offline := []model.Host{linuxOffline()}
	systems := []inventory.LinuxSystem{}
	rejectLinux(t, linuxCut(), nil, systems, leaves)
	rejectLinux(t, linuxCut(), offline, nil, leaves)
	rejectLinux(t, linuxCut(), []model.Host{}, systems, nil)
	rejectLinux(t, linuxCut(), []model.Host{linuxOffline(), linuxOffline()}, systems, leaves)
	for name, change := range map[string]func(*model.Host){
		"status":           func(h *model.Host) { h.Status = "UNKNOWN" },
		"cluster":          func(h *model.Host) { h.Kind, h.ClusterUID, h.NodeUID = "KUBERNETES", "cluster", "node" },
		"online collision": func(h *model.Host) { h.ID = "a" },
		"missing reason":   func(h *model.Host) { h.Gaps = nil },
		"entities":         func(h *model.Host) { h.EntitiesState = "COMPLETE" },
		"software":         func(h *model.Host) { h.SoftwareState = "PARTIAL" },
		"usages":           func(h *model.Host) { h.UsagesState = "DENIED" },
	} {
		t.Run(name, func(t *testing.T) {
			h := linuxOffline()
			change(&h)
			rejectLinux(t, linuxCut(), []model.Host{h}, systems, leaves)
		})
	}
	for name, members := range map[string][]inventory.LinuxMember{
		"absent members":   nil,
		"other host":       {{HostID: "b", EntityID: "process-a"}},
		"offline member":   {{HostID: "missing", EntityID: "process-a"}},
		"unknown entity":   {{HostID: "a", EntityID: "absent"}},
		"missing host":     {{EntityID: "process-a"}},
		"duplicate member": {{HostID: "a", EntityID: "process-a"}, {HostID: "a", EntityID: "process-a"}},
	} {
		t.Run(name, func(t *testing.T) {
			system := inventory.LinuxSystem{ID: "app", Name: "App", Owner: "ops", Scope: "prod", SelectorRevision: "r1", Members: members}
			rejectLinux(t, linuxCut(), offline, []inventory.LinuxSystem{system}, leaves)
		})
	}
}

func TestJoinLinuxRequiresOnlyACompleteCutHeader(t *testing.T) {
	for name, change := range map[string]func(*model.Snapshot){
		"partial":           func(s *model.Snapshot) { s.Completeness, s.Gaps = "PARTIAL", []string{"unknown coverage"} },
		"closed window":     func(s *model.Snapshot) { s.ExpiresAt = s.AsOf },
		"preloaded host":    func(s *model.Snapshot) { s.Hosts = []model.Host{linuxOffline()} },
		"policy state":      func(s *model.Snapshot) { s.Policies = assigned().Policies },
		"empty assignments": func(s *model.Snapshot) { s.Assignments = []model.Assignment{} },
		"preloaded inventory": func(s *model.Snapshot) {
			s.Entities = []model.Entity{{ID: "external", HostID: "a", Kind: "TASK", Name: "task"}}
		},
		"recovery": func(s *model.Snapshot) { s.Recovery.Outcome, s.Recovery.Epoch = "active", "1" },
	} {
		t.Run(name, func(t *testing.T) {
			cut := linuxCut()
			change(&cut)
			rejectLinux(t, cut, []model.Host{}, []inventory.LinuxSystem{}, []model.Snapshot{linuxLeaf("a")})
		})
	}
}

func TestJoinLinuxChecksEachLeafBeforeCombining(t *testing.T) {
	for name, change := range map[string]func(*model.Snapshot){
		"wrong tenant":       func(s *model.Snapshot) { s.TenantID = "elsewhere" },
		"fleet source":       func(s *model.Snapshot) { s.SourceID = "fleet" },
		"duplicate producer": func(s *model.Snapshot) { s.SourceID = "source-b" },
		"partial":            func(s *model.Snapshot) { s.Completeness, s.Gaps = "PARTIAL", []string{"missing host"} },
		"second host":        func(s *model.Snapshot) { s.Hosts = append(s.Hosts, linuxOffline()) },
		"no host":            func(s *model.Snapshot) { s.Hosts = nil },
		"not online":         func(s *model.Snapshot) { s.Hosts[0].Status = "OFFLINE" },
		"kubernetes": func(s *model.Snapshot) {
			h := &s.Hosts[0]
			h.Kind, h.ClusterUID, h.NodeUID = "KUBERNETES", "cluster", "node"
		},
		"old heartbeat":  func(s *model.Snapshot) { s.Hosts[0].LastSeen = "2026-12-01T09:59:59Z" },
		"expired at cut": func(s *model.Snapshot) { s.ExpiresAt = linuxCut().AsOf },
		"future capture": func(s *model.Snapshot) {
			s.AsOf = linuxCut().AsOf.Add(time.Nanosecond)
			s.Hosts[0].LastSeen = s.AsOf.Format(time.RFC3339Nano)
		},
		"usage after capture":     func(s *model.Snapshot) { s.Usages[0].ObservedAt = "2026-12-01T10:00:30Z" },
		"missing complete domain": func(s *model.Snapshot) { s.Usages = nil },
		"entity collision": func(s *model.Snapshot) {
			s.Entities[0].ID, s.Usages[0].EntityID = "process-b", "process-b"
		},
		"software collision": func(s *model.Snapshot) {
			s.Software[0].ID, s.Usages[0].SoftwareID = "lib-b", "lib-b"
		},
		"cross-leaf dependency": func(s *model.Snapshot) { s.Entities[0].Dependencies = []string{"process-b"} },
		"foreign usage": func(s *model.Snapshot) {
			s.Usages[0].EntityID, s.Usages[0].SoftwareID, s.Usages[0].Version = "process-b", "lib-b", "1:2-2"
		},
		"system": func(s *model.Snapshot) {
			s.Systems = []model.System{{ID: "app", Name: "App", Owner: "ops", Scope: "prod", SelectorRevision: "r1", EntityIDs: []string{"process-a"}}}
		},
		"policy":     func(s *model.Snapshot) { s.Policies = assigned().Policies },
		"assignment": func(s *model.Snapshot) { s.Assignments = []model.Assignment{{}} },
		"alert":      func(s *model.Snapshot) { s.Alerts = []model.Alert{{}} },
		"recovery":   func(s *model.Snapshot) { s.Recovery.Epoch = "0" },
	} {
		t.Run(name, func(t *testing.T) {
			leaf := linuxLeaf("a")
			change(&leaf)
			rejectLinux(t, linuxCut(), []model.Host{}, []inventory.LinuxSystem{}, []model.Snapshot{leaf, linuxLeaf("b")})
		})
	}
}
