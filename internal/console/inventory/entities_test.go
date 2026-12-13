package inventory_test

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func running() model.Snapshot {
	s := roster()
	h := &s.Hosts[1]
	h.Status, h.BootID, h.LastSeen, h.EntitiesState = "ONLINE", "other", at, "COMPLETE"
	s.Entities = []model.Entity{
		{ID: "p", HostID: "host", Name: "worker", Kind: "PROCESS", PID: 12, StartedAt: at, ParentID: "init", PlacementID: "service"},
		{ID: "init", HostID: "host", Name: "init", Kind: "PROCESS", PID: 1, StartedAt: at},
		{ID: "service", HostID: "host", Name: "worker", Kind: "SERVICE", Dependencies: []string{"init"}},
		{ID: "pod", HostID: "worker", Name: "pod", Kind: "POD", Namespace: "ns", UID: "pod-uid", OwnerID: "work"},
		{ID: "work", HostID: "worker", Name: "work", Kind: "WORKLOAD", Namespace: "ns", UID: "work-uid"},
		{ID: "container", HostID: "worker", Name: "app", Kind: "CONTAINER", PlacementID: "pod", ContainerID: "cri://123", ImageDigest: hash, Role: "SIDECAR", Root: "container-root"},
	}
	s.Systems = []model.System{
		{ID: "system", Name: "A", Owner: "ops", Scope: "services", SelectorRevision: "1", EntityIDs: []string{"p", "container"}},
		{ID: "other", Name: "B", Owner: "ops", Scope: "all", SelectorRevision: "1", EntityIDs: []string{"p"}},
	}
	return s
}

func TestInstanceGraph(t *testing.T) {
	check(t, running, map[string]func(*model.Snapshot){
		"pod and workload share a UID":       func(s *model.Snapshot) { s.Entities[4].UID = s.Entities[3].UID },
		"duplicate workload UID on one host": func(s *model.Snapshot) { w := s.Entities[4]; w.ID = "alias"; s.Entities = append(s.Entities, w) },
		"standalone role under a pod":        func(s *model.Snapshot) { s.Entities[5].Role = "STANDALONE" },
		"invalid container role":             func(s *model.Snapshot) { s.Entities[5].Role = "APP" },
		"invalid entity kind":                func(s *model.Snapshot) { s.Entities[2].Kind = "HOST" },
		"malformed execution time":           func(s *model.Snapshot) { s.Entities[0].StartedAt = "2026-12-01T10:00:00,999Z" },
		"duplicate ID":                       func(s *model.Snapshot) { s.Entities[0].ID = "work" },
		"process without start":              func(s *model.Snapshot) { s.Entities[0].StartedAt = "" },
		"reused live PID":                    func(s *model.Snapshot) { s.Entities[0].PID = 1 },
		"invalid pid":                        func(s *model.Snapshot) { s.Entities[0].PID = -1 },
		"unreported boot":                    func(s *model.Snapshot) { s.Hosts[0].Status = "OFFLINE"; s.Hosts[0].BootID = "" },
		"wrong domain":                       func(s *model.Snapshot) { s.Hosts[1].EntitiesState = "UNKNOWN" },
		"owner cycle":                        func(s *model.Snapshot) { s.Entities[4].OwnerID = "work" },
		"wrong namespace":                    func(s *model.Snapshot) { s.Entities[4].Namespace = "other" },
		"missing owner":                      func(s *model.Snapshot) { s.Entities[3].OwnerID = "gone" },
		"unknown placement":                  func(s *model.Snapshot) { s.Entities[2].PlacementID = "gone" },
		"placement cycle":                    func(s *model.Snapshot) { s.Entities[2].PlacementID = "p" },
		"process cycle":                      func(s *model.Snapshot) { s.Entities[1].ParentID = "p" },
		"cross host link":                    func(s *model.Snapshot) { s.Entities[0].PlacementID = "container" },
		"missing dependency":                 func(s *model.Snapshot) { s.Entities[2].Dependencies = []string{"gone"} },
		"missing pod UID":                    func(s *model.Snapshot) { s.Entities[3].UID = "" },
		"missing container":                  func(s *model.Snapshot) { s.Entities[5].ContainerID = "" },
		"image tag alone":                    func(s *model.Snapshot) { s.Entities[5].ImageDigest = "latest" },
		"wrong pod":                          func(s *model.Snapshot) { s.Entities[5].PlacementID = "work" },
		"linux pod":                          func(s *model.Snapshot) { s.Entities[3].HostID = "host" },
		"missing member":                     func(s *model.Snapshot) { s.Systems[0].EntityIDs = []string{"absent"} },
		"roster with unknown membership":     func(s *model.Snapshot) { s.Systems[0].EntityIDs = nil },
		"system with no owner":               func(s *model.Snapshot) { s.Systems[0].Owner = "" },
		"duplicate member":                   func(s *model.Snapshot) { s.Systems[0].EntityIDs = []string{"p", "p"} },
	})
}

func TestLinuxAndKubernetesEntities(t *testing.T) {
	s := running()
	s.Entities[3].OwnerID = ""
	for _, kind := range []string{"SESSION", "MODULE", "TIMER", "PROJECT", "TASK", "GROUP"} {
		s.Entities = append(s.Entities, model.Entity{ID: kind, Name: kind, Kind: kind, HostID: "host"})
	}
	s.Entities = append(s.Entities, model.Entity{ID: "kt", Name: "worker", Kind: "KERNEL_THREAD", HostID: "host", PID: 8, StartedAt: at})
	for _, role := range []string{"REGULAR", "INIT", "EPHEMERAL", "STANDALONE"} {
		c := s.Entities[5]
		c.ID, c.Role, c.ContainerID, c.Name = role, role, role, role
		if role == "STANDALONE" {
			c.HostID, c.PlacementID = "host", "PROJECT"
		}
		s.Entities = append(s.Entities, c)
	}
	if err := inventory.Validate(s); err != nil {
		t.Fatal(err)
	}
}
