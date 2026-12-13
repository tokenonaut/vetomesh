package inventory_test

import (
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const at = "2026-12-01T10:00:00Z"

func roster() model.Snapshot {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return model.Snapshot{
		APIVersion: "v1alpha1", TenantID: "tenant", SourceID: "approved", SnapshotID: "dec", Revision: 1,
		AsOf: now, ExpiresAt: now.Add(time.Hour), Completeness: "COMPLETE",
		Systems: []model.System{}, Entities: []model.Entity{}, Software: []model.Software{}, Usages: []model.Usage{},
		Hosts: []model.Host{
			{ID: "host", Name: "linux", Kind: "LINUX", Status: "ONLINE", BootID: "boot", LastSeen: at,
				EntitiesState: "COMPLETE", SoftwareState: "COMPLETE", UsagesState: "COMPLETE"},
			{ID: "worker", Name: "node", Kind: "KUBERNETES", ClusterUID: "cluster", NodeUID: "node", Status: "UNENROLLED",
				EntitiesState: "PENDING", SoftwareState: "DENIED", UsagesState: "UNSUPPORTED", Gaps: []string{"agent missing"}},
		},
	}
}

func check(t *testing.T, fixture func() model.Snapshot, invalid map[string]func(*model.Snapshot)) {
	t.Helper()
	if err := inventory.Validate(fixture()); err != nil {
		t.Fatal(err)
	}
	for name, change := range invalid {
		t.Run(name, func(t *testing.T) {
			s := fixture()
			change(&s)
			if err := inventory.Validate(s); err == nil {
				t.Fatal("accepted invalid snapshot")
			}
		})
	}
}

func TestRoster(t *testing.T) {
	check(t, roster, map[string]func(*model.Snapshot){
		"unsupported version":       func(s *model.Snapshot) { s.APIVersion = "v2" },
		"ambiguous source":          func(s *model.Snapshot) { s.SourceID = " approved" },
		"missing tenant":            func(s *model.Snapshot) { s.TenantID = "" },
		"control in ID":             func(s *model.Snapshot) { s.SnapshotID = "a\x00b" },
		"nonpositive revision":      func(s *model.Snapshot) { s.Revision = 0 },
		"unsafe revision":           func(s *model.Snapshot) { s.Revision = 1 << 53 },
		"zero observation":          func(s *model.Snapshot) { s.AsOf = time.Time{} },
		"expiry at capture":         func(s *model.Snapshot) { s.ExpiresAt = s.AsOf },
		"unknown completeness":      func(s *model.Snapshot) { s.Completeness = "FULL" },
		"missing roster":            func(s *model.Snapshot) { s.Hosts = nil },
		"absent systems":            func(s *model.Snapshot) { s.Systems = nil },
		"partial without reason":    func(s *model.Snapshot) { s.Completeness = "PARTIAL" },
		"complete with roster gaps": func(s *model.Snapshot) { s.Gaps = []string{"host list truncated"} },
		"duplicate host":            func(s *model.Snapshot) { s.Hosts = append(s.Hosts, s.Hosts[0]) },
		"duplicate node":            func(s *model.Snapshot) { h := s.Hosts[1]; h.ID = "other"; s.Hosts = append(s.Hosts, h) },
		"missing node":              func(s *model.Snapshot) { s.Hosts[1].NodeUID = "" },
		"fictitious cluster":        func(s *model.Snapshot) { s.Hosts[0].ClusterUID = "cluster" },
		"absent complete domain":    func(s *model.Snapshot) { s.Software = nil },
		"absent domain state":       func(s *model.Snapshot) { s.Hosts[1].UsagesState = "" },
		"unknown host status":       func(s *model.Snapshot) { s.Hosts[1].Status = "OK" },
		"incomplete without reason": func(s *model.Snapshot) { s.Hosts[1].Gaps = nil },
		"empty gap":                 func(s *model.Snapshot) { s.Hosts[1].Gaps = []string{" "} },
		"missing live boot":         func(s *model.Snapshot) { s.Hosts[0].BootID = "" },
		"missing heartbeat":         func(s *model.Snapshot) { s.Hosts[0].LastSeen = "" },
		"future heartbeat":          func(s *model.Snapshot) { s.Hosts[0].LastSeen = "2026-12-01T10:00:01Z" },
	})
	partial := roster()
	partial.Completeness = "PARTIAL"
	partial.Hosts = nil
	partial.Systems = nil
	partial.Gaps = []string{"source unreachable"}
	if err := inventory.Validate(partial); err != nil {
		t.Fatal(err)
	}
}
