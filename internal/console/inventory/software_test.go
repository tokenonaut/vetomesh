package inventory_test

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func components() model.Snapshot {
	s := running()
	s.Software = []model.Software{
		{ID: "lib", HostID: "host", Root: "/", Name: "libabc", Version: "1:4.2-3", Kind: "INSTALLED", Ecosystem: "DEB", Provenance: "dpkg"},
		{ID: "file", HostID: "host", Root: "/", Name: "parser", Kind: "UNOWNED", Provenance: "agent", Reason: "owner unknown", Dependencies: []string{"lib"}},
		{ID: "embedded", HostID: "host", Root: "/", Name: "helper", Kind: "EMBEDDED", Provenance: "SBOM"},
	}
	s.Usages = []model.Usage{
		{EntityID: "p", SoftwareID: "lib", Kind: "LOADED", Version: "1:4.2-1", Source: "maps", ObservedAt: at, Quality: "exact"},
		{EntityID: "init", SoftwareID: "lib", Kind: "LOADED", Version: "1:4.2-3", Source: "maps", ObservedAt: at, Quality: "exact"},
	}
	return s
}

func TestInstalledAndLoadedVersions(t *testing.T) {
	check(t, components, map[string]func(*model.Snapshot){
		"unknown software":                     func(s *model.Snapshot) { s.Usages[0].SoftwareID = "gone" },
		"unknown entity":                       func(s *model.Snapshot) { s.Usages[0].EntityID = "gone" },
		"cross host":                           func(s *model.Snapshot) { s.Usages[0].EntityID = "container" },
		"absent root":                          func(s *model.Snapshot) { s.Software[0].Root = "" },
		"unknown kind":                         func(s *model.Snapshot) { s.Software[0].Kind = "ACTIVE" },
		"unknown source":                       func(s *model.Snapshot) { s.Software[0].Provenance = "" },
		"absent reason":                        func(s *model.Snapshot) { s.Software[1].Reason = "" },
		"missing dependency":                   func(s *model.Snapshot) { s.Software[1].Dependencies = []string{"gone"} },
		"duplicate component":                  func(s *model.Snapshot) { s.Software[1].ID = "lib" },
		"duplicate observation":                func(s *model.Snapshot) { s.Usages = append(s.Usages, s.Usages[0]) },
		"usage before process":                 func(s *model.Snapshot) { s.Usages[0].ObservedAt = "2026-12-01T09:00:00Z" },
		"missing usage observation":            func(s *model.Snapshot) { s.Usages[0].ObservedAt = "" },
		"malformed digest":                     func(s *model.Snapshot) { s.Usages[0].Digest = "sha256:a" },
		"unreported usage":                     func(s *model.Snapshot) { s.Hosts[0].UsagesState = "DENIED"; s.Hosts[0].Gaps = []string{"denied"} },
		"SBOM alone does not establish a load": func(s *model.Snapshot) { s.Usages[0].Source = "SBOM" },
	})
}
