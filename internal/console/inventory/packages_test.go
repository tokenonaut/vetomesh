package inventory_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const debRow = "libabc\t1:4.2-3\tamd64\n"
const debID = "pkg-3508f15d8f1862906040e4e3baaf9ad7fce0c9836739f8cf88f860eefa373610"

func TestAddPackagesPreservesVersionsAndArchitecture(t *testing.T) {
	const others = "libabc\t2:1~rc1+deb12u2\tamd64\nlibabc\t1:4.2-3\ti386\n"
	add := func(s model.Snapshot, list string) model.Snapshot {
		t.Helper()
		got, err := inventory.AddPackages(s, "host", "boot", "/", "debian-12", "DEB", 3, []byte(list))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := add(roster(), others+debRow)
	want := model.Software{
		ID: debID, HostID: "host", Root: "/", Distribution: "debian-12", Ecosystem: "DEB",
		Name: "libabc", Version: "1:4.2-3", Arch: "amd64", Kind: "INSTALLED", Provenance: "PACKAGE_DB:DEB",
	}
	if len(got.Software) != 3 || !reflect.DeepEqual(got.Software[0], want) ||
		got.Software[1].Arch != "i386" || got.Software[2].Version != "2:1~rc1+deb12u2" || len(got.Usages) != 0 {
		t.Fatalf("unexpected installed software: %+v", got.Software)
	}
	if !reflect.DeepEqual(got, add(roster(), debRow+others)) {
		t.Fatal("package order changed the report")
	}
	if !reflect.DeepEqual(got, add(got, others+debRow)) {
		t.Fatal("retry changed the report")
	}
}

func packageReport() model.Snapshot {
	s := components()
	c := &s.Software[0]
	c.Distribution, c.Arch, c.License = "debian-12", "amd64", "MIT"
	s.Hosts[1].SoftwareState = "PARTIAL"
	for _, row := range []model.Software{
		{ID: "different-root", HostID: "host", Root: "volume", Kind: "INSTALLED", Ecosystem: "DEB"},
		{ID: "other-host", HostID: "worker", Root: "/", Kind: "INSTALLED", Ecosystem: "DEB"},
		{ID: "image", HostID: "host", Root: "/", Kind: "IMAGE", Ecosystem: "DEB"},
		{ID: "other-db", HostID: "host", Root: "/", Kind: "INSTALLED", Ecosystem: "RPM"},
	} {
		row.Name, row.Provenance, row.Version = "libabc", "source", "different"
		s.Software = append(s.Software, row)
	}
	return s
}

func TestAddPackagesPreservesKnownConsumers(t *testing.T) {
	s := packageReport()
	got, err := inventory.AddPackages(s, "host", "boot", "/", "debian-12", "DEB", 2, []byte(debRow+"app\t2\tall\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Software) != len(s.Software)+1 || got.Software[len(s.Software)].Name != "app" {
		t.Fatalf("unexpected installed software: %+v", got.Software)
	}
	got.Software = got.Software[:len(s.Software)]
	if !reflect.DeepEqual(got, packageReport()) {
		t.Fatal("changed original IDs, metadata, runtime observations or coverage")
	}
}

func TestAddPackagesKeepsPartialNodeAndUnknownUsage(t *testing.T) {
	s := running()
	s.Hosts[0].SoftwareState = "PARTIAL"
	s.Hosts[0].Gaps = []string{"incomplete installation set"}
	s.Hosts[1].SoftwareState = "PARTIAL"
	s.Software = nil
	for ecosystem, version := range map[string]string{"RPM": "0:2.39-17.el10", "APK": "2.39-r17"} {
		t.Run(ecosystem, func(t *testing.T) {
			empty, err := inventory.AddPackages(s, "worker", "other", "/", "node-os", ecosystem, 0, nil)
			if err != nil || !reflect.DeepEqual(empty, s) {
				t.Fatalf("changed incomplete node on empty input: %v", err)
			}
			got, err := inventory.AddPackages(s, "worker", "other", "/", "node-os", ecosystem, 1, []byte("libabc\t"+version+"\tx86_64\n"))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Software) != 1 || got.Software[0].HostID != "worker" || got.Software[0].Version != version ||
				got.Software[0].Provenance != "PACKAGE_DB:"+ecosystem || !reflect.DeepEqual(got.Hosts, s.Hosts) || len(got.Usages) != 0 {
				t.Fatal("changed vendor metadata, node state or runtime usage")
			}
		})
	}
}

func TestAddPackagesRejectsScopeAndConflicts(t *testing.T) {
	for name, change := range map[string]func(*model.Snapshot){
		"wrong host": func(s *model.Snapshot) { *s = roster(); s.Hosts[0].ID = "elsewhere" },
		"other boot": func(s *model.Snapshot) { s.Hosts[0].BootID = "new" },
		"offline":    func(s *model.Snapshot) { s.Hosts[0].Status = "OFFLINE" },
		"unknown": func(s *model.Snapshot) {
			*s = roster()
			s.Hosts[0].SoftwareState = "UNKNOWN"
			s.Hosts[0].Gaps = []string{"missing"}
			s.Software = nil
		},
		"known empty requires explicit list": func(s *model.Snapshot) { *s = roster(); s.Software = nil },
		"invalid report":                     func(s *model.Snapshot) { s.Revision = 0 },
		"other version":                      func(s *model.Snapshot) { s.Software[0].Version = "1" },
		"other architecture":                 func(s *model.Snapshot) { s.Software[0].Arch = "all" },
		"other distribution":                 func(s *model.Snapshot) { s.Software[0].Distribution = "other" },
		"duplicate installation": func(s *model.Snapshot) {
			dup := s.Software[0]
			dup.ID = "copy"
			s.Software = append(s.Software, dup)
		},
		"generated ID collision": func(s *model.Snapshot) {
			*s = roster()
			s.Software = []model.Software{{ID: debID, HostID: "host", Root: "image", Kind: "IMAGE", Name: "other", Provenance: "SBOM"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := packageReport()
			change(&s)
			if name != "invalid report" && name != "known empty requires explicit list" {
				if err := inventory.Validate(s); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := inventory.AddPackages(s, "host", "boot", "/", "debian-12", "DEB", 1, []byte(debRow)); err == nil {
				t.Fatal("accepted inconsistent package scope or metadata")
			}
		})
	}
}

func TestAddPackagesRejectsInvalidInput(t *testing.T) {
	long := strings.Repeat("x", 513)
	for _, row := range []string{
		"onecolumn\n", "pkg\t1\n", "pkg\t1\tx\ty\n", "pkg\t1\tx", "pkg\t1\tx\r\n",
		"\t1\tx\n", "pkg\t\tx\n", "pkg\t1\t\n", "a b\t1\tx\n", "pkg\t1\t\x7f\n",
		"pkg\t1\x00\tx\n", "pkg\t1\té\n", "\n", "Name\tVersion\tArch\n", "package\tfull-version\tarchitecture\n",
		long + "\t1\tx\n", "pkg\t" + long + "\tx\n", "pkg\t1\t" + long + "\n",
	} {
		if _, err := inventory.AddPackages(roster(), "host", "boot", "/", "debian-12", "DEB", 1, []byte(row)); err == nil {
			t.Errorf("accepted invalid row %.30q", row)
		}
	}
	for _, tc := range []struct {
		root, dist, eco string
		count           int
		list            string
	}{
		{"", "os", "DEB", 1, debRow}, {" /", "os", "DEB", 1, debRow}, {"/", "os ", "DEB", 1, debRow},
		{"/", "test\x00os", "DEB", 1, debRow}, {long, "os", "DEB", 1, debRow}, {"/", long, "DEB", 1, debRow},
		{"/", "os", "deb", 1, debRow}, {"/", "os", "DEB", -1, ""}, {"/", "os", "DEB", 16385, ""},
		{"/", "os", "DEB", 1, ""}, {"/", "os", "DEB", 0, debRow}, {"/", "os", "DEB", 2, debRow + debRow},
	} {
		if _, err := inventory.AddPackages(roster(), "host", "boot", tc.root, tc.dist, tc.eco, tc.count, []byte(tc.list)); err == nil {
			t.Errorf("accepted invalid package metadata: %+v", tc)
		}
	}
}

func TestAddPackagesBoundsRepeatedFields(t *testing.T) {
	var list strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&list, "pkg%d\t1\tx\n", i)
	}
	if _, err := inventory.AddPackages(roster(), "host", "boot", strings.Repeat("<", 512), "os", "DEB", 2000, []byte(list.String())); err == nil {
		t.Fatal("accepted expanded identities larger than the report limit")
	}
}
