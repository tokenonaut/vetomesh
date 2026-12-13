package ledger_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestPrepareSnapshot(t *testing.T) {
	s := observed("report", 7)
	s.AsOf = now.In(time.FixedZone("source", 19800)).Add(123456789 * time.Nanosecond)
	s.Software = []model.Software{{ID: "lib", HostID: "host", Kind: "INSTALLED", Root: "fs", Name: "lib", Version: "2", Provenance: "packages"}}
	s.Usages = []model.Usage{{EntityID: "process", SoftwareID: "lib", Kind: "LOADED", Version: "1", Source: "runtime", Quality: "exact", ObservedAt: now.Format(time.RFC3339)}}
	raw := append(wire(t, s), '\n')
	image := []model.Software{{ID: "image", HostID: "host", Kind: "IMAGE", Root: "layer", Name: "lib", Version: "3", Provenance: "CycloneDX", Dependencies: []string{}}}
	got, err := ledger.Prepare(raw, image, "tenant", "source", s.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	s.Software = []model.Software{s.Software[0], image[0]}
	if !bytes.Equal(got, wire(t, s)) {
		t.Fatalf("unexpected prepared snapshot %s", got)
	}
	retry, err := ledger.Prepare(got, nil, "tenant", "source", s.ExpiresAt.Add(time.Hour))
	if err != nil || !bytes.Equal(retry, got) {
		t.Fatalf("preparing an expired report changed the body: %v", err)
	}
}

func TestPrepareSizeLimits(t *testing.T) {
	s := roster("report", 1)
	s.Hosts[0].Name = strings.Repeat("<", ledger.MaxImportBytes/6)
	encoded := wire(t, s)
	raw := bytes.ReplaceAll(encoded, []byte(`\u003c`), []byte("<"))
	if len(raw) >= ledger.MaxImportBytes || len(encoded) <= ledger.MaxImportBytes {
		t.Fatal("fixture does not cross the import limit")
	}
	// A manual import without a join has always bounded the original bytes.
	store := openStore(t, filepath.Join(t.TempDir(), "history"))
	if err := store.Import(raw, now); err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][]byte{
		"expanded output": raw,
		"oversized input": append(bytes.Repeat([]byte(" "), ledger.MaxImportBytes), wire(t, roster("small", 2))...),
	} {
		if got, err := ledger.Prepare(input, nil, "tenant", "source", now); err == nil || got != nil {
			t.Errorf("%s returned %d bytes, error %v", name, len(got), err)
		}
	}
}

func TestPrepareRejectsInvalidReport(t *testing.T) {
	s := roster("report", 1)
	raw := wire(t, s)
	s.TenantID = strings.Repeat("x", 257)
	for _, tc := range []struct {
		name           string
		input          []byte
		tenant, source string
		at             time.Time
	}{
		{"unpaired surrogate", bytes.Replace(raw, []byte(`"report"`), []byte(`"\ud800"`), 1), "tenant", "source", now},
		{"duplicate field", bytes.Replace(raw, []byte(`"report"`), []byte(`"report","snapshotId":"report"`), 1), "tenant", "source", now},
		{"invalid tenant", wire(t, s), s.TenantID, "source", now},
		{"wrong tenant", raw, "other", "source", now},
		{"wrong source", raw, "tenant", "other", now},
		{"future", raw, "tenant", "source", now.Add(-time.Nanosecond)},
	} {
		if got, err := ledger.Prepare(tc.input, nil, tc.tenant, tc.source, tc.at); err == nil || got != nil {
			t.Errorf("%s returned %d bytes, error %v", tc.name, len(got), err)
		}
	}
}

func TestPrepareRejectsInvalidImageJoin(t *testing.T) {
	component := model.Software{ID: "image", HostID: "host", Kind: "IMAGE", Root: "layer", Name: "lib", Provenance: "CycloneDX"}
	for name, change := range map[string]func(*model.Snapshot, *model.Software){
		"missing runtime component": func(s *model.Snapshot, c *model.Software) {
			s.Usages = []model.Usage{{EntityID: "process", SoftwareID: c.ID, Kind: "LOADED", Source: "runtime", Quality: "exact", ObservedAt: now.Format(time.RFC3339)}}
		},
		"duplicate ID":       func(s *model.Snapshot, c *model.Software) { s.Software = []model.Software{*c} },
		"missing host":       func(_ *model.Snapshot, c *model.Software) { c.HostID = "missing" },
		"missing dependency": func(_ *model.Snapshot, c *model.Software) { c.Dependencies = []string{"missing"} },
		"wrong kind":         func(_ *model.Snapshot, c *model.Software) { c.Kind = "INSTALLED" },
		"oversized join":     func(_ *model.Snapshot, c *model.Software) { c.Name = strings.Repeat("a", ledger.MaxImportBytes) },
	} {
		s, c := observed("report", 1), component
		change(&s, &c)
		raw, image := wire(t, s), []model.Software{c}
		if got, err := ledger.Prepare(raw, image, "tenant", "source", now); err == nil || got != nil {
			t.Errorf("%s returned %d bytes, error %v", name, len(got), err)
		}
		store := openStore(t, filepath.Join(t.TempDir(), "history"))
		if err := store.ImportWithImage(raw, image, now); err == nil {
			t.Errorf("manual import accepted %s", name)
		}
	}
}
