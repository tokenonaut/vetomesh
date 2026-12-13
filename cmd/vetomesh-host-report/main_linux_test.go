package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func scope() []string {
	return []string{"-tenant", "org", "-source", "host-a", "-host-id", "registered",
		"-host-name", "Host A", "-snapshot-id", "cut-17", "-revision", "17"}
}

func TestInvalidScopeNeverObservesHost(t *testing.T) {
	unexpected := func() (metadata, error) {
		t.Fatal("invalid options triggered host acquisition")
		return metadata{}, nil
	}
	for _, args := range [][]string{
		nil, scope()[2:], append(scope(), "--tenant=hidden"),
		append(scope(), "-host-name", "hidden"), append(scope(), "hidden"),
		append(scope(), "-help"), append(scope(), "--hidden=hidden"),
	} {
		var out bytes.Buffer
		if err := run(args, &out, unexpected); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "hidden") {
			t.Fatal("invalid invocation accepted or exposed input")
		}
	}
	for _, tc := range []struct {
		index int
		value string
	}{
		{1, strings.Repeat("x", 257)}, {3, "bad source"}, {5, ""}, {7, "-help"},
		{7, "bad\nname"}, {7, "\xff"}, {7, " Alias "}, {9, strings.Repeat("a", 513)},
		{11, "0"}, {11, "-1"}, {11, "9007199254740992"}, {11, "0xff"},
	} {
		args := scope()
		args[tc.index] = tc.value
		var out bytes.Buffer
		if err := run(args, &out, unexpected); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid scope")
		}
	}
}

func TestUnavailableMetadataHasNoReport(t *testing.T) {
	for name, change := range map[string]func(*metadata) error{
		"read error": func(*metadata) error { return errors.New("hidden") },
		"boot":       func(m *metadata) error { m.boot = "hidden"; return nil },
		"zero boot":  func(m *metadata) error { m.boot = "00000000-0000-0000-0000-000000000000"; return nil },
		"arch":       func(m *metadata) error { m.arch = ""; return nil },
		"kernel":     func(m *metadata) error { m.kernel = "hidden\x00"; return nil },
		"time":       func(m *metadata) error { m.at = time.Time{}; return nil },
		"epoch":      func(m *metadata) error { m.at = time.Unix(0, 0); return nil },
		"expiry":     func(m *metadata) error { m.at = time.Date(9999, 12, 31, 23, 59, 0, 0, time.UTC); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(scope(), &out, func() (metadata, error) {
				m, _ := sample()
				err := change(&m)
				return m, err
			})
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "hidden") {
				t.Fatal("invalid measurement accepted or exposed input")
			}
		})
	}
}

func sample() (metadata, error) {
	return metadata{
		boot: "c2dfe948-b1b7-4732-b51d-abcea9cda313", arch: "x86_64", kernel: "6.12-test",
		at: time.Date(2026, 12, 12, 15, 0, 0, 0, time.FixedZone("lab", 3*3600)),
	}, nil
}

func TestStandaloneReport(t *testing.T) {
	var out bytes.Buffer
	if err := run(scope(), &out, sample); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	body, err := ledger.Prepare(out.Bytes(), nil, "org", "host-a", now)
	if err != nil || !bytes.Equal(body, out.Bytes()) {
		t.Fatalf("expected prepared bytes for console import, got %v", err)
	}
	var s model.Snapshot
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatal(err)
	}
	if s.SnapshotID != "cut-17" || s.Revision != 17 || s.AsOf != now || s.ExpiresAt != now.Add(5*time.Minute) ||
		s.Completeness != "COMPLETE" || s.Systems == nil || len(s.Systems) != 0 || len(s.Hosts) != 1 {
		t.Fatal("wrong roster scope or observation window")
	}
	h := s.Hosts[0]
	if h.ID != "registered" || h.Name != "Host A" || h.Kind != "LINUX" || h.ClusterUID != "" || h.NodeUID != "" ||
		h.BootID != "c2dfe948-b1b7-4732-b51d-abcea9cda313" || h.Kernel != "6.12-test" || h.Arch != "x86_64" ||
		h.Status != "ONLINE" || h.LastSeen != "2026-12-12T12:00:00Z" {
		t.Fatal("wrong standalone host identity or observations")
	}
	if h.EntitiesState != "UNKNOWN" || h.UsagesState != "UNKNOWN" || h.SoftwareState != "PARTIAL" ||
		len(h.Gaps) == 0 || s.Entities != nil || s.Usages != nil || s.Software == nil || len(s.Software) != 0 {
		t.Fatal("missing host evidence must remain explicit")
	}
}
