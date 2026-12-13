package ledger_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func packagePlan(raw, list []byte, count int) []byte {
	return fmt.Appendf(nil, `{"apiVersion":"vetomesh.console.packages.v1","tenantId":"tenant","sourceId":"source","snapshotId":"cut","revision":7,"snapshotDigest":"sha256:%x","listDigest":"sha256:%x","hostId":"host","bootId":"boot","root":"/","distribution":"debian-12","ecosystem":"DEB","count":%d}`,
		sha256.Sum256(raw), sha256.Sum256(list), count)
}

func TestPreparePackagesPreservesExpiredReport(t *testing.T) {
	s := observed("cut", 7)
	s.Hosts[0].SoftwareState = "PARTIAL"
	s.Hosts[0].Gaps = []string{"unknown owner"}
	raw := append(wire(t, s), '\n')
	list := []byte("libdb\t2:1.0-1\tamd64\n")
	got, err := ledger.PreparePackages(raw, packagePlan(raw, list, 1), list, "tenant", "source", s.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	s.Software = []model.Software{{
		ID:     "pkg-f4cebc56116b3a9b7b111155bd9148bdcd94e0a94700ebfec4dd3c01ace72a45",
		HostID: "host", Kind: "INSTALLED", Root: "/", Distribution: "debian-12",
		Name: "libdb", Version: "2:1.0-1", Arch: "amd64", Ecosystem: "DEB", Provenance: "PACKAGE_DB:DEB",
	}}
	if !bytes.Equal(got, wire(t, s)) {
		t.Fatal("package preparation changed the source evidence or package identity")
	}
}

func TestPreparePackagesPlanAndSource(t *testing.T) {
	raw := wire(t, roster("cut", 7))
	plan := packagePlan(raw, nil, 0)
	if got, err := ledger.PreparePackages(raw, plan, nil, "tenant", "source", now); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("explicit empty package set: %v", err)
	}
	for _, tc := range []struct{ old, replacement string }{
		{"packages.v1", "packages.v2"},
		{`"tenant"`, `"private-value"`},
		{`"source"`, `"private-value"`},
		{`"cut"`, `"private-value"`},
		{`"revision":7`, `"revision":8`},
		{`"host"`, `"private-value"`},
		{`"boot"`, `"private-value"`},
		{`"distribution":"debian-12"`, `"distribution":null`},
		{`"debian-12"`, `"\ud800"`},
		{`,"count":0`, ""},
		{`"count":0`, `"count":null`},
		{`"count":0`, `"count":1`},
		{`"count":0`, `"count":18446744073709551616`},
		{`"count":0`, `"count":0,"count":0`},
		{`"count":0`, `"count":0,"unexpected":"private-value"`},
		{`"count":0`, `"Count":0`},
	} {
		changed := bytes.Replace(plan, []byte(tc.old), []byte(tc.replacement), 1)
		got, err := ledger.PreparePackages(raw, changed, nil, "tenant", "source", now)
		if got != nil || err == nil || strings.Contains(err.Error(), "private-value") {
			t.Errorf("unsafe result after replacing %q with %q", tc.old, tc.replacement)
		}
	}

	// Match the exact input bytes even if a changed document still decodes.
	list := []byte("a\t1\tamd64\n")
	other := bytes.Replace(raw, []byte(`"tenant"`), []byte(`"other"`), 1)
	surrogate := bytes.Replace(raw, []byte(`"linux"`), []byte(`"\ud800"`), 1)
	for _, tc := range []struct {
		name                 string
		body, approval, rows []byte
		at                   time.Time
	}{
		{"snapshot bytes", append(bytes.Clone(raw), '\n'), plan, nil, now},
		{"list bytes", raw, packagePlan(raw, list, 1), []byte("b\t1\tamd64\n"), now},
		{"foreign snapshot", other, packagePlan(other, nil, 0), nil, now},
		{"surrogate", surrogate, packagePlan(surrogate, nil, 0), nil, now},
		{"future snapshot", raw, plan, nil, now.Add(-time.Nanosecond)},
	} {
		if got, err := ledger.PreparePackages(tc.body, tc.approval, tc.rows, "tenant", "source", tc.at); err == nil || got != nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
}

func TestPreparePackagesSizeLimits(t *testing.T) {
	s := roster("cut", 7)
	raw := wire(t, s)
	body := append(bytes.Repeat([]byte(" "), ledger.MaxImportBytes-len(raw)), raw...)
	plan := packagePlan(body, nil, 0)
	plan = append(bytes.Repeat([]byte(" "), ledger.MaxPackagePlanBytes-len(plan)), plan...)
	if got, err := ledger.PreparePackages(body, plan, nil, "tenant", "source", now); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("exact input limits: %v", err)
	}
	if got, err := ledger.PreparePackages(body, append(plan, ' '), nil, "tenant", "source", now); err == nil || got != nil {
		t.Error("accepted oversized plan")
	}
	body = append(body, ' ')
	if got, err := ledger.PreparePackages(body, packagePlan(body, nil, 0), nil, "tenant", "source", now); err == nil || got != nil {
		t.Error("accepted oversized snapshot")
	}
	// A valid snapshot at the limit no longer fits after the installation.
	s.Hosts[0].Name += strings.Repeat("x", ledger.MaxImportBytes-len(raw))
	body = wire(t, s)
	if len(body) != ledger.MaxImportBytes {
		t.Fatal("fixture is not at the input limit")
	}
	list := []byte("a\t1\tamd64\n")
	if got, err := ledger.PreparePackages(body, packagePlan(body, list, 1), list, "tenant", "source", now); err == nil || got != nil {
		t.Error("returned oversized preparation")
	}
}
