package ledger_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func linuxLeaf(id string) model.Snapshot {
	s := roster("cut-"+id, 4)
	s.SourceID = "producer-" + id
	s.Hosts[0].ID, s.Hosts[0].BootID = id, "boot-"+id
	s.Policies, s.Assignments = nil, nil
	return s
}

func linuxInputs(t *testing.T, pins, reports []map[string]any) ([]byte, []byte) {
	t.Helper()
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "vetomesh.console.linux-roster.v1", "tenantId": "tenant", "sourceId": "fleet",
		"snapshotId": "cut", "revision": 7, "asOf": now, "expiresAt": now.Add(time.Hour),
		"hosts": pins, "offlineHosts": []model.Host{}, "systems": []model.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(map[string]any{"apiVersion": "vetomesh.console.linux-reports.v1", "reports": reports})
	if err != nil {
		t.Fatal(err)
	}
	return manifest, bundle
}

func linuxSigned(s model.Snapshot, key ed25519.PrivateKey, raw []byte) (map[string]any, map[string]any) {
	pin := map[string]any{
		"hostId": s.Hosts[0].ID, "bootId": s.Hosts[0].BootID, "sourceId": s.SourceID,
		"sourceKey": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "snapshotId": s.SnapshotID,
		"revision": s.Revision, "bodyDigest": fmt.Sprintf("sha256:%x", sha256.Sum256(raw)),
	}
	report := map[string]any{
		"hostId": s.Hosts[0].ID, "body": base64.StdEncoding.EncodeToString(raw), "signature": hex.EncodeToString(sign(key, raw)),
	}
	return pin, report
}

func TestAssembleLinuxInRosterOrder(t *testing.T) {
	a, b := linuxLeaf("a"), linuxLeaf("b")
	a.ExpiresAt = now.Add(time.Minute)
	_, keyA := sourceKey(t)
	_, keyB := sourceKey(t)
	pinA, reportA := linuxSigned(a, keyA, append(wire(t, a), '\n'))
	pinB, reportB := linuxSigned(b, keyB, wire(t, b))
	want := roster("cut", 7)
	want.SourceID, want.ExpiresAt = "fleet", a.ExpiresAt
	want.Hosts = []model.Host{b.Hosts[0], a.Hosts[0]}
	want.Policies, want.Assignments = nil, nil
	for _, reports := range [][]map[string]any{{reportA, reportB}, {reportB, reportA}} {
		manifest, bundle := linuxInputs(t, []map[string]any{pinB, pinA}, reports)
		got, err := ledger.AssembleLinux(manifest, bundle, "tenant", "fleet", now)
		if err != nil || !bytes.Equal(got, wire(t, want)) {
			t.Fatalf("unexpected assembled snapshot (%d bytes): %v", len(got), err)
		}
	}
}

func rejectLinux(t *testing.T, manifest, bundle []byte, tenant, source string, at time.Time) {
	t.Helper()
	got, err := ledger.AssembleLinux(manifest, bundle, tenant, source, at)
	if err == nil || got != nil || strings.Contains(err.Error(), "private-canary") {
		t.Fatal("expected a safe rejection without output")
	}
}

func TestAssembleLinuxRejectsProducerConflicts(t *testing.T) {
	a := linuxLeaf("a")
	_, keyA := sourceKey(t)
	_, keyB := sourceKey(t)
	pinA, reportA := linuxSigned(a, keyA, wire(t, a))
	for _, tc := range []struct {
		name, source string
		key          ed25519.PrivateKey
	}{
		{"same raw key", "producer-b", keyA},
		{"same source", a.SourceID, keyB},
		{"fleet source", "fleet", keyB},
		{"invalid source", strings.Repeat("x", 257), keyB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := linuxLeaf("b")
			b.SourceID = tc.source
			pinB, reportB := linuxSigned(b, tc.key, wire(t, b))
			pinB["sourceKey"] = strings.ToUpper(pinB["sourceKey"].(string))
			manifest, bundle := linuxInputs(t, []map[string]any{pinA, pinB}, []map[string]any{reportA, reportB})
			rejectLinux(t, manifest, bundle, "tenant", "fleet", now)
		})
	}
}

func TestAssembleLinuxRequiresExactReportSet(t *testing.T) {
	a, b := linuxLeaf("a"), linuxLeaf("b")
	_, keyA := sourceKey(t)
	_, keyB := sourceKey(t)
	pinA, reportA := linuxSigned(a, keyA, wire(t, a))
	pinB, reportB := linuxSigned(b, keyB, wire(t, b))
	pins := []map[string]any{pinA, pinB}
	for name, reports := range map[string][]map[string]any{
		"missing":   {reportB},
		"duplicate": {reportA, reportA},
		"extra":     {reportA, reportB, reportA},
	} {
		t.Run(name, func(t *testing.T) {
			manifest, bundle := linuxInputs(t, pins, reports)
			rejectLinux(t, manifest, bundle, "tenant", "fleet", now)
		})
	}
	manifest, bundle := linuxInputs(t, []map[string]any{pinA, pinA}, []map[string]any{reportA, reportB})
	rejectLinux(t, manifest, bundle, "tenant", "fleet", now)
}

func TestAssembleLinuxBindsExactSignedBytes(t *testing.T) {
	s := linuxLeaf("a")
	_, key := sourceKey(t)
	pub, other := sourceKey(t)
	raw := append(wire(t, s), '\n')
	pin, report := linuxSigned(s, key, raw)
	for field, value := range map[string]any{
		"sourceKey": hex.EncodeToString(pub), "sourceId": "another-source", "bootId": "new-boot",
		"snapshotId": "another-cut", "revision": 5, "hostId": "another-host",
		"bodyDigest": fmt.Sprintf("sha256:%x", sha256.Sum256(bytes.TrimSpace(raw))),
	} {
		t.Run(field, func(t *testing.T) {
			p, r := maps.Clone(pin), maps.Clone(report)
			p[field] = value
			r["hostId"] = p["hostId"]
			m, b := linuxInputs(t, []map[string]any{p}, []map[string]any{r})
			rejectLinux(t, m, b, "tenant", "fleet", now)
		})
	}
	for name, signature := range map[string][]byte{
		"other signer": sign(other, raw), "trimmed bytes": sign(key, bytes.TrimSpace(raw)),
		"missing domain": ed25519.Sign(key, raw), "truncated": sign(key, raw)[:63],
	} {
		t.Run(name, func(t *testing.T) {
			r := maps.Clone(report)
			r["signature"] = hex.EncodeToString(signature)
			m, b := linuxInputs(t, []map[string]any{pin}, []map[string]any{r})
			got, err := ledger.AssembleLinux(m, b, "tenant", "fleet", now)
			if got != nil || !errors.Is(err, ledger.ErrSignature) {
				t.Fatal("expected signature rejection")
			}
		})
	}
}

func TestAssembleLinuxRejectsInvalidSignedReports(t *testing.T) {
	s := linuxLeaf("a")
	_, key := sourceKey(t)
	raw := wire(t, s)
	injected := roster(s.SnapshotID, s.Revision)
	injected.SourceID, injected.Hosts = s.SourceID, s.Hosts
	for name, body := range map[string][]byte{
		"policy":               wire(t, injected),
		"unpaired surrogate":   bytes.Replace(raw, []byte(`"linux"`), []byte(`"\ud800"`), 1),
		"unknown":              bytes.Replace(raw, []byte(`{`), []byte(`{"private-canary":true,`), 1),
		"duplicate":            bytes.Replace(raw, []byte(`{`), []byte(`{"revision":4,`), 1),
		"timestamp":            bytes.Replace(raw, []byte(`Z"`), []byte(`+24:00"`), 1),
		"wrong tenant":         bytes.Replace(raw, []byte(`"tenant"`), []byte(`"another"`), 1),
		"null required domain": bytes.Replace(raw, []byte(`"entities":[]`), []byte(`"entities":null`), 1),
		"oversized":            append(bytes.Repeat([]byte(" "), ledger.MaxImportBytes), raw...),
	} {
		t.Run(name, func(t *testing.T) {
			p, r := linuxSigned(s, key, body)
			m, b := linuxInputs(t, []map[string]any{p}, []map[string]any{r})
			rejectLinux(t, m, b, "tenant", "fleet", now)
		})
	}
}

func TestAssembleLinuxRejectsInvalidBatch(t *testing.T) {
	s := linuxLeaf("a")
	s.ExpiresAt = now.Add(time.Minute)
	_, key := sourceKey(t)
	p, r := linuxSigned(s, key, wire(t, s))
	m, b := linuxInputs(t, []map[string]any{p}, []map[string]any{r})
	rejectLinux(t, m, b, "other", "fleet", now)
	rejectLinux(t, m, b, "tenant", "other", now)
	rejectLinux(t, m, b, "tenant", "fleet", now.Add(-time.Nanosecond))
	rejectLinux(t, m, b, "tenant", "fleet", s.ExpiresAt)
	for name, manifest := range map[string][]byte{
		"roster size":         append(bytes.Repeat([]byte(" "), ledger.MaxLinuxRosterBytes), m...),
		"invalid roster time": bytes.Replace(m, []byte(`Z"`), []byte(`+24:00"`), 1),
		"null offline hosts":  bytes.Replace(m, []byte(`"offlineHosts":[]`), []byte(`"offlineHosts":null`), 1),
		"roster surrogate":    bytes.Replace(m, []byte(`"cut"`), []byte(`"\udfff"`), 1),
		"roster duplicate":    bytes.Replace(m, []byte(`{`), []byte(`{"revision":7,`), 1),
		"roster unknown":      bytes.Replace(m, []byte(`{`), []byte(`{"private-canary":true,`), 1),
	} {
		t.Run(name, func(t *testing.T) { rejectLinux(t, manifest, b, "tenant", "fleet", now) })
	}
	// The roster expires before the leaf.
	early := bytes.Replace(m, []byte(now.Add(time.Hour).Format(time.RFC3339)), []byte(now.Add(time.Second).Format(time.RFC3339)), 1)
	rejectLinux(t, early, b, "tenant", "fleet", now.Add(time.Second))
	for name, bundle := range map[string][]byte{
		"bundle size":      append(bytes.Repeat([]byte(" "), ledger.MaxLinuxReportsBytes), b...),
		"missing":          []byte(`{"apiVersion":"vetomesh.console.linux-reports.v1","reports":[]}`),
		"wrong host":       bytes.Replace(b, []byte(`"a"`), []byte(`"b"`), 1),
		"line break":       bytes.Replace(b, []byte(`"body":"`), []byte(`"body":"\n`), 1),
		"bundle duplicate": bytes.Replace(b, []byte(`{`), []byte(`{"reports":[],`), 1),
		"bundle unknown":   bytes.Replace(b, []byte(`{`), []byte(`{"private-canary":true,`), 1),
	} {
		t.Run(name, func(t *testing.T) { rejectLinux(t, m, bundle, "tenant", "fleet", now) })
	}
}

func TestAssembleLinuxRejectsOversizeOutput(t *testing.T) {
	s := linuxLeaf("a")
	s.Hosts[0].Name = strings.Repeat("<", ledger.MaxImportBytes/6)
	_, key := sourceKey(t)
	body := bytes.ReplaceAll(wire(t, s), []byte(`\u003c`), []byte("<"))
	p, r := linuxSigned(s, key, body)
	m, b := linuxInputs(t, []map[string]any{p}, []map[string]any{r})
	rejectLinux(t, m, b, "tenant", "fleet", now)
}
