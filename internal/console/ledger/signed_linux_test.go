package ledger_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

func sourceKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signedStore(t *testing.T, dir string, key ed25519.PublicKey) *ledger.Store {
	t.Helper()
	s, err := ledger.OpenSigned(dir, "tenant", "source", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func sign(key ed25519.PrivateKey, raw []byte) []byte {
	return ed25519.Sign(key, append([]byte("vetomesh.console.snapshot.v1\x00"), raw...))
}

func TestSignedReportsPersistExactBytesAndPin(t *testing.T) {
	pub, priv := sourceKey(t)
	dir := filepath.Join(t.TempDir(), "state")
	s := signedStore(t, dir, pub)
	id := fmt.Sprintf("sha256:%x", sha256.Sum256(pub))
	if s.SourceKeyID() != id || state(t, s, "").SourceKeyID != id {
		t.Fatal("empty signed ledger did not identify its source key")
	}
	first := roster("first", 1)
	raw := append(wire(t, first), '\n')
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = signedStore(t, dir, pub)
	clear(pub)
	if err := s.ImportSigned(raw, sign(priv, raw), first.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if got, err := s.State("", first.ExpiresAt); err != nil || len(got.History) != 1 || got.Freshness != "STALE" || got.SourceKeyID != id {
		t.Fatal(got, err)
	}
	changed := bytes.TrimSpace(raw)
	if err := s.ImportSigned(changed, sign(priv, changed), now); !errors.Is(err, ledger.ErrRejected) {
		t.Fatal("snapshot ID no longer bound to original signed bytes", err)
	}
}

func TestSignedLedgerNeverMixesModes(t *testing.T) {
	pub, priv := sourceKey(t)
	dir := filepath.Join(t.TempDir(), "state")
	manual := filepath.Join(t.TempDir(), "manual")
	manualStore := openStore(t, manual)
	raw := wire(t, roster("first", 1))
	if manualStore.SourceKeyID() != "" || manualStore.ImportSigned(raw, sign(priv, raw), now) == nil {
		t.Fatal("manual ledger accepted signed mode")
	}
	if err := manualStore.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err := ledger.OpenSigned(manual, "tenant", "source", pub); err == nil {
		s.Close()
		t.Fatal("manual ledger promoted in place")
	}
	identity := make([]byte, 32)
	identity[0] = 1
	for _, invalid := range []ed25519.PublicKey{nil, pub[:31], make([]byte, 32), identity} {
		if s, err := ledger.OpenSigned(dir, "tenant", "source", invalid); err == nil {
			s.Close()
			t.Fatal("accepted invalid key")
		}
	}
	s := signedStore(t, dir, pub)
	if !errors.Is(s.Import(raw, now), ledger.ErrSignature) ||
		!errors.Is(s.ImportWithImage(raw, []model.Software{{Kind: "IMAGE"}}, now), ledger.ErrSignature) {
		t.Fatal("manual imports must fail authentication")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := ledger.Open(dir, "tenant", "source"); err == nil {
		other.Close()
		t.Fatal("signed ledger downgraded")
	}
	otherKey, _ := sourceKey(t)
	if other, err := ledger.OpenSigned(dir, "tenant", "source", otherKey); err == nil {
		other.Close()
		t.Fatal("key changed on empty signed ledger")
	}
	signedStore(t, dir, pub)
}

func TestSignedLedgerRejectsInvalidReportsAtomically(t *testing.T) {
	pub, priv := sourceKey(t)
	_, other := sourceKey(t)
	s := signedStore(t, filepath.Join(t.TempDir(), "state"), pub)
	raw := wire(t, roster("first", 1))
	for name, sig := range map[string][]byte{
		"missing": nil, "wrong key": sign(other, raw), "wrong domain": ed25519.Sign(priv, raw),
		"modified body": sign(priv, append(bytes.Clone(raw), '\n')),
	} {
		if err := s.ImportSigned(raw, sig, now); !errors.Is(err, ledger.ErrSignature) {
			t.Errorf("%s returned %v", name, err)
		}
	}
	if err := s.ImportSigned([]byte("{"), nil, now); !errors.Is(err, ledger.ErrSignature) {
		t.Fatal("decoded unauthenticated input", err)
	}
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	future := roster("next", 2)
	future.AsOf = now.Add(time.Second)
	next := wire(t, roster("next", 2))
	for name, bad := range map[string][]byte{
		"tenant":        bytes.Replace(next, []byte(`"tenant"`), []byte(`"other"`), 1),
		"source":        bytes.Replace(next, []byte(`"source"`), []byte(`"other"`), 1),
		"duplicate key": bytes.Replace(next, []byte(`"revision":2`), []byte(`"revision":2,"revision":2`), 1),
		"future":        wire(t, future),
		"revision":      wire(t, roster("older", 1)),
		"oversize":      append(bytes.Repeat([]byte(" "), ledger.MaxImportBytes), next...),
	} {
		if err := s.ImportSigned(bad, sign(priv, bad), now); !errors.Is(err, ledger.ErrRejected) {
			t.Errorf("%s returned %v", name, err)
		}
	}
	if got := state(t, s, ""); len(got.History) != 1 || got.Snapshot.SnapshotID != "first" {
		t.Fatal(got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSigned(next, sign(priv, next), now); !errors.Is(err, os.ErrClosed) {
		t.Fatal("storage failure reported as a producer error", err)
	}
}

func TestSignedLedgerRestoresDraftAndPartialHistory(t *testing.T) {
	pub, priv := sourceKey(t)
	dir := filepath.Join(t.TempDir(), "state")
	s := signedStore(t, dir, pub)
	first := observed("first", 1)
	first.Systems = []model.System{{ID: "system", Name: "example", Owner: "ops", Scope: "linux", SelectorRevision: "1", EntityIDs: []string{"process"}}}
	raw := wire(t, first)
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	current := state(t, s, "")
	current.CanProposeHost = true
	req := model.Request{SnapshotDigest: current.SnapshotDigest, PolicyID: "policy", TargetKind: "HOST", TargetID: "host"}
	draft := plan.Calculate(current, req, now)
	if err := s.Save(draft); err != nil {
		t.Fatal(err)
	}
	partial := roster("diagnostic", 2)
	partial.Completeness = "PARTIAL"
	partial.Gaps = []string{"missing sources"}
	partial.Hosts = nil
	report := wire(t, partial)
	if err := s.ImportSigned(report, sign(priv, report), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = signedStore(t, dir, pub)
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	got := state(t, s, "")
	if got.Freshness != "PARTIAL" || got.SnapshotDigest != current.SnapshotDigest || len(got.History) != 2 ||
		len(got.Proposals) != 1 || got.Proposals[0].ActivationAuthorized || len(got.Membership) != 1 || s.Save(draft) == nil {
		t.Fatal(got)
	}
}

func TestSignedLedgerRechecksReportsAfterRecovery(t *testing.T) {
	pub, priv := sourceKey(t)
	dir := filepath.Join(t.TempDir(), "state")
	s := signedStore(t, dir, pub)
	raw := wire(t, roster("first", 1))
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ledger.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A replacement file with a correct local checksum must still authenticate.
	encode := func(body []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(body)) }
	changed := wire(t, roster("other", 1))
	foreign := bytes.Replace(raw, []byte(`"tenant"`), []byte(`"other"`), 1)
	invalidExpiry := now.Add(2*time.Hour).Format("2006-01-02T15:04:05") + "+00:60"
	badOffset := bytes.Replace(raw, []byte(now.Add(time.Hour).Format(time.RFC3339)), []byte(invalidExpiry), 1)
	for name, body := range map[string][]byte{"modified": changed, "foreign": foreign, "bad expiry": badOffset} {
		data := bytes.Replace(original, encode(raw), encode(body), 1)
		if name != "modified" {
			data = bytes.Replace(data, encode(sign(priv, raw)), encode(sign(priv, body)), 1)
		}
		prefix, _, ok := bytes.Cut(data, []byte(`,"checksum":`))
		if !ok || bytes.Equal(original, data) {
			t.Fatal("could not construct replacement")
		}
		sum := sha256.Sum256(append(bytes.Clone(prefix), '}'))
		replacement := fmt.Appendf(prefix, `,"checksum":"sha256:%x"}`, sum)
		if err := os.WriteFile(path, replacement, 0600); err != nil {
			t.Fatal(err)
		}
		if other, err := ledger.OpenSigned(dir, "tenant", "source", pub); err == nil {
			other.Close()
			t.Fatalf("%s history opened", name)
		}
	}
}

func TestSnapshotWindowRejectsMalformedWireTimes(t *testing.T) {
	snapshot := roster("first", 1)
	snapshot.AsOf = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshot.ExpiresAt = snapshot.AsOf.Add(time.Hour)
	snapshot.Hosts[0].LastSeen = snapshot.AsOf.Format(time.RFC3339)
	raw := wire(t, snapshot)
	pub, priv := sourceKey(t)
	for name, pair := range map[string][2]string{
		"asOf offset":      {`"asOf":"2026-01-01T00:00:00Z"`, `"asOf":"2026-01-01T01:00:00+00:60"`},
		"expiresAt offset": {`"expiresAt":"2026-01-01T01:00:00Z"`, `"expiresAt":"2026-01-01T02:00:00+00:60"`},
		"comma":            {`"asOf":"2026-01-01T00:00:00Z"`, `"asOf":"2026-01-01T00:00:00,0Z"`},
		"precision":        {`"expiresAt":"2026-01-01T01:00:00Z"`, `"expiresAt":"2026-01-01T01:00:00.1234567890Z"`},
		"duplicate":        {`"asOf":`, `"asOf":"2026-01-01T00:00:00Z","asOf":`},
		"unknown":          {`"asOf":`, `"asof":null,"asOf":`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
			if bytes.Equal(raw, bad) {
				t.Fatal("fixture unchanged")
			}
			manual := openStore(t, filepath.Join(t.TempDir(), "manual"))
			signed := signedStore(t, filepath.Join(t.TempDir(), "signed"), pub)
			if manual.Import(bad, snapshot.AsOf) == nil {
				t.Error("manual import accepted malformed window")
			}
			if err := signed.ImportSigned(bad, sign(priv, bad), snapshot.AsOf); !errors.Is(err, ledger.ErrRejected) {
				t.Errorf("signed import returned %v", err)
			}
			if state(t, manual, "").Freshness != "EMPTY" || state(t, signed, "").Freshness != "EMPTY" {
				t.Fatal("malformed window committed")
			}
		})
	}
}

func TestSnapshotWindowPreservesValidOffsetAndPrecision(t *testing.T) {
	snapshot := roster("first", 1)
	snapshot.AsOf = now.In(time.FixedZone("local", 19800))
	snapshot.ExpiresAt = snapshot.AsOf.Add(time.Hour + 123456789*time.Nanosecond)
	raw := wire(t, snapshot)
	pub, priv := sourceKey(t)
	dir := filepath.Join(t.TempDir(), "signed")
	s := signedStore(t, dir, pub)
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	got := state(t, signedStore(t, dir, pub), "")
	if got.Snapshot == nil || !bytes.Equal(wire(t, *got.Snapshot), raw) {
		t.Fatal("wire timestamps changed on restart")
	}
}
