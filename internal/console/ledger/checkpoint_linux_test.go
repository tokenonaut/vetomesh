package ledger_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

func TestCheckpointSignedHistoryVector(t *testing.T) {
	// Independent SHA-256 and Ed25519 test vector. The first signed body
	// includes a newline. Re-encoding either report changes the commitment.
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s := signedStore(t, filepath.Join(t.TempDir(), "vector"), priv.Public().(ed25519.PublicKey))
	const prefix = `{"apiVersion":"v1alpha1","tenantId":"tenant","sourceId":"source","asOf":"2026-01-01T00:00:00Z","expiresAt":"2026-01-01T01:00:00Z",`
	for _, report := range []string{
		prefix + `"snapshotId":"full","revision":4,"completeness":"COMPLETE","hosts":[],"systems":[]}` + "\n",
		prefix + `"snapshotId":"gap","revision":9,"completeness":"PARTIAL","gaps":["offline"]}`,
	} {
		raw := []byte(report)
		if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
			t.Fatal(err)
		}
	}
	want := model.Checkpoint{
		Version:     "vetomesh.console.checkpoint.v1",
		SourceKeyID: "sha256:139e3940e64b5491722088d9a0d741628fc826e09475d341a780acde3c4b8070",
		ScopeDigest: "sha256:7632807c593bfc1c49d35ea10327d18c98b8b65f3e2c55269b216b7edc6f33c8",
		ReportCount: 2, Revision: 9, CompleteRevision: 4,
		ChainDigest: "sha256:0db3a32a7b09bbd86277b42c1f29ce2b9a8b7fbb91883bf57724db18bb6c3973",
		DraftDigest: "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
	}
	if got, err := s.Checkpoint(); err != nil || got != want {
		t.Fatal(got, err)
	}
}

func TestCheckpointRequiresCommittedSignedReports(t *testing.T) {
	pub, _ := sourceKey(t)
	dir := t.TempDir()
	signed := signedStore(t, filepath.Join(dir, "signed"), pub)
	manual := openStore(t, filepath.Join(dir, "manual"))
	importSnapshot(t, manual, roster("first", 1))
	for _, s := range []*ledger.Store{signed, manual} {
		if got, err := s.Checkpoint(); err == nil || got != (model.Checkpoint{}) {
			t.Fatal("returned checkpoint without a signed report", got, err)
		}
	}
}

func archiveWithDrafts(t *testing.T, proposals ...model.Preview) *ledger.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "archive")
	pub, priv := sourceKey(t)
	s := signedStore(t, dir, pub)
	raw := wire(t, observed("first", 1))
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Reconstruct the historical file with fixed drafts independently of
	// the current clock and the editor's freshness checks.
	path := filepath.Join(dir, "ledger.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := json.Marshal(proposals)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, ok := bytes.Cut(original, []byte(`"proposals":null,"checksum":`))
	if !ok {
		t.Fatal("invalid draft fixture")
	}
	body := fmt.Appendf(prefix, `"proposals":%s`, drafts)
	sum := sha256.Sum256(append(body, '}'))
	if err := os.WriteFile(path, fmt.Appendf(body, `,"checksum":"sha256:%x"}`, sum), 0600); err != nil {
		t.Fatal(err)
	}
	return signedStore(t, dir, pub)
}

func TestCheckpointDraftVector(t *testing.T) {
	draft := func(host string, second int) model.Preview {
		return model.Preview{
			Request: model.Request{
				SnapshotDigest: "sha256:" + strings.Repeat("1", 64),
				PolicyID:       "policy", TargetID: host, TargetKind: "HOST",
			},
			Version: "v1", Owner: "API", Effect: "OBSERVE", HostIDs: []string{host},
			Overlaps: []string{}, Blockers: []string{}, Allowed: true,
			CreatedAt: time.Date(2026, 1, 1, 0, 0, second, 0, time.UTC),
		}
	}
	// Independent v1 vectors for the same two records in opposite orders.
	// Cover field order, UTC formatting, null slices and empty arrays.
	z, a := draft("z", 0), draft("a", 1)
	for _, test := range []struct {
		first, second model.Preview
		digest        string
	}{
		{z, a, "sha256:a1eeff1b9e2c45e050a22759d080900cfdb4660d68941eb08550af92290ab5ee"},
		{a, z, "sha256:6f111a9477a98cbead412320016b26de0939480b0e24c9a880b4648aa0112419"},
	} {
		got, err := archiveWithDrafts(t, test.first, test.second).Checkpoint()
		if err != nil || got.DraftCount != 2 || got.DraftDigest != test.digest {
			t.Fatal("incompatible v1 draft digest", got, err)
		}
	}
}

func TestCheckpointRejectsExecutableDraft(t *testing.T) {
	// An unsigned draft cannot grant activation even with a valid file checksum.
	s := archiveWithDrafts(t, model.Preview{Allowed: true, Effect: "OBSERVE", ActivationAuthorized: true})
	if got, err := s.Checkpoint(); err == nil || got != (model.Checkpoint{}) {
		t.Fatal("checkpoint accepted executable draft")
	}
}

func TestOpenExistingSignedLeavesArchiveIntact(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	pub, priv := sourceKey(t)
	reject := func(source string, key ed25519.PublicKey) {
		t.Helper()
		if s, err := ledger.OpenExistingSigned(dir, "tenant", source, key); err == nil || s != nil {
			t.Fatal("opened unavailable or mismatched archive")
		}
	}
	reject("source", pub)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created missing archive directory", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reject("source", pub)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("initialized empty archive directory", err)
	}
	s := signedStore(t, dir, pub)
	raw := wire(t, roster("first", 1))
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, "ledger.pending")
	if err := os.WriteFile(pending, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	other, _ := sourceKey(t)
	reject("source", other)
	reject("source", nil)
	reject("other", pub)
	archive, err := ledger.OpenExistingSigned(dir, "tenant", "source", pub)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	reject("source", pub) // The first reader still holds the directory lock.
	clear(pub)
	if got := state(t, archive, ""); len(got.History) != 1 {
		t.Fatal("signed history changed")
	}
	if body, err := os.ReadFile(pending); err != nil || string(body) != "pending" {
		t.Fatal("opening the archive discarded pending bytes", err)
	}
}

func TestResumeSignedChecksDraftsAndFileBeforeCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	pub, priv := sourceKey(t)
	s := signedStore(t, dir, pub)
	raw := wire(t, observed("first", 1))
	if err := s.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	before, err := s.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	current := state(t, s, "")
	current.CanProposeHost = true
	req := model.Request{SnapshotDigest: current.SnapshotDigest, PolicyID: "policy", TargetKind: "HOST", TargetID: "host"}
	draft := plan.Calculate(current, req, now)
	if err := s.Save(draft); err != nil {
		t.Fatal(err)
	}
	want, err := s.Checkpoint()
	if err != nil || want.DraftCount != 1 || want.DraftDigest == before.DraftDigest || want.ChainDigest != before.ChainDigest {
		t.Fatal("draft not covered separately from signed reports", want, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, "ledger.pending")
	if err := os.WriteFile(pending, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	archive, err := ledger.OpenExistingSigned(dir, "tenant", "source", pub)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if archive.ResumeSigned(before) == nil {
		t.Fatal("resumed with a missing draft")
	}
	committed := filepath.Join(dir, "ledger.json")
	if err := os.Chmod(committed, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := archive.Checkpoint(); err == nil || got != (model.Checkpoint{}) {
		t.Fatal("returned checkpoint without storage verification", got, err)
	}
	if archive.ResumeSigned(want) == nil {
		t.Fatal("resumed without verifying committed file")
	}
	if data, err := os.ReadFile(pending); err != nil || string(data) != "pending" {
		t.Fatal("failed resume removed pending write", err)
	}
	if err := os.Chmod(committed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := archive.ResumeSigned(want); err != nil {
		t.Fatal(err)
	}
	raw = wire(t, roster("next", 2))
	if err := archive.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal("could not append after verified resume", err)
	}
	if archive.ResumeSigned(want) == nil {
		t.Fatal("resumed using a checkpoint from before the append")
	}
}
