package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCompactExportOnlyReadsDurableGroups(t *testing.T) {
	limits := CompactLimits{MaxRecords: 8, MaxBytes: 1 << 20}
	dir, s := openCompactFixture(t, limits)
	const id = "compact-fixture"
	first := compactFixture(t, 1, "tenant", []byte("original"))
	second := compactFixture(t, 2, "tenant", []byte("new"))
	original, err := s.Commit(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCompactCommitted(dir, id, first.ID()); err == nil {
		t.Fatal("disabled export served data")
	}
	if err := s.EnableReexport(); err != nil {
		t.Fatal(err)
	}
	assertFirst := func() {
		t.Helper()
		e, p, err := readCompactCommitted(dir, id, first.ID())
		if err != nil || p != original || !bytes.Equal(e.Source().Native, []byte("original")) {
			t.Fatalf("first record: %v %v", p, err)
		}
	}
	assertMissing := func() {
		t.Helper()
		if _, _, err := readCompactCommitted(dir, id, second.ID()); err == nil {
			t.Fatal("published group with uncertain parent sync")
		}
	}
	assertFirst()
	renamed, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	s.saveHook = func(state compactState) error {
		body, err := json.Marshal(state)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		if err := stage(s.base.dir, append(body, sum[:]...)); err != nil {
			return err
		}
		fd := int(s.base.dir.Fd())
		if err := syscall.Renameat(fd, pendingFile, fd, compactStateFile); err != nil {
			return err
		}
		close(renamed)
		<-release
		return syscall.EIO
	}
	result := make(chan error, 1)
	go func() { _, err := s.CommitBatch(t.Context(), []telemetry.Envelope{first, second}); result <- err }()
	select {
	case <-renamed:
	case err := <-result:
		t.Fatalf("before rename: %v", err)
	}
	// The new state is visible in the filesystem. Its parent fsync has not run.
	assertFirst()
	assertMissing()
	resume()
	if err := <-result; !errors.Is(err, ErrCompactUncertain) {
		t.Fatal(err)
	}
	assertMissing()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	assertMissing()
	s = reopenCompactFixture(t, dir, limits)
	if _, _, err := readCompactCommitted(dir, id, first.ID()); err == nil {
		t.Fatal("store restart implicitly enabled export")
	}
	if err := s.EnableReexport(); err != nil {
		t.Fatal(err)
	}
	assertFirst()
	// Recovery syncs the surviving state before serving. Replay returns its original proof.
	replay, err := s.Commit(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := readCompactCommitted(dir, id, second.ID())
	if err != nil || p != replay {
		t.Fatalf("recovered proof %v %v", p, err)
	}
	if _, _, err := readCompactCommitted(dir, "wrong-id", first.ID()); err == nil {
		t.Fatal("foreign store")
	}
	for _, file := range []string{compactSocketName, compactLogFile} {
		path := filepath.Join(dir, file)
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readCompactCommitted(dir, id, first.ID()); err == nil {
			t.Fatalf("accepted unsafe mode for %s", file)
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCompactCommitted(dir, id, first.ID()); err == nil {
		t.Fatal("unsafe storage directory")
	}
}

func TestCompactExportConcurrentCommittedLookups(t *testing.T) {
	dir, s := openCompactFixture(t, CompactLimits{MaxRecords: 257, MaxBytes: 1 << 20})
	if err := s.EnableReexport(); err != nil {
		t.Fatal(err)
	}
	// Each commit competes with readers verifying original proofs from earlier groups.
	var wg sync.WaitGroup
	for i := 1; i <= 8; i++ {
		group := make([]telemetry.Envelope, 32)
		for j := range group {
			group[j] = compactFixture(t, uint64((i-1)*32+j+1), "tenant", []byte("retained"))
		}
		proofs, err := s.CommitBatch(t.Context(), group)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j, e := range group {
				got, p, err := readCompactCommitted(dir, "compact-fixture", e.ID())
				if err != nil || p != proofs[j] || got.ID() != e.ID() {
					t.Errorf("concurrent committed lookup %s: %v", e.ID(), err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Run explicitly on a private Linux filesystem with at least 1 GiB free.
// Setup commits all records through the ordinary group writer, then reopens it.
func BenchmarkCompactCommittedLookup1800000(b *testing.B) {
	const count = 1_800_000
	limits := CompactLimits{MaxRecords: count, MaxBytes: 1 << 30}
	dir, s := openCompactFixture(b, limits)
	const groupSize = 256
	var selected []telemetry.CommitProof
	payload := []byte("bounded native measurement fixture")
	for first := 1; first <= count; first += groupSize {
		group := make([]telemetry.Envelope, min(groupSize, count-first+1))
		for j := range group {
			group[j] = compactFixture(b, uint64(first+j), "tenant", payload)
		}
		proofs, err := s.CommitBatch(b.Context(), group)
		if err != nil {
			b.Fatal(err)
		}
		if (first-1)/groupSize%53 == 0 || first+len(group) > count {
			selected = append(selected, proofs[len(group)-1])
		}
	}
	if err := s.Close(); err != nil {
		b.Fatal(err)
	}
	s = reopenCompactFixture(b, dir, limits)
	if err := s.EnableReexport(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		want := selected[i%len(selected)]
		_, got, err := readCompactCommitted(dir, "compact-fixture", want.EventID)
		if err != nil || got != want {
			b.Fatal("retained receipt mismatch", err)
		}
		i++
	}
}

func TestCompactExportRestartCleansOnlyStaleOwnedSocket(t *testing.T) {
	limits := CompactLimits{MaxRecords: 4, MaxBytes: 1 << 20}
	dir, s := openCompactFixture(t, limits)
	if err := s.EnableReexport(); err != nil {
		t.Fatal(err)
	}
	// Model the leftover name from a killed serving process.
	s.lookup.listener.SetUnlinkOnClose(false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, compactSocketName)
	if _, err := OpenCompact(dir, "other", limits); err == nil {
		t.Fatal("wrong store reopened")
	}
	if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Fatal("wrong enrollment removed socket", err)
	}
	s = reopenCompactFixture(t, dir, limits)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale socket survived recovery", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("foreign-data"), 0600); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenCompact(dir, "compact-fixture", limits); err == nil {
		other.Close()
		t.Fatal("accepted foreign file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "foreign-data" {
		t.Fatal("recovery modified foreign file", err)
	}
}
