package telemetry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
)

func TestWALBoundsAllocatedSmallRecordsAcrossRestart(t *testing.T) {
	dir := walDir(t)
	const records = 16
	budget := smallRecordCharge(t, dir) * records
	w, err := OpenWAL(dir, 2*records, budget)
	if err != nil {
		t.Fatal(err)
	}
	var used int64
	for i := 1; i <= records; i++ {
		p, err := w.Append(walEvent(t, uint64(i), []byte("x")))
		if err != nil || p != WALPosition(i) {
			t.Fatalf("append %d: %d %v", i, p, err)
		}
		st, err := os.Stat(filepath.Join(dir, walName(p)))
		if err != nil {
			t.Fatal(err)
		}
		used += st.Sys().(*syscall.Stat_t).Blocks * 512
	}
	if used > budget {
		t.Fatalf("allocated %d > %d", used, budget)
	}
	for cycle := 0; cycle < 2; cycle++ {
		if cycle > 0 {
			w, err = OpenWAL(dir, 2*records, budget)
			if err != nil {
				t.Fatal(err)
			}
		}
		var full *WALPressure
		if p, err := w.Append(walEvent(t, 99, []byte("x"))); p != 0 || !errors.As(err, &full) || full.Gap.Sequence != 99 {
			t.Fatalf("exceeded allocation budget, position %d: %v", p, err)
		}
		if p, err := w.Append(walEvent(t, 1, []byte("x"))); p != 1 || err != nil {
			t.Fatalf("duplicate at capacity %d %v", p, err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if invalid, err := OpenWAL(dir, 2*records, budget-1); err == nil {
		invalid.Close()
		t.Fatal("recovered over-budget data blocks")
	}
}

func TestWALChecksAllocatedExtentsBeyondFileLength(t *testing.T) {
	dir := walDir(t)
	budget := 2 * smallRecordCharge(t, dir)
	w, err := OpenWAL(dir, 4, budget)
	if err != nil {
		t.Fatal(err)
	}
	event := walEvent(t, 1, []byte("x"))
	defer w.Close()
	w.syncFile = func(f *os.File) error { return allocateWALExtent(f, 2*budget) }
	var full *WALPressure
	pos, err := w.Append(event)
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skip("filesystem lacks keep-size fallocate")
	}
	if pos != 0 || !errors.As(err, &full) || full.Gap.Sequence != 1 {
		t.Fatalf("oversized allocation reached publication: %d %v", pos, err)
	}
	if _, err := w.Replay(1); !errors.Is(err, io.EOF) {
		t.Fatalf("published oversize entry: %v", err)
	}
	if entries, err := os.ReadDir(dir); len(entries) != 0 || err != nil {
		t.Fatalf("extra allocation retained: %d %v", len(entries), err)
	}
	w.syncFile = (*os.File).Sync
	if pos, err := w.Append(event); pos != 1 || err != nil {
		t.Fatalf("retry: %d %v", pos, err)
	}
	if pos, err := w.Append(walEvent(t, 2, []byte("second"))); pos != 2 || err != nil {
		t.Fatalf("second append: %d %v", pos, err)
	}
	name := filepath.Join(dir, walName(1))
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = allocateWALExtent(f, budget)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("%v %v", err, closeErr)
	}
	if pos, err := w.Append(event); pos != 0 || !errors.Is(err, ErrWALCorrupt) {
		t.Fatalf("acknowledged duplicate above aggregate budget: %d %v", pos, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if over, err := OpenWAL(dir, 4, budget); err == nil {
		over.Close()
		t.Fatal("recovered an overallocated committed inode")
	}
}

func TestWALRecoversWithRestrictiveUmask(t *testing.T) {
	const tag = "wal-private-umask-child"
	if os.Args[len(os.Args)-1] == tag {
		dir := os.Getenv("VETOMESH_TEST_CHILD_WAL")
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		dir = "."
		if os.Geteuid() == 0 {
			// Drop privileges only in this short-lived child. Its private
			// directory stays reachable even when parents are mode 0700.
			const unprivileged = 65534
			if err := os.Chown(dir, unprivileged, unprivileged); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Setgroups(nil); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Setgid(unprivileged); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Setuid(unprivileged); err != nil {
				t.Fatal(err)
			}
		}
		budget := 2 * smallRecordCharge(t, dir)
		syscall.Umask(0777)
		// An interrupted create can leave an empty, unreadable staging inode.
		if err := os.WriteFile(filepath.Join(dir, walPending), nil, 0600); err != nil {
			t.Fatal(err)
		}
		w, err := OpenWAL(dir, 4, budget)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Append(walEvent(t, 1, []byte("retained"))); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(filepath.Join(dir, walName(1)))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("committed access mode %v %v", st, err)
		}
		w, err = OpenWAL(dir, 4, budget)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if e, err := w.Replay(1); err != nil || string(e.Source().Native) != "retained" {
			t.Fatalf("unreadable acknowledged record %v", err)
		}
		return
	}
	dir := walDir(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestWALRecoversWithRestrictiveUmask$", "--", tag)
	cmd.Env = append(os.Environ(), "VETOMESH_TEST_CHILD_WAL="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("umask worker: %v %s", err, out)
	}
}

func TestWALAccountsForAllEncodedBytesAndStaging(t *testing.T) {
	dir := walDir(t)
	event := walEvent(t, 1, []byte("x"))
	budget := 2 * smallRecordCharge(t, dir)
	w, err := OpenWAL(dir, 2, budget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Append(event); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "0000000000000001.wal")
	st, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() <= int64(len(event.Source().Native)) {
		t.Fatal("missing encoded bytes")
	}
	charge := measuredWALCharge(t, name)
	for _, delta := range []int64{-1, 0} {
		clean := walDir(t)
		small, err := OpenWAL(clean, 2, charge+delta)
		if err != nil {
			t.Fatal(err)
		}
		p, err := small.Append(event)
		var pressure *WALPressure
		if delta < 0 && (p != 0 || !errors.As(err, &pressure)) {
			t.Fatalf("near byte limit: %d %v", p, err)
		}
		if delta == 0 && (p != 1 || err != nil) {
			t.Fatalf("exact byte limit: %d %v", p, err)
		}
		small.Close()
	}
	pending := filepath.Join(dir, walPending)
	if err = os.WriteFile(pending, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(pending, maxWALRecordBytes+1); err != nil {
		t.Fatal(err)
	}
	if unexpected, err := OpenWAL(dir, 2, 4<<30); err == nil {
		unexpected.Close()
		t.Fatal("discarded staging with impossible logical length")
	}
	if st, err := os.Stat(pending); err != nil || st.Size() != maxWALRecordBytes+1 {
		t.Fatalf("changed oversized staging file: %v %v", st, err)
	}
	if err := os.Truncate(pending, int64(len("partial"))); err != nil {
		t.Fatal(err)
	}
	if unexpected, err := OpenWAL(dir, 2, charge+1); err == nil {
		unexpected.Close()
		t.Fatal("recovered state above the configured byte budget")
	}
	if _, err := os.Stat(pending); err != nil {
		t.Fatalf("invalid recovery modified staging: %v", err)
	}
	if unexpected, err := OpenWAL(dir, 1, budget); err == nil {
		unexpected.Close()
		t.Fatal("recovered state above the configured record budget")
	}
	w, err = OpenWAL(dir, 2, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recognized interrupted staging: %v", err)
	}
	if _, err = w.Replay(1); err != nil {
		t.Fatal(err)
	}
}

func TestWALStorageFailuresNeverReturnALocalPosition(t *testing.T) {
	for _, fault := range []string{"short write", "partial write error", "file sync", "directory sync"} {
		t.Run(fault, func(t *testing.T) {
			dir := walDir(t)
			budget := 2 * smallRecordCharge(t, dir)
			w, err := OpenWAL(dir, 8, budget)
			if err != nil {
				t.Fatal(err)
			}
			first, second := walEvent(t, 1, []byte("first")), walEvent(t, 2, []byte("second"))
			if p, err := w.Append(first); p != 1 || err != nil {
				t.Fatalf("%d %v", p, err)
			}
			failed := errors.New("injected I/O failure")
			switch fault {
			case "short write", "partial write error":
				w.write = func(f *os.File, b []byte) (int, error) {
					n, err := f.Write(b[:7])
					if err == nil && fault == "partial write error" {
						err = failed
					}
					return n, err
				}
			case "file sync":
				w.syncFile = func(*os.File) error { return failed }
			case "directory sync":
				w.syncDirectory = func(*os.File) error { return failed }
			}
			if p, err := w.Append(second); p != 0 || err == nil {
				t.Fatalf("premature position: %d %v", p, err)
			}
			if p, err := w.Append(first); p != 0 || !errors.Is(err, ErrWALUncertain) {
				t.Fatalf("ambiguous retry %d %v", p, err)
			}
			if _, err := w.Replay(1); !errors.Is(err, ErrWALUncertain) {
				t.Fatalf("read from failed owner: %v", err)
			}
			if err = w.Close(); err != nil {
				t.Fatal(err)
			}
			w, err = OpenWAL(dir, 8, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if e, err := w.Replay(1); err != nil || e.ID() != first.ID() {
				t.Fatalf("lost prior durable event: %v", err)
			}
			e, err := w.Replay(2)
			if fault == "directory sync" {
				if err != nil || e.ID() != second.ID() {
					t.Fatalf("visible whole rename not recovered: %v", err)
				}
			} else if !errors.Is(err, io.EOF) {
				t.Fatalf("partial staging replayed: %v", err)
			}
			if p, err := w.Append(second); p != 2 || err != nil {
				t.Fatalf("idempotent recovery retry: %d %v", p, err)
			}
		})
	}
}

func TestWALRefusesCorruptionAndUnexpectedFilesWithoutCleanup(t *testing.T) {
	for _, bad := range []string{"corrupt commit", "truncated commit", "unsupported version", "missing first position", "foreign file", "symlink", "hard link", "untrusted mode", "staging symlink", "staging hard link", "untrusted staging mode"} {
		t.Run(bad, func(t *testing.T) {
			dir := walDir(t)
			budget := 3 * smallRecordCharge(t, dir)
			w, err := OpenWAL(dir, 4, budget)
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 2; i++ {
				if _, err = w.Append(walEvent(t, uint64(i), []byte("original"))); err != nil {
					t.Fatal(err)
				}
			}
			if err = w.Close(); err != nil {
				t.Fatal(err)
			}
			first := filepath.Join(dir, "0000000000000001.wal")
			pending := filepath.Join(dir, walPending)
			if err = os.WriteFile(pending, []byte("partial"), 0600); err != nil {
				t.Fatal(err)
			}
			switch bad {
			case "truncated commit":
				err = os.Truncate(first, 17)
			case "unsupported version", "corrupt commit":
				var b []byte
				b, err = os.ReadFile(first)
				if err != nil {
					t.Fatal(err)
				}
				if bad == "unsupported version" {
					b[3] = '2'
					sum := sha256.Sum256(b[:len(b)-sha256.Size])
					copy(b[len(b)-sha256.Size:], sum[:])
				} else {
					b[len(b)-1] ^= 1
				}
				err = os.WriteFile(first, b, 0600)
			case "missing first position":
				err = os.Remove(first)
			case "foreign file":
				err = os.WriteFile(filepath.Join(dir, "notes"), []byte("keep"), 0600)
			case "symlink":
				if err = os.Remove(first); err == nil {
					err = os.Symlink(filepath.Join(dir, "0000000000000002.wal"), first)
				}
			case "hard link":
				err = os.Link(first, filepath.Join(walDir(t), "other"))
			case "untrusted mode":
				err = os.Chmod(first, 0644)
			case "staging symlink":
				other := filepath.Join(walDir(t), "unrelated")
				if err = os.Rename(pending, other); err == nil {
					err = os.Symlink(other, pending)
				}
			case "staging hard link":
				err = os.Link(pending, filepath.Join(walDir(t), "other"))
			case "untrusted staging mode":
				err = os.Chmod(pending, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if broken, err := OpenWAL(dir, 4, budget); err == nil {
				broken.Close()
				t.Fatal("accepted corrupt log")
			}
			if b, err := os.ReadFile(pending); err != nil || string(b) != "partial" {
				t.Fatal("failed recovery modified existing files")
			}
		})
	}
}

func TestWALSerializesDuplicateWriters(t *testing.T) {
	dir := walDir(t)
	budget := 2 * smallRecordCharge(t, dir)
	w, err := OpenWAL(dir, 2, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if other, err := OpenWAL(dir, 2, budget); !errors.Is(err, ErrWALLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("second writer: %v", err)
	}
	e := walEvent(t, 8, []byte("one"))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if p, err := w.Append(e); p != 1 || err != nil {
				t.Errorf("concurrent retry: %d %v", p, err)
			}
		})
	}
	wg.Wait()
	if _, err := w.Replay(2); !errors.Is(err, io.EOF) {
		t.Fatalf("duplicate append: %v", err)
	}
}

func TestWALRecoversAfterWorkerProcessExit(t *testing.T) {
	const childArg = "vetomesh-wal-crash-child"
	if os.Args[len(os.Args)-1] == childArg {
		dir := os.Getenv("VETOMESH_TEST_CHILD_WAL")
		budget, err := strconv.ParseInt(os.Getenv("VETOMESH_TEST_CHILD_BUDGET"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		w, err := OpenWAL(dir, 2, budget)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Append(walEvent(t, 1, []byte("acknowledged"))); err != nil {
			t.Fatal(err)
		}
		switch os.Getenv("VETOMESH_TEST_CHILD_STAGE") {
		case "overallocated staging":
			w.syncFile = func(f *os.File) error {
				if err := allocateWALExtent(f, 2*budget); errors.Is(err, syscall.EOPNOTSUPP) {
					os.Exit(74)
				} else if err != nil {
					t.Fatal(err)
				}
				os.Exit(73)
				return nil
			}
		case "staging":
			w.write = func(f *os.File, b []byte) (int, error) {
				if _, err := f.Write(b[:5]); err != nil {
					t.Fatal(err)
				}
				os.Exit(73)
				return 0, nil
			}
		case "renamed":
			w.syncDirectory = func(*os.File) error { os.Exit(73); return nil }
		default:
			t.Fatal("unknown child stage")
		}
		_, _ = w.Append(walEvent(t, 2, []byte("in-flight")))
		t.Fatal("child reached end")
	}
	for _, stage := range []string{"staging", "overallocated staging", "renamed"} {
		t.Run(stage, func(t *testing.T) {
			dir := walDir(t)
			budget := 2 * smallRecordCharge(t, dir)
			cmd := exec.Command(os.Args[0], "-test.run=^TestWALRecoversAfterWorkerProcessExit$", "--", childArg)
			cmd.Env = append(os.Environ(), "VETOMESH_TEST_CHILD_WAL="+dir, "VETOMESH_TEST_CHILD_STAGE="+stage, "VETOMESH_TEST_CHILD_BUDGET="+strconv.FormatInt(budget, 10))
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if stage == "overallocated staging" && errors.As(err, &exited) && exited.ExitCode() == 74 {
				t.Skip("filesystem lacks keep-size fallocate")
			}
			if !errors.As(err, &exited) || exited.ExitCode() != 73 {
				t.Fatalf("unexpected child exit: %v %s", err, out)
			}
			if stage == "overallocated staging" && measuredWALCharge(t, filepath.Join(dir, walPending)) <= budget {
				t.Fatal("crash did not leave overallocated staging")
			}
			w, err := OpenWAL(dir, 2, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if e, err := w.Replay(1); err != nil || string(e.Source().Native) != "acknowledged" {
				t.Fatalf("prior event lost: %v", err)
			}
			e, err := w.Replay(2)
			if stage != "renamed" && !errors.Is(err, io.EOF) {
				t.Fatalf("incomplete record published: %v", err)
			}
			if stage == "renamed" && (err != nil || string(e.Source().Native) != "in-flight") {
				t.Fatalf("whole rename missing: %v", err)
			}
			if p, err := w.Append(walEvent(t, 2, []byte("in-flight"))); p != 2 || err != nil {
				t.Fatalf("recovered retry: %d %v", p, err)
			}
		})
	}
}

func walEvent(t *testing.T, seq uint64, native []byte) Envelope {
	t.Helper()
	e, err := BuildEnvelope(Observation{
		Stream:   Stream{TenantID: "lab", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "reader", Epoch: 3},
		Sequence: seq, Process: Process{HostPID: 17, StartTimeNS: 42}, Fact: Matched, Native: native,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func walDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Measure an actual synced small WAL-sized file on this test's filesystem.
func smallRecordCharge(t *testing.T, dir string) int64 {
	t.Helper()
	record, err := encodeWAL(1, walEvent(t, 1, []byte("small")))
	if err != nil {
		t.Fatal(err)
	}
	probe, err := os.CreateTemp(dir, "allocation-probe-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := probe.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	charge := measuredWALCharge(t, probe.Name())
	if err := os.Remove(probe.Name()); err != nil {
		t.Fatal(err)
	}
	return charge
}

func measuredWALCharge(t *testing.T, name string) int64 {
	t.Helper()
	st, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(name, &fs); err != nil {
		t.Fatal(err)
	}
	unit := int64(fs.Frsize)
	if unit == 0 {
		unit = int64(fs.Bsize)
	}
	return max((st.Size()+unit-1)/unit*unit, st.Sys().(*syscall.Stat_t).Blocks*512)
}

// Model extra allocated blocks without extending the logical record.
func allocateWALExtent(f *os.File, length int64) error {
	const keepSize = 1
	if err := syscall.Fallocate(int(f.Fd()), keepSize, 0, length); err != nil {
		return err
	}
	return f.Sync()
}

func TestWALReplaysOriginalEnvelopesAndPositionsAfterRestart(t *testing.T) {
	dir := walDir(t)
	budget := 2 * smallRecordCharge(t, dir)
	w, err := OpenWAL(dir, 2, budget)
	if err != nil {
		t.Fatal(err)
	}
	first := walEvent(t, 11, []byte{0, 255, 'a'})
	second := walEvent(t, 14, []byte("second"))
	for i, e := range []Envelope{first, second} {
		position, err := w.Append(e)
		if err != nil || position != WALPosition(i+1) {
			t.Fatalf("append %d: %d %v", i, position, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = OpenWAL(dir, 2, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i, want := range []Envelope{first, second} {
		position := WALPosition(i + 1)
		e, err := w.Replay(position)
		if err != nil || e.ID() != want.ID() || e.Digest() != want.Digest() || e.ProcessID() != want.ProcessID() || e.Source().Stream != want.Source().Stream || e.Source().Sequence != want.Source().Sequence || e.Source().Fact != Matched || !bytes.Equal(e.Source().Native, want.Source().Native) {
			t.Fatalf("replay %d: %+v %v", position, e, err)
		}
		if p, err := w.Append(want); p != position || err != nil {
			t.Fatalf("exact retry at capacity: %d %v", p, err)
		}
	}
	if _, err := w.Replay(3); !errors.Is(err, io.EOF) {
		t.Fatalf("end of log: %v", err)
	}
	if p, err := w.Append(walEvent(t, 11, []byte("changed"))); p != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %d %v", p, err)
	}
	var pressure *WALPressure
	dropped := walEvent(t, 19, []byte("late"))
	if p, err := w.Append(dropped); p != 0 || !errors.As(err, &pressure) || pressure.Gap.Stream != dropped.Source().Stream || pressure.Gap.Sequence != 19 || pressure.Gap.Reason != WALCapacity {
		t.Fatalf("overflow: %d %v", p, err)
	}
}
