package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

const (
	snapshotName      = "journal.v1"
	stagingName       = ".journal.pending"
	maxSnapshotBytes  = 16 << 20
	maxTimestampBytes = 128
)

var (
	ErrCorrupt   = errors.New("invalid or corrupt durable intent journal")
	ErrUncertain = errors.New("storage failed; reopen intent journal")
	ErrLocked    = errors.New("intent journal already open")
)

// Durable owns the local journal for one binding.
type Durable struct {
	checkpointTime    time.Time
	recoveries        []recoveryStep
	mu                sync.Mutex
	dir               *os.File
	model             *Journal
	initial           domain.UInt64
	reconcile         bool
	uncertain         bool
	syncFile, syncDir func(*os.File) error
	clock             func() time.Time
	observations      map[domain.UUID]*observationWitness
}

// CreateDurable provisions a new journal in an independently established empty
// private directory. Use OpenDurable to recover an existing binding.
func CreateDurable(dir string, binding domain.UUID, generation, fence, recovery domain.UInt64) (*Durable, error) {
	model, err := New(binding, generation, fence, recovery)
	if err != nil {
		return nil, err
	}
	d, names, err := lockDirectory(dir)
	if err != nil {
		return nil, err
	}
	if len(names) != 0 {
		d.Close()
		return nil, os.ErrExist
	}
	d.model, d.initial = model, generation
	if err := d.save(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// OpenDurable requires an existing checksummed snapshot with the expected binding.
func OpenDurable(dir string, binding domain.UUID) (*Durable, error) {
	if !uuid.MatchString(binding) {
		return nil, ErrInvalid
	}
	d, names, err := lockDirectory(dir)
	if err != nil {
		return nil, err
	}
	if err := d.recover(names, binding); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func lockDirectory(path string) (*Durable, []os.DirEntry, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	st, err := dir.Stat()
	if err == nil && (st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = ErrInvalid
	}
	if err == nil {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		err = ErrLocked
	}
	var names []os.DirEntry
	if err == nil {
		names, err = dir.ReadDir(3)
		if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		dir.Close()
		return nil, nil, err
	}
	return &Durable{dir: dir, syncFile: (*os.File).Sync, syncDir: (*os.File).Sync, clock: time.Now,
		observations: make(map[domain.UUID]*observationWitness)}, names, nil
}

func (d *Durable) recover(names []os.DirEntry, binding domain.UUID) error {
	pending, committed := false, false
	for _, name := range names {
		if !name.Type().IsRegular() {
			return ErrCorrupt
		}
		switch name.Name() {
		case snapshotName:
			committed = true
		case stagingName:
			pending = true
		default:
			return ErrCorrupt
		}
	}
	if !committed {
		return ErrCorrupt
	}
	fd := int(d.dir.Fd())
	f, err := openJournalFile(fd, snapshotName)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := d.restore(b, binding); err != nil {
		return err
	}
	if pending {
		tmp, err := openJournalFile(fd, stagingName)
		if err != nil {
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := syscall.Unlinkat(fd, stagingName); err != nil {
			return err
		}
	}
	return d.syncDir(d.dir)
}

func openJournalFile(dir int, name string) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK
	if name == stagingName {
		flags = 0x200000 /* Linux O_PATH, including mode-000 interrupted creation */
	}
	fd, err := syscall.Openat(dir, name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if err := checkJournalFile(f, name == stagingName); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func checkJournalFile(f *os.File, staging bool) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	meta := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Mode().Perm()&^0600 != 0 ||
		meta.Uid != uint32(os.Geteuid()) || meta.Nlink != 1 || st.Size() < 0 || st.Size() > maxSnapshotBytes {
		return ErrCorrupt
	}
	if !staging && (st.Mode().Perm() != 0600 || meta.Blocks < 0 || meta.Blocks > maxSnapshotBytes/512) {
		return ErrCorrupt
	}
	return nil
}

// Begin persists the admitted intent before returning. An exact recovered
// pending retry returns its saved status and ErrReconcile.
func (d *Durable) Begin(peer domain.Identifier, method domain.Method, c domain.OperationContext) (Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return Record{}, err
	}
	if len(c.RequestedAt) > maxTimestampBytes || len(c.NotAfter) > maxTimestampBytes {
		return Record{}, ErrLimit
	}
	j := d.model
	count, observed := len(j.byID), j.observed
	r, err := j.begin(peer, method, c, d.localNow, !d.reconcile)
	if len(j.byID) != count || observed != j.observed {
		if err := d.save(); err != nil {
			return Record{}, err
		}
	}
	r.Deadline = r.Deadline.UTC()
	if err == nil && d.reconcile && r.State == Pending {
		return r, ErrReconcile
	}
	return r, err
}

func (d *Durable) localNow() time.Time {
	t := d.clock()
	y := t.UTC().Year()
	if y < 0 || y > 9999 {
		// The model rejects a zero clock when it needs a new observation.
		return time.Time{}
	}
	return t
}

func (d *Durable) Status(id domain.UUID) (Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return Record{}, err
	}
	r, err := d.model.Status(id)
	r.Deadline = r.Deadline.UTC()
	return r, err
}

// ObservationScope is an instantaneous read of the broker's durable admission fences.
type ObservationScope struct {
	Binding                     domain.UUID
	Generation, Fence, Recovery domain.UInt64
	Suppressed, Pending         bool
}

func (d *Durable) ObservationScope() (ObservationScope, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return ObservationScope{}, err
	}
	j := d.model
	scope := ObservationScope{Binding: j.binding, Generation: j.generation, Fence: j.fence, Recovery: j.recovery,
		Suppressed: d.suppressed()}
	for _, e := range j.byID {
		if e.record.State == Pending {
			scope.Pending = true
			break
		}
	}
	return scope, nil
}

func (d *Durable) Commit(id domain.UUID) (Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return Record{}, err
	}
	j := d.model
	saved := j.byID[id]
	if saved == nil {
		return Record{}, ErrNotFound
	}
	if d.observations[id] != nil {
		return Record{}, ErrReconcile
	}
	if saved.record.State == Recorded {
		r := saved.record
		r.Deadline = r.Deadline.UTC()
		return r, nil
	}
	if d.reconcile {
		if err := j.check(saved.request); err != nil {
			return Record{}, err
		}
		return Record{}, ErrReconcile
	}
	observed := j.observed
	r, err := j.commit(id, d.localNow)
	if err == nil || observed != j.observed {
		if err := d.save(); err != nil {
			return Record{}, err
		}
	}
	r.Deadline = r.Deadline.UTC()
	return r, err
}

func (d *Durable) AdvanceFence(epoch domain.UInt64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return err
	}
	if err := d.model.AdvanceFence(epoch); err != nil {
		return err
	}
	return d.save()
}

// CheckAuthorizationTime keeps an observed authorization expiry from reviving
// after a UTC rollback or a process restart. The caller separately checks
// its signed boot-clock bound. A live read needs no extra disk write.
func (d *Durable) CheckAuthorizationTime(start, end time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return err
	}
	if start.IsZero() || !end.After(start) {
		return ErrInvalid
	}
	now := d.localNow()
	if err := d.model.observe(now); err != nil {
		return err
	}
	if now.Before(start) {
		return ErrClock
	}
	if !now.UTC().Before(end.UTC()) {
		if d.checkpointTime.Before(end) {
			if err := d.save(); err != nil {
				return err
			}
		}
		return ErrExpired
	}
	return nil
}

// CheckpointObservedUTC persists an expiry already measured by the trusted
// broker. Its guard can run under the journal lock, so the caller passes the
// original sample after that operation returns and before replying.
func (d *Durable) CheckpointObservedUTC(observed time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return err
	}
	if observed.IsZero() {
		return ErrClock
	}
	observed = observed.UTC()
	if !observed.After(d.checkpointTime) {
		return nil
	}
	if observed.After(d.model.observed.UTC()) {
		d.model.observed = observed
	}
	return d.save()
}

// AdvanceScopedFence requires the signed expected generation and recovery floor.
func (d *Durable) AdvanceScopedFence(generation, recovery, previous, next domain.UInt64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return err
	}
	j := d.model
	if j.generation != generation {
		return ErrGenerationConflict
	}
	if j.recovery != recovery {
		return ErrStaleRecovery
	}
	if previous != j.fence || next <= previous {
		return ErrStaleFence
	}
	if err := j.AdvanceFence(next); err != nil {
		return err
	}
	return d.save()
}

// SuppressScope fences activation for this binding without backend access.
func (d *Durable) SuppressScope(fence, generation, previous, next domain.UInt64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.recoverLocked(recoveryStep{Previous: previous, Next: next, Generation: generation, Fence: fence, Suppress: true}, nil)
}

func (d *Durable) pristine(generation domain.UInt64) bool {
	return d.initial == 0 && generation == 0 && d.model != nil && d.model.generation == 0 && len(d.model.byID) == 0
}

func (d *Durable) suppressed() bool {
	return len(d.recoveries) > 0 && d.recoveries[len(d.recoveries)-1].Suppress
}

// SuppressObservation preserves the enrolled target on a pristine journal.
// Suppression itself never depends on backend availability.
func (d *Durable) SuppressObservation(snapshot domain.Digest, fence, generation, previous, next domain.UInt64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !validObservationDigest(snapshot) {
		return ErrInvalid
	}
	step := recoveryStep{Previous: previous, Next: next, Generation: generation, Fence: fence, Suppress: true}
	// An exact retry of a pre-enrollment suppression keeps its original record.
	legacyReplay := len(d.recoveries) > 0 && d.recoveries[len(d.recoveries)-1] == step
	if !legacyReplay && d.pristine(generation) {
		step.InitialSnapshot = snapshot
	}
	return d.recoverLocked(step, nil)
}

// The caller holds d.mu. Exact retries retain the original recovery floor.
func (d *Durable) recoverLocked(step recoveryStep, verify func() error) error {
	if err := d.usable(); err != nil {
		return err
	}
	j := d.model
	if j.fence != step.Fence {
		return ErrStaleFence
	}
	if j.generation != step.Generation {
		return ErrGenerationConflict
	}
	if step.Next == 0 || step.Next != step.Previous+1 {
		return ErrStaleRecovery
	}
	exact := len(d.recoveries) > 0 && d.recoveries[len(d.recoveries)-1] == step
	if !exact && (j.recovery != step.Previous || step.AbandonedCreate == "" && !step.Suppress && !d.suppressed()) {
		return ErrStaleRecovery
	}
	if verify != nil {
		if err := verify(); err != nil {
			return err
		}
	}
	if exact {
		return nil
	}
	if step.Suppress && len(d.recoveries) > 0 {
		prior := d.recoveries[len(d.recoveries)-1]
		if prior.Suppress && prior.InitialSnapshot != "" && prior.InitialSnapshot != step.InitialSnapshot {
			return ErrReconcile
		}
	}
	if len(d.recoveries) >= maxRecords {
		return ErrLimit
	}
	if step.AbandonedCreate != "" {
		j.byID[step.AbandonedCreate].record.State = Abandoned
		d.reconcile = false
	}
	j.recovery = step.Next
	d.recoveries = append(d.recoveries, step)
	return d.save()
}

func (d *Durable) usable() error {
	if d.dir == nil {
		return os.ErrClosed
	}
	if d.uncertain {
		return ErrUncertain
	}
	return nil
}

func (d *Durable) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dir == nil {
		return os.ErrClosed
	}
	err := d.dir.Close()
	d.dir = nil
	return err
}

type diskEntry struct {
	Peer        domain.Identifier
	Method      domain.Method
	Context     domain.OperationContext
	Record      Record
	Observation *observationWitness `json:",omitempty"`
}
type diskEntries []diskEntry

// Bound the number of decoded structs even for a checksummed array of tiny items.
func (entries *diskEntries) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if opening, err := dec.Token(); err != nil || opening != json.Delim('[') {
		return ErrCorrupt
	}
	items := make(diskEntries, 0)
	for dec.More() {
		if len(items) == maxRecords {
			return ErrCorrupt
		}
		var item diskEntry
		if err := dec.Decode(&item); err != nil {
			return ErrCorrupt
		}
		items = append(items, item)
	}
	if _, err := dec.Token(); err != nil {
		return ErrCorrupt
	}
	*entries = items
	return nil
}

type recoveryStep struct {
	Previous, Next, Generation, Fence domain.UInt64
	Suppress                          bool
	InitialSnapshot                   domain.Digest `json:",omitempty"`
	AbandonedCreate                   domain.UUID   `json:",omitempty"`
	CreateRecoveryDigest              domain.Digest `json:",omitempty"`
}

type snapshot struct {
	Version                              int
	Binding                              domain.UUID
	Initial, Generation, Fence, Recovery domain.UInt64
	Observed                             time.Time
	Entries                              diskEntries
	Recoveries                           []recoveryStep `json:",omitempty"`
}

func (d *Durable) save() error {
	j := d.model
	s := snapshot{Recoveries: d.recoveries, Version: 1, Binding: j.binding, Initial: d.initial, Generation: j.generation, Fence: j.fence, Recovery: j.recovery, Observed: j.observed.UTC(), Entries: make(diskEntries, 0, len(j.byID))}
	for _, entry := range j.byID {
		r, k := &entry.request, entry.scope
		c := domain.OperationContext{TransactionID: r.id, IdempotencyKey: k.key, RequestDigest: r.digest, IntentDigest: &r.intent, PlanDigest: &r.plan,
			ExpectedGeneration: &r.generation, FencingEpoch: r.fence, RecoveryEpoch: r.recovery, TargetSnapshotDigest: &r.snapshot,
			RequestedAt: r.requested, NotAfter: r.notAfter, MaxExecutionMS: r.durationMS}
		record := entry.record
		record.Deadline = record.Deadline.UTC()
		s.Entries = append(s.Entries, diskEntry{k.peer, k.method, c, record, d.observations[r.id]})
	}
	slices.SortFunc(s.Entries, func(a, b diskEntry) int { return strings.Compare(a.Record.TransactionID, b.Record.TransactionID) })
	data, err := json.Marshal(s)
	if err == nil && len(data)+sha256.Size > maxSnapshotBytes {
		err = ErrLimit
	}
	if err == nil {
		sum := sha256.Sum256(data)
		err = d.replace(append(data, sum[:]...))
	}
	if err != nil {
		d.uncertain = true
	} else {
		d.checkpointTime = j.observed.UTC()
	}
	return err
}

func (d *Durable) replace(data []byte) error {
	fd := int(d.dir.Fd())
	n, err := syscall.Openat(fd, stagingName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(n), stagingName)
	err = f.Chmod(0600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = d.syncFile(f)
	}
	if err == nil {
		err = checkJournalFile(f, false)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := syscall.Renameat(fd, stagingName, fd, snapshotName); err != nil {
		return err
	}
	return d.syncDir(d.dir)
}

func (d *Durable) restore(data []byte, binding domain.UUID) error {
	if len(data) <= sha256.Size || len(data) > maxSnapshotBytes {
		return ErrCorrupt
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], data[len(body):]) {
		return ErrCorrupt
	}
	var s snapshot
	if err := json.Unmarshal(body, &s); err != nil {
		return ErrCorrupt
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, body) || s.Version != 1 || s.Binding != binding || s.Initial > s.Generation || s.Entries == nil {
		return ErrCorrupt
	}
	j, err := New(binding, s.Generation, s.Fence, s.Recovery)
	if err != nil {
		return ErrCorrupt
	}
	j.observed = s.Observed
	if len(s.Recoveries) > maxRecords {
		return ErrCorrupt
	}
	floors := map[domain.UInt64]recoveryStep{}
	ceilings := map[domain.UInt64]recoveryStep{}
	abandoned := map[domain.UUID]recoveryStep{}
	initialEpoch := s.Recovery
	if len(s.Recoveries) > 0 {
		initialEpoch = s.Recoveries[0].Previous
	}
	earliestIntentEpoch := initialEpoch
	epoch, g, fence := initialEpoch, s.Initial, domain.UInt64(1)
	for idx, step := range s.Recoveries {
		if step.AbandonedCreate != "" || step.CreateRecoveryDigest != "" {
			if !uuid.MatchString(step.AbandonedCreate) || !validObservationDigest(step.CreateRecoveryDigest) ||
				step.InitialSnapshot != "" || step.Suppress != (idx > 0 && s.Recoveries[idx-1].Suppress) ||
				abandoned[step.AbandonedCreate].AbandonedCreate != "" {
				return ErrCorrupt
			}
			abandoned[step.AbandonedCreate] = step
		}
		if step.InitialSnapshot != "" {
			earliestIntentEpoch = step.Next
			if s.Initial != 0 || step.Generation != 0 || !validObservationDigest(step.InitialSnapshot) {
				return ErrCorrupt
			}
			if !step.Suppress && (idx == 0 || !s.Recoveries[idx-1].Suppress || s.Recoveries[idx-1].InitialSnapshot != step.InitialSnapshot) {
				return ErrCorrupt
			}
		}
		if step.Suppress && idx > 0 {
			prior := s.Recoveries[idx-1]
			if prior.Suppress && prior.InitialSnapshot != "" && prior.InitialSnapshot != step.InitialSnapshot {
				return ErrCorrupt
			}
		}
		if step.Previous != epoch || step.Next == 0 || step.Next != epoch+1 || step.Generation < g || step.Generation > s.Generation || step.Fence < fence || step.Fence > s.Fence {
			return ErrCorrupt
		}
		floors[step.Next], ceilings[epoch] = step, step
		epoch, g, fence = step.Next, step.Generation, step.Fence
	}
	if epoch != s.Recovery {
		return ErrCorrupt
	}
	generationFence := make(map[domain.UInt64]domain.UInt64)
	generationRecovery := make(map[domain.UInt64]domain.UInt64)
	for _, item := range s.Entries {
		k, r, err := admission(item.Peer, item.Method, item.Context)
		rec := item.Record
		if err != nil || rec.TransactionID != r.id || j.byID[r.id] != nil || j.byKey[k] != nil || r.fence > s.Fence || r.recovery > s.Recovery ||
			r.generation < s.Initial || r.generation > s.Generation || s.Observed.IsZero() || len(r.requested) > maxTimestampBytes || len(r.notAfter) > maxTimestampBytes {
			return ErrCorrupt
		}
		floor, after := floors[r.recovery]
		ceiling, before := ceilings[r.recovery]
		if r.recovery < earliestIntentEpoch || after && (r.generation < floor.Generation || r.fence < floor.Fence) ||
			before && (r.generation > ceiling.Generation || r.fence > ceiling.Fence || rec.Generation > ceiling.Generation) {
			return ErrCorrupt
		}
		start, _ := time.Parse(time.RFC3339Nano, string(r.requested))
		end, _ := time.Parse(time.RFC3339Nano, string(r.notAfter))
		budget := time.Duration(r.durationMS) * time.Millisecond
		earliest := start.Add(min(end.Sub(start), budget))
		if s.Observed.Before(start) || rec.Deadline.Before(earliest) || rec.Deadline.After(end) || rec.Deadline.After(s.Observed.Add(budget)) {
			return ErrCorrupt
		}
		expected := r.generation
		resolution, wasAbandoned := abandoned[r.id]
		if wasAbandoned != (rec.State == Abandoned) {
			return ErrCorrupt
		}
		switch rec.State {
		case Pending:
			d.reconcile = true
		case Abandoned:
			if item.Observation == nil || rec.CreateDispatch != NotDispatched ||
				r.generation != resolution.Generation || r.fence > resolution.Fence || r.recovery > resolution.Previous {
				return ErrCorrupt
			}
			delete(abandoned, r.id)
		case Recorded:
			if item.Method == domain.MethodActivate || item.Method == domain.MethodRollback || item.Method == domain.MethodUnload {
				if expected == math.MaxUint64 || generationFence[expected+1] != 0 {
					return ErrCorrupt
				}
				expected++
				generationFence[expected] = r.fence
				generationRecovery[expected] = r.recovery
			}
		default:
			return ErrCorrupt
		}
		if rec.Generation != expected || rec.Generation > s.Generation {
			return ErrCorrupt
		}
		if rec.CreateDispatch != "" && (item.Method != domain.MethodActivate || item.Observation == nil ||
			(rec.CreateDispatch != PossiblyDispatched && (rec.CreateDispatch != NotDispatched || rec.State == Recorded || item.Observation.PolicyUID != ""))) {
			return ErrCorrupt
		}
		if w := item.Observation; w != nil {
			if w.Lease != nil && !w.Lease.valid() {
				return ErrCorrupt
			}
			if item.Method != domain.MethodActivate && item.Method != domain.MethodUnload ||
				w.PolicyUID != "" && !uuid.MatchString(w.PolicyUID) ||
				w.PolicyUID == "" && (item.Method == domain.MethodUnload || rec.State == Recorded) {
				return ErrCorrupt
			}
			d.observations[r.id] = w
			end = rec.Deadline.UTC()
		}
		e := &entry{k, r, rec, end}
		j.byID[r.id], j.byKey[k] = e, e
	}
	if len(abandoned) != 0 || domain.UInt64(len(generationFence)) != s.Generation-s.Initial {
		return ErrCorrupt
	}
	// Each request was admitted after its expected generation became current
	// and before any following generation committed. Fence epochs never regress.
	for _, e := range j.byID {
		g, fence := e.request.generation, e.request.fence
		if fence < generationFence[g] || e.request.recovery < generationRecovery[g] || (g < s.Generation && (fence > generationFence[g+1] || e.request.recovery > generationRecovery[g+1])) {
			return ErrCorrupt
		}
	}
	d.initial, d.model, d.recoveries = s.Initial, j, s.Recoveries
	d.checkpointTime = s.Observed
	return nil
}
