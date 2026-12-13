// Package nodesource forwards one independently enrolled, read-only export.
package nodesource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

var (
	uuid        = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
	errEvidence = errors.New("enrolled policy and workload evidence unavailable")
	errOrigin   = errors.New("reserved event has no verified source-side origin")
)

// Config supplies enrollment independently of the tracepoint records.
type Config struct {
	ExportPath, CursorDir, SpoolDir string
	Enrollment                      tetragon.Enrollment
	PolicyUID, K3sSHA256            string
	RedactionProfile                string
	NotBefore                       time.Time
	Spool                           telemetry.SpoolConfig
	Destination                     telemetry.CollectorDestination
	MarkerCapture                   string                     `json:",omitempty"`
	ProjectedMarker                 *ProjectedMarkerEnrollment `json:",omitempty"`
}

func (c Config) validate() error {
	if c.NotBefore.IsZero() || c.NotBefore.After(time.Now()) || c.Spool.Stream.BootID != c.Enrollment.BootID ||
		c.Spool.Stream.NodeUID != c.Enrollment.NodeUID || c.Spool.Boundary != telemetry.FinalDestinationCommit ||
		c.Spool.DestinationID != c.Destination.ID || c.Spool.Stream != c.Destination.Stream || c.Spool.Boundary != c.Destination.Boundary {
		return errors.New("invalid or inconsistent node export enrollment")
	}
	paths := []string{c.ExportPath, c.CursorDir, c.SpoolDir}
	switch c.RedactionProfile {
	case RedactionProfile:
		if c.Enrollment.Validate() != nil || !uuid.MatchString(c.PolicyUID) || c.MarkerCapture != "" || c.ProjectedMarker != nil {
			return errEvidence
		}
	case MarkerRedactionProfile, ProjectedMarkerRedactionProfile:
		e := c.Enrollment
		if c.PolicyUID != "" || !uuid.MatchString(e.NodeUID) || !uuid.MatchString(e.BootID) ||
			!uuid.MatchString(e.PodUID) || !containerID.MatchString(e.ContainerID) || c.MarkerCapture == c.ExportPath {
			return errMarker
		}
		if c.RedactionProfile == ProjectedMarkerRedactionProfile {
			if c.K3sSHA256 != "" || !c.ProjectedMarker.valid() {
				return errEvidence
			}
		} else if c.ProjectedMarker != nil {
			return errEvidence
		}
		paths = append(paths, c.MarkerCapture)
	default:
		return errInput
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return errInput
		}
	}
	if c.CursorDir == c.SpoolDir {
		return errCursor
	}
	return nil
}

func (c Config) fingerprint() [32]byte {
	// Collector certificate rotation can update credential paths without
	// reassigning the source or its named HTTPS destination.
	c.Destination.CAFile, c.Destination.CertFile, c.Destination.KeyFile = "", "", ""
	raw, _ := json.Marshal(c)
	return sha256.Sum256(raw)
}

// InstalledEvidence joins independently sampled live CRI workload and kernel
// boot identities with any active policy required by the source profile.
func InstalledEvidence(c Config) (Evidence, error) {
	if c.RedactionProfile == ProjectedMarkerRedactionProfile {
		if err := c.validate(); err != nil {
			return Evidence{}, errors.Join(errEvidence, err)
		}
		p, e := c.ProjectedMarker, c.Enrollment
		enrollment := observation.ProjectedCRIEnrollment{
			Socket: p.CRISocket, PeerUID: *p.CRIPeerUID, RuntimeVersion: p.RuntimeVersion, BootID: e.BootID,
			Namespace: p.Namespace, Pod: p.Pod, PodUID: e.PodUID, Slot: p.Slot, ContainerID: e.ContainerID,
		}
		return Evidence{VerifyCurrent: func(ctx context.Context) error {
			return observation.VerifyProjectedMarkerCRI(ctx, enrollment)
		}}, nil
	}
	if c.RedactionProfile == MarkerRedactionProfile {
		return Evidence{VerifyCurrent: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			e := c.Enrollment
			return observation.VerifyVM34CRI(ctx, c.K3sSHA256, e.BootID, e.PodUID, e.ContainerID)
		}}, nil
	}
	probe, err := tetragon.NewObservation(c.Enrollment)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{VerifyCurrent: func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := observation.VerifyVM37CRI(ctx, c.K3sSHA256, c.Enrollment.BootID, c.Enrollment.PodUID, c.Enrollment.ContainerID); err != nil {
			return fmt.Errorf("%w: %w", errEvidence, err)
		}
		uid, err := probe.Inspect(ctx)
		if err != nil || uid != c.PolicyUID {
			return errors.Join(errEvidence, err)
		}
		return nil
	}}, nil
}

type Source struct {
	openInput   func(string) (*os.File, error)
	gapClock    func() time.Time
	appendClock func() time.Time
	cfg         Config
	proof       Evidence
	dir         *os.File
	spool       *telemetry.Spool
	state       cursorState
	fenced      bool
}

// Initialize starts at the export EOF first sampled on a fresh spool.
// The administrator provisions both private directories before calling it.
func Initialize(c Config) error {
	s, err := open(c)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.initialize()
}

func (s *Source) initialize() error {
	names, err := s.dir.Readdirnames(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) > 1 || len(names) == 1 && names[0] != cursorStage {
		return errCursor
	}
	stats, err := s.spool.Stats()
	if err != nil || stats.Tail != 0 {
		return errors.Join(errCursor, err)
	}
	f, err := s.openInput(s.cfg.ExportPath)
	if err != nil {
		return err
	}
	defer f.Close()
	id, size, err := exportIdentity(f)
	if err != nil {
		return err
	}
	if len(names) == 1 {
		return s.resumeInitialization(f, id, size)
	}
	start, err := s.initialPosition(f, size)
	if err != nil {
		return err
	}
	return s.save(cursorState{Enrollment: s.cfg.fingerprint(), File: id, Position: start})
}

func (s *Source) initialPosition(f *os.File, size int64) (position, error) {
	if size > 0 {
		var end [1]byte
		if _, err := f.ReadAt(end[:], size-1); err != nil || end[0] != '\n' {
			return position{}, errors.New("enrolled export must end at a complete record at initialization")
		}
	}
	a, err := s.anchor(f, size)
	return position{size, a}, err
}

func (s *Source) resumeInitialization(export *os.File, id fileID, size int64) error {
	stage, err := openCursorFile(s.dir, cursorStage)
	if err != nil {
		return errors.Join(errCursor, err)
	}
	defer stage.Close()
	state, err := readCursor(stage, s.cfg.fingerprint())
	if err != nil || state.WAL != 0 || state.Pending != nil || state.Statistics != (Statistics{}) ||
		state.Discarding || state.Truncated || state.ExportMissing || state.Gaps != nil ||
		state.File != id || state.Position.Offset > size {
		return errors.Join(errCursor, err)
	}
	start, err := s.initialPosition(export, state.Position.Offset)
	if err != nil || start != state.Position {
		return errors.Join(errCursor, err)
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	return publishCursor(s.dir)
}

// Open takes exclusive ownership of the cursor and the existing node spool.
func Open(c Config, proof Evidence) (*Source, error) {
	if c.RedactionProfile == ProjectedMarkerRedactionProfile && os.Geteuid() == 0 {
		return nil, errors.New("projected marker admission requires a nonroot source UID")
	}
	if proof.VerifyCurrent == nil {
		return nil, errEvidence
	}
	s, err := OpenDrain(c)
	if err != nil {
		return nil, err
	}
	s.proof = proof
	return s, nil
}

// OpenDrain checks the original cursor and spool enrollment without acquiring
// live source evidence. It leaves source admission disabled.
func OpenDrain(c Config) (*Source, error) {
	s, err := open(c)
	if err != nil {
		return nil, err
	}
	if s.state, err = loadCursor(s.dir, s.cfg.fingerprint()); err == nil {
		err = s.checkSpoolTail()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func open(c Config) (*Source, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.ProjectedMarker != nil {
		projection := *c.ProjectedMarker
		peerUID := *projection.CRIPeerUID
		projection.CRIPeerUID = &peerUID
		c.ProjectedMarker = &projection
	}
	dir, err := lockCursor(c.CursorDir)
	if err != nil {
		return nil, err
	}
	spoolDir, err := openTrusted(c.SpoolDir, true)
	if err != nil {
		dir.Close()
		return nil, err
	}
	defer spoolDir.Close()
	s, err := telemetry.OpenSpool(c.SpoolDir, c.Spool)
	if err != nil {
		dir.Close()
		return nil, err
	}
	openInput := func(path string) (*os.File, error) { return openTrusted(path, false) }
	if c.RedactionProfile == ProjectedMarkerRedactionProfile {
		openInput = openProjectedInput
	}
	return &Source{cfg: c, dir: dir, spool: s, openInput: openInput, gapClock: time.Now}, nil
}

func (s *Source) Close() error {
	return errors.Join(s.spool.Close(), s.dir.Close())
}

type Status struct {
	Offset            int64
	ConfirmedPosition telemetry.WALPosition
	Pending           bool
	Truncated         bool
	ExportMissing     bool
	Statistics        Statistics
	Spool             telemetry.SpoolStats
	Stream            telemetry.Stream
	Gaps              GapHistory
}

func (s *Source) Status() (Status, error) {
	stats, err := s.spool.Stats()
	return Status{
		Offset: s.state.Position.Offset, ConfirmedPosition: s.state.WAL, Pending: s.state.Pending != nil,
		Truncated: s.state.Truncated, ExportMissing: s.state.ExportMissing, Statistics: s.state.Statistics, Spool: stats,
		Stream: s.cfg.Spool.Stream, Gaps: s.state.Gaps.status(),
	}, err
}

type Result struct {
	Progress bool
	Position telemetry.WALPosition
	// Nil for replay, unmeasured appends and inconclusive timing.
	AppendEvidence *AppendEvidence
}

func (s *Source) save(state cursorState) error {
	if err := saveCursor(s.dir, state); err != nil {
		// The durable rename may have completed. Reopen to resolve it.
		s.fenced = true
		return err
	}
	s.state = state
	return nil
}

// Step handles at most one bounded record or one source discontinuity.
func (s *Source) Step(ctx context.Context) (Result, error) {
	if s.proof.VerifyCurrent == nil {
		return Result{}, errEvidence
	}
	if s.fenced {
		return Result{}, errCursor
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if s.state.Pending != nil {
		return s.settle(ctx, false)
	}
	f, err := s.openInput(s.cfg.ExportPath)
	if errors.Is(err, os.ErrNotExist) {
		state := s.state
		if state.ExportMissing {
			return Result{}, nil
		}
		state.ExportMissing = true
		state.Statistics.MissingExports++
		g := state.editGaps()
		if err := g.add(SourceGap{Reason: GapMissingExport, Opened: state.gapPoint(g.stamp(s.gapClock()))}); err != nil {
			return Result{}, err
		}
		return advance(s, state)
	}
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	state := s.state
	id, size, err := exportIdentity(f)
	if err != nil {
		return Result{}, err
	}
	if id != state.File {
		if !id.birth().After(state.File.birth()) {
			return Result{}, fmt.Errorf("%w: replacement export is not newer", errInput)
		}
		return s.rotate(state, id)
	}
	if state.Truncated {
		if state.ExportMissing {
			return s.restoreExport(state)
		}
		return Result{}, nil
	}
	if size < state.Position.Offset {
		return s.truncate(state)
	}
	current, err := s.anchor(f, state.Position.Offset)
	if errors.Is(err, io.EOF) || current != state.Position.Anchor && err == nil {
		return s.truncate(state)
	}
	if err != nil {
		return Result{}, err
	}
	if state.ExportMissing {
		return s.restoreExport(state)
	}
	return s.read(ctx, f, state)
}

func (s *Source) truncate(state cursorState) (Result, error) {
	g := state.editGaps()
	at := state.gapPoint(g.stamp(s.gapClock()))
	g.close(GapMissingExport, at, GapExportPresent)
	if err := g.add(SourceGap{Reason: GapTruncation, Opened: at}); err != nil {
		return Result{}, err
	}
	g.trim()
	state.Statistics.Truncations++
	state.Truncated, state.ExportMissing = true, false
	return advance(s, state)
}

func (s *Source) restoreExport(state cursorState) (Result, error) {
	g := state.editGaps()
	g.close(GapMissingExport, state.gapPoint(g.stamp(s.gapClock())), GapExportPresent)
	g.trim()
	state.ExportMissing = false
	return advance(s, state)
}

func (s *Source) rotate(state cursorState, id fileID) (Result, error) {
	g := state.editGaps()
	from := state.gapPoint(g.stamp(s.gapClock()))
	state.File, state.Position = id, position{Anchor: sha256.Sum256(nil)}
	to := state.gapPoint(from.ObservedAt)
	g.close(GapMissingExport, to, GapReplacement)
	g.close(GapTruncation, to, GapReplacement)
	g.close(GapOversizedRecord, to, GapReplacement)
	if err := g.add(SourceGap{Reason: GapRotation, Opened: from, Closed: to, EndReason: GapReplacement}); err != nil {
		return Result{}, err
	}
	g.trim()
	state.Statistics.Rotations++
	state.Discarding, state.Truncated, state.ExportMissing = false, false, false
	return advance(s, state)
}

func advance(s *Source, state cursorState) (Result, error) {
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return Result{Progress: true}, nil
}

func (s *Source) read(ctx context.Context, f *os.File, state cursorState) (Result, error) {
	var buf [maxLine + 1]byte
	n, err := f.ReadAt(buf[:], state.Position.Offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return Result{}, err
	}
	if n == 0 {
		return Result{}, nil
	}
	end := bytes.IndexByte(buf[:n], '\n')
	if end < 0 && n < len(buf) && !state.Discarding {
		return Result{}, nil
	}
	length := n
	if end >= 0 {
		length = end + 1
	}
	next := position{Offset: state.Position.Offset + int64(length)}
	if next.Anchor, err = s.anchor(f, next.Offset); err != nil {
		return Result{}, err
	}
	if state.Discarding || end < 0 {
		return s.discardOversize(state, next, end >= 0)
	}
	raw := buf[:end]
	if s.cfg.RedactionProfile == MarkerRedactionProfile || s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile {
		return s.readMarker(ctx, state, next, raw)
	}
	observed, match := nameMatch(raw, s.cfg, time.Now())
	if !match {
		return s.exclude(state, next)
	}
	provenance := origin(state.File, state.Position.Offset, next.Offset, raw)
	var witness PolicyWitness
	if s.proof.ProveOrigin != nil {
		witness, err = s.proof.ProveOrigin(ctx, provenance)
		if err != nil {
			return Result{}, err
		}
	}
	if !witness.matches(s.cfg, provenance, observed, time.Now()) {
		state.Statistics.UnprovenPolicy++
		state.Position = next
		return advance(s, state)
	}
	return s.reserve(ctx, state, &intent{Next: next, Native: raw, Witness: &witness})
}

func (s *Source) discardOversize(state cursorState, next position, delimiter bool) (Result, error) {
	g := state.editGaps()
	if !state.Discarding {
		start := state.gapPoint(g.stamp(s.gapClock()))
		if err := g.add(SourceGap{Reason: GapOversizedRecord, Opened: start, DiscardedThrough: next.Offset}); err != nil {
			return Result{}, err
		}
		state.Statistics.Oversized++
	} else if gap := g.active(GapOversizedRecord); gap != nil && gap.Opened != (GapObservation{}) {
		gap.DiscardedThrough = next.Offset
	}
	state.Discarding, state.Position = !delimiter, next
	if delimiter {
		g.close(GapOversizedRecord, state.gapPoint(g.stamp(s.gapClock())), GapDelimiter)
		g.trim()
	}
	return advance(s, state)
}

func (s *Source) exclude(state cursorState, next position) (Result, error) {
	state.Statistics.Excluded++
	state.Position = next
	return advance(s, state)
}

func (s *Source) reserve(ctx context.Context, state cursorState, pending *intent) (Result, error) {
	if err := s.proof.VerifyCurrent(ctx); err != nil {
		return Result{}, errors.Join(errEvidence, err)
	}
	if s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile {
		if err := s.provePendingProjection(state, pending); err != nil {
			return Result{}, err
		}
	}
	state.Pending = pending
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return s.settle(ctx, true)
}

func (s *Source) settle(ctx context.Context, checked bool) (Result, error) {
	state := s.state
	pending := state.Pending
	pos := state.WAL + 1
	e, err := s.pendingEnvelope()
	if err != nil {
		return Result{}, err
	}
	stats, err := s.spool.Stats()
	if err != nil {
		return Result{}, err
	}
	var before, after time.Time
	switch stats.Tail {
	case pos:
		if err := s.matchReservedTail(pos, e); err != nil {
			return Result{}, err
		}
	case state.WAL:
		projected := s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile
		if !projected && !s.pendingProven(state, pending) {
			return Result{}, errOrigin
		}
		if projected || !checked {
			if err := s.proof.VerifyCurrent(ctx); err != nil {
				return Result{}, errors.Join(errEvidence, err)
			}
		}
		if projected {
			if err := s.provePendingProjection(state, pending); err != nil {
				return Result{}, err
			}
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if s.appendClock != nil {
			before = s.appendClock()
		}
		written, err := s.spool.Append(e)
		if err != nil {
			return Result{}, err
		}
		if s.appendClock != nil {
			after = s.appendClock()
		}
		if written != pos {
			return Result{}, errCursor
		}
	default:
		return Result{}, errCursor
	}
	state.Position, state.WAL, state.Pending = pending.Next, pos, nil
	if err := s.save(state); err != nil {
		return Result{}, err
	}
	return Result{Progress: true, Position: pos, AppendEvidence: measureAppend(e, before, after)}, nil
}

func (s *Source) checkSpoolTail() error {
	if p := s.state.Pending; p != nil {
		projected := s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile
		if projected != (p.SourceBytes != 0) || projected != (p.SourceDigests != nil) ||
			projected && (p.Marker != nil || p.Witness != nil ||
				!sourceSHA256.MatchString(p.SourceDigests.Record) || !sourceSHA256.MatchString(p.SourceDigests.Capture)) {
			return errCursor
		}
	}
	stats, err := s.spool.Stats()
	if err != nil {
		return err
	}
	if stats.Retired > s.state.WAL {
		return errCursor
	}
	if stats.Tail == s.state.WAL {
		return nil
	}
	if stats.Tail == 0 || stats.Tail-1 != s.state.WAL {
		return errCursor
	}
	e, err := s.pendingEnvelope()
	if err != nil {
		return errors.Join(errCursor, err)
	}
	return s.matchReservedTail(stats.Tail, e)
}

func (s *Source) pendingEnvelope() (telemetry.Envelope, error) {
	pos := s.state.WAL + 1
	if pos == 0 || s.state.Pending == nil {
		return telemetry.Envelope{}, errCursor
	}
	return telemetry.BuildEnvelope(telemetry.Observation{
		Stream: s.cfg.Spool.Stream, Sequence: uint64(pos), Fact: telemetry.Matched, Native: s.state.Pending.Native,
	})
}

func (s *Source) matchReservedTail(pos telemetry.WALPosition, want telemetry.Envelope) error {
	stored, err := s.spool.Replay(pos)
	if err != nil || stored.ID() != want.ID() || stored.Digest() != want.Digest() {
		return errors.Join(errCursor, err)
	}
	return nil
}

func (s *Source) pendingProven(state cursorState, pending *intent) bool {
	now := time.Now()
	ref := origin(state.File, state.Position.Offset, pending.Next.Offset, pending.Native)
	if s.cfg.RedactionProfile == MarkerRedactionProfile {
		event, match := markerMatch(pending.Native, s.cfg, now)
		return match && pending.Marker != nil && pending.Witness == nil && pending.Marker.matches(s.cfg, ref, event, now)
	}
	observed, match := nameMatch(pending.Native, s.cfg, now)
	return match && pending.Witness != nil && pending.Marker == nil && pending.Witness.matches(s.cfg, ref, observed, now)
}
