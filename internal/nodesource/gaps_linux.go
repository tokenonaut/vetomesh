package nodesource

import (
	"math"
	"slices"
	"time"
)

const retainedClosedGaps = 8

type GapReason string

const (
	GapMissingExport   GapReason = "MISSING_EXPORT"
	GapRotation        GapReason = "ROTATION"
	GapTruncation      GapReason = "TRUNCATION"
	GapOversizedRecord GapReason = "OVERSIZED_RECORD"
)

type GapEndReason string

const (
	GapExportPresent GapEndReason = "EXPORT_PRESENT"
	GapReplacement   GapEndReason = "REPLACEMENT"
	GapDelimiter     GapEndReason = "DELIMITER"
)

// GapObservation locates an observation at an exact source cursor boundary.
// ObservedAt is absent if the wall clock sample could not be ordered.
type GapObservation struct {
	File       fileID
	Offset     int64
	ObservedAt time.Time `json:",omitzero"`
}

// SourceGap describes reader observations. Only oversized framing has a
// measured discard. Its half-open byte range is [Opened.Offset, DiscardedThrough).
type SourceGap struct {
	Epoch            uint64
	Reason           GapReason
	Opened           GapObservation `json:",omitzero"`
	Closed           GapObservation `json:",omitzero"`
	EndReason        GapEndReason   `json:",omitempty"`
	DiscardedThrough int64          `json:",omitempty"`
}

// GapHistory orders retained intervals by their epoch within the enrolled
// stream. Evicted counts closed intervals omitted from the bounded history.
type GapHistory struct {
	LastEpoch uint64
	Evicted   uint64
	Entries   []SourceGap
}

type gapState struct {
	GapHistory
	LatestUTC time.Time `json:",omitzero"`
}

func (g *gapState) status() GapHistory {
	h := GapHistory{}
	if g != nil {
		h = g.GapHistory
	}
	h.Entries = append([]SourceGap{}, h.Entries...)
	return h
}

func (s *cursorState) editGaps() *gapState {
	g := &gapState{}
	if s.Gaps != nil {
		*g = *s.Gaps
		g.Entries = slices.Clone(g.Entries)
	}
	s.Gaps = g
	return g
}

func (s cursorState) gapPoint(at time.Time) GapObservation {
	return GapObservation{s.File, s.Position.Offset, at}
}

func (g *gapState) stamp(now time.Time) time.Time {
	now = now.UTC()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.Before(g.LatestUTC) {
		return time.Time{}
	}
	g.LatestUTC = now
	return now
}

func (g *gapState) add(e SourceGap) error {
	if g.LastEpoch == math.MaxUint64 {
		return errCursor
	}
	g.LastEpoch++
	e.Epoch = g.LastEpoch
	g.Entries = append(g.Entries, e)
	return nil
}

func (g *gapState) active(reason GapReason) *SourceGap {
	for i := range g.Entries {
		gap := &g.Entries[i]
		if gap.Reason == reason && gap.EndReason == "" {
			return gap
		}
	}
	return nil
}

func (g *gapState) close(reason GapReason, at GapObservation, why GapEndReason) {
	if gap := g.active(reason); gap != nil {
		gap.Closed, gap.EndReason = at, why
	}
}

func (g *gapState) trim() {
	closed := 0
	for _, entry := range g.Entries {
		if entry.EndReason != "" {
			closed++
		}
	}
	if closed <= retainedClosedGaps {
		return
	}
	g.Entries = slices.DeleteFunc(g.Entries, func(entry SourceGap) bool {
		if closed <= retainedClosedGaps || entry.EndReason == "" {
			return false
		}
		closed--
		g.Evicted++
		return true
	})
}

// Old cursors retain their active flags but cannot establish older start times
// or byte ranges. These IDs order migration entries for display only.
func (s *cursorState) legacyGaps() {
	var entries []SourceGap
	for _, flag := range []struct {
		active bool
		reason GapReason
	}{
		{s.ExportMissing, GapMissingExport},
		{s.Truncated, GapTruncation},
		{s.Discarding, GapOversizedRecord},
	} {
		if flag.active {
			entries = append(entries, SourceGap{Epoch: uint64(len(entries) + 1), Reason: flag.reason})
		}
	}
	if len(entries) != 0 {
		s.Gaps = &gapState{GapHistory: GapHistory{LastEpoch: uint64(len(entries)), Entries: entries}}
	}
}

func (o GapObservation) valid() bool {
	return o.File.Inode != 0 && o.File.BirthSecond > 0 && o.File.BirthNano < 1e9 && o.Offset >= 0 &&
		(o.ObservedAt.IsZero() || o.ObservedAt.Location() == time.UTC)
}

func (e SourceGap) valid() bool {
	known := e.Opened != (GapObservation{})
	if known && !e.Opened.valid() || e.Reason != GapOversizedRecord && e.DiscardedThrough != 0 ||
		e.Reason == GapOversizedRecord && e.DiscardedThrough != 0 && (!known || e.DiscardedThrough < e.Opened.Offset ||
			e.DiscardedThrough-e.Opened.Offset < maxLine+1) {
		return false
	}
	if e.Reason == GapOversizedRecord && known && e.DiscardedThrough == 0 {
		return false
	}
	if e.EndReason == "" {
		return e.Reason != GapRotation && e.Closed == (GapObservation{})
	}
	if !e.Closed.valid() || !e.Closed.ObservedAt.IsZero() && e.Closed.ObservedAt.Before(e.Opened.ObservedAt) {
		return false
	}
	switch e.EndReason {
	case GapExportPresent:
		return e.Reason == GapMissingExport && (!known ||
			e.Closed.File == e.Opened.File && e.Closed.Offset == e.Opened.Offset)
	case GapReplacement:
		return e.Closed.Offset == 0 && (!known || e.Closed.File.birth().After(e.Opened.File.birth())) &&
			(e.Reason != GapRotation || known && e.Closed.ObservedAt == e.Opened.ObservedAt)
	case GapDelimiter:
		return e.Reason == GapOversizedRecord && e.Closed.Offset > 0 && (!known ||
			e.Closed.File == e.Opened.File && e.Closed.Offset == e.DiscardedThrough &&
				e.Closed.Offset-e.Opened.Offset > maxLine+1)
	default:
		return false
	}
}

func (g *gapState) valid(s cursorState) bool {
	if g == nil {
		return true
	}
	if len(g.Entries) == 0 || len(g.Entries) > retainedClosedGaps+3 || g.Evicted > g.LastEpoch ||
		g.LastEpoch-g.Evicted != uint64(len(g.Entries)) || !g.LatestUTC.IsZero() && g.LatestUTC.Location() != time.UTC {
		return false
	}
	totals := map[GapReason]uint64{
		GapMissingExport: s.Statistics.MissingExports, GapTruncation: s.Statistics.Truncations,
		GapOversizedRecord: s.Statistics.Oversized, GapRotation: s.Statistics.Rotations,
	}
	active := map[GapReason]bool{
		GapMissingExport: s.ExportMissing, GapTruncation: s.Truncated, GapOversizedRecord: s.Discarding,
	}
	seenLegacy := make(map[GapReason]bool)
	var previous uint64
	var latest, previousOpening time.Time
	closed := 0
	for _, e := range g.Entries {
		if e.Epoch <= previous || e.Epoch > g.LastEpoch || totals[e.Reason] == 0 || !e.valid() {
			return false
		}
		previous = e.Epoch
		totals[e.Reason]--
		known := e.Opened != (GapObservation{})
		if !known {
			if e.Epoch > 3 || seenLegacy[e.Reason] {
				return false
			}
			seenLegacy[e.Reason] = true
		}
		if at := e.Opened.ObservedAt; !at.IsZero() {
			if at.Before(previousOpening) {
				return false
			}
			previousOpening = at
		}
		for _, at := range []time.Time{e.Opened.ObservedAt, e.Closed.ObservedAt} {
			if at.After(latest) {
				latest = at
			}
		}
		if e.EndReason != "" {
			closed++
			continue
		}
		if !active[e.Reason] {
			return false
		}
		active[e.Reason] = false
		offset := e.Opened.Offset
		if e.Reason == GapOversizedRecord {
			offset = e.DiscardedThrough
		}
		if known && (e.Opened.File != s.File || offset != s.Position.Offset) {
			return false
		}
	}
	omitted := g.Evicted
	for _, remaining := range totals {
		omitted -= min(omitted, remaining)
	}
	return omitted == 0 && closed <= retainedClosedGaps && !active[GapMissingExport] && !active[GapTruncation] &&
		!active[GapOversizedRecord] && !latest.After(g.LatestUTC) && (g.Evicted != 0 || latest.Equal(g.LatestUTC))
}
