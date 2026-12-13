package telemetry

import "iter"

// SequenceWindow describes skipped source positions in one enrolled stream.
// RetiredGaps is the part of SequenceGaps whose endpoints were pruned.
type SequenceWindow struct {
	RetiredSequence, TailSequence uint64
	SequenceGaps, RetiredGaps     uint64
	sequences                     []uint64
}

// SequenceWindow takes a detached snapshot without reading native payloads.
func (s *Spool) SequenceWindow() (SequenceWindow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return SequenceWindow{}, err
	}
	m := s.state
	if !m.valid(m.Config) || m.Tail-m.Retired != WALPosition(len(s.index)) {
		return SequenceWindow{}, ErrWALCorrupt
	}
	sequences := make([]uint64, len(s.index))
	for seq, pos := range s.index {
		if pos <= m.Retired || pos > m.Tail {
			return SequenceWindow{}, ErrWALCorrupt
		}
		sequences[pos-m.Retired-1] = seq
	}
	// Only skips between recorded positions count. A missing or duplicate
	// index position leaves a zero in this strictly increasing sequence.
	prev, hidden := m.RetiredSequence, m.SequenceGaps
	for _, seq := range sequences {
		if seq <= prev {
			return SequenceWindow{}, ErrWALCorrupt
		}
		if prev != 0 {
			skipped := seq - prev - 1
			if skipped > hidden {
				return SequenceWindow{}, ErrWALCorrupt
			}
			hidden -= skipped
		}
		prev = seq
	}
	if prev != m.TailSequence || (m.Retired < 2 && hidden != 0) ||
		hidden > m.RetiredSequence || uint64(m.Retired) > m.RetiredSequence-hidden {
		return SequenceWindow{}, ErrWALCorrupt
	}
	return SequenceWindow{
		RetiredSequence: m.RetiredSequence, TailSequence: m.TailSequence,
		SequenceGaps: m.SequenceGaps, RetiredGaps: hidden, sequences: sequences,
	}, nil
}

// Gaps yields inclusive ranges between known source positions. A skipped
// number alone does not establish that the producer lost an event.
func (w SequenceWindow) Gaps() iter.Seq2[uint64, uint64] {
	return func(yield func(uint64, uint64) bool) {
		prev := w.RetiredSequence
		for _, seq := range w.sequences {
			if prev != 0 && seq-prev > 1 && !yield(prev+1, seq-1) {
				return
			}
			prev = seq
		}
	}
}
