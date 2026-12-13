package telemetry

import (
	"errors"
	"sync"
)

var (
	ErrQueueFull     = errors.New("volatile queue is full")
	ErrInvalidLimits = errors.New("invalid volatile queue limits")
)

const BufferOverflow = "BUFFER_OVERFLOW"

type Gap struct {
	Stream   Stream
	Sequence uint64
	Reason   string
}

// Queue is a bounded, volatile FIFO. A successful Push is not a durable
// acknowledgement. A rejected event stays the caller's responsibility.
// Do not use the queue in a synchronous kernel admission path.
type Queue struct {
	mu                       sync.Mutex
	slots                    []Envelope
	head, n, bytes, maxBytes int
}

func NewQueue(maxEvents, maxBytes int) (*Queue, error) {
	if maxEvents <= 0 || maxEvents > 1<<16 || maxBytes <= 0 || maxBytes > 1<<30 {
		return nil, ErrInvalidLimits
	}
	return &Queue{slots: make([]Envelope, maxEvents), maxBytes: maxBytes}, nil
}

// Push never evicts an admitted event, waits for space, or calls persistence.
// It returns the exact dropped position when the caller's event does not fit.
func (q *Queue) Push(e Envelope) (*Gap, error) {
	if e.id == "" {
		return nil, ErrInvalidObservation
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	size := len(e.source.Native)
	if q.n == len(q.slots) || size > q.maxBytes-q.bytes {
		return &Gap{Stream: e.source.Stream, Sequence: e.source.Sequence, Reason: BufferOverflow}, ErrQueueFull
	}
	q.slots[(q.head+q.n)%len(q.slots)] = e
	q.n++
	q.bytes += size
	return nil, nil
}

func (q *Queue) Pop() (Envelope, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == 0 {
		return Envelope{}, false
	}
	e := q.slots[q.head]
	q.slots[q.head] = Envelope{}
	q.head = (q.head + 1) % len(q.slots)
	q.n--
	q.bytes -= len(e.source.Native)
	return e, true
}
