package kubeinventory

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"time"
)

var ErrListChanged = errors.New("original Kubernetes LIST unavailable or superseded")

// Bounds on the retained projection across all pages in one original LIST.
const MaxOriginalRows, MaxOriginalSlots = maxRows, maxListedSlots

// ListLineage identifies one original LIST, independently of other scopes.
// This is read-only diagnostic metadata, not an authenticated source seal.
type ListLineage struct {
	Generation                            uint64
	ResourceVersion, Namespace, Kind      string
	StartedAt, CompletedAt, WatchDeadline time.Time
	// TLSValidUntil is exclusive. A zero value means at least one LIST page
	// or the accepted WATCH lacked a verified TLS chain.
	TLSValidUntil time.Time
	ContentDigest [sha256.Size]byte
	sample        *[sha256.Size]byte
}

// OriginalRow and its declared slots are copied identity hints from one LIST.
type OriginalRow struct {
	Row
	Slots []OriginalSlot
}

type OriginalSlot struct{ Kind, Name, ContainerID string }

// CurrentOriginalList returns the retained LIST lineage without a row lookup.
// A zero lineage means that the original LIST is unavailable.
func (c *Collector) CurrentOriginalList() ListLineage {
	if c == nil {
		return ListLineage{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, list := c.originalListLocked()
	return list
}

// OriginalRows copies the complete bounded original projection. A caller
// cannot select individual rows or reuse another collector's lineage.
func (c *Collector) OriginalRows(list ListLineage) ([]OriginalRow, error) {
	if c == nil {
		return nil, ErrListChanged
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, current := c.originalListLocked()
	if p == nil || list != current {
		return nil, ErrListChanged
	}
	rows := make([]OriginalRow, 0, len(p.listedRows))
	for _, row := range p.listedRows {
		original := OriginalRow{Row: row}
		for _, s := range p.listedPodSlots[row.UID] {
			original.Slots = append(original.Slots, OriginalSlot{s.kind, s.name, s.reportedContainerID})
		}
		rows = append(rows, original)
	}
	return rows, nil
}

// OriginalPodSlot looks up a declared slot in the retained Pod LIST. A
// declared slot may have no reported ContainerID. No WATCH result can add a
// slot to this original sample or renew its timestamps.
func (c *Collector) OriginalPodSlot(podUID, slot string) (list ListLineage, nodeName, containerID string, found bool) {
	if c == nil || c.objectKind != "Pod" {
		return
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, list := c.originalListLocked()
	if p == nil {
		return list, "", "", false
	}
	for _, entry := range p.listedPodSlots[podUID] {
		if entry.name == slot {
			for _, row := range p.listedRows {
				if row.UID == podUID {
					if entry.reportedContainerID != "" && p.conflictingSlot(row, entry) {
						return list, "", "", false
					}
					return list, row.NodeName, entry.reportedContainerID, true
				}
			}
		}
	}
	return list, "", "", false
}

// Runtime IDs belong to one slot on a node. Do not select one of several
// contradictory LIST declarations just because a peer names that slot.
func (p *publication) conflictingSlot(selected Row, slot podSlot) bool {
	for _, row := range p.listedRows {
		if row.NodeName != selected.NodeName {
			continue
		}
		for _, other := range p.listedPodSlots[row.UID] {
			if other.reportedContainerID == slot.reportedContainerID &&
				(row.UID != selected.UID || other.name != slot.name) {
				return true
			}
		}
	}
	return false
}

// OriginalNode resolves a Pod's scheduling hint against the full Node LIST.
func (c *Collector) OriginalNode(name string) (ListLineage, Row, bool) {
	if c == nil || c.objectKind != "Node" {
		return ListLineage{}, Row{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, list := c.originalListLocked()
	if p == nil {
		return list, Row{}, false
	}
	row, ok := p.listedRows[name]
	return list, row, ok
}

// OriginalListStillAvailable compares lineage only within this collector.
func (c *Collector) OriginalListStillAvailable(list ListLineage) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, current := c.originalListLocked()
	return p != nil && list == current
}

// WithCurrentOriginalLists holds the Pod and Node views fixed while commit
// runs. The callback must be short, perform no I/O, and never reenter either
// collector. It must enforce the WATCH and TLS bounds at its own commit instant.
func WithCurrentOriginalLists(pods, nodes *Collector, pl, nl ListLineage, commit func() error) error {
	if pods == nil || nodes == nil || pods.objectKind != "Pod" || nodes.objectKind != "Node" || commit == nil {
		return ErrConfiguration
	}
	pods.mu.RLock()
	defer pods.mu.RUnlock()
	nodes.mu.RLock()
	defer nodes.mu.RUnlock()
	p, currentPods := pods.originalListLocked()
	n, currentNodes := nodes.originalListLocked()
	now := time.Now()
	if p == nil || n == nil || currentPods != pl || currentNodes != nl ||
		!now.Before(pl.TLSValidUntil) || !now.Before(nl.TLSValidUntil) {
		return ErrListChanged
	}
	return commit()
}

func (c *Collector) originalListLocked() (*publication, ListLineage) {
	p := c.published
	if p == nil || !p.live || p.watchChanged || p.listDigest == nil || p.completedAt.IsZero() || !time.Now().Before(p.deadline) {
		return nil, ListLineage{}
	}
	return p, ListLineage{Generation: p.generation, ResourceVersion: p.resourceVersion,
		Namespace: c.namespace, Kind: c.objectKind, StartedAt: p.startedAt, CompletedAt: p.completedAt, WatchDeadline: p.deadline,
		TLSValidUntil: p.tlsValidUntil, ContentDigest: *p.listDigest, sample: p.listDigest}
}

// Hash the retained identity projection, independent of LIST pagination,
// object order, and slot order. All records have fixed arity and each field
// carries a byte length. Source scope, resource version and time are carried
// separately in the lineage.
func (p *publication) originalDigest(kind string) *[sha256.Size]byte {
	h := sha256.New()
	write := func(fields ...string) {
		for _, field := range fields {
			var length [4]byte
			binary.BigEndian.PutUint32(length[:], uint32(len(field)))
			h.Write(length[:])
			h.Write([]byte(field))
		}
	}
	write("vetomesh-kubernetes-list-v1", kind)
	for _, name := range slices.Sorted(maps.Keys(p.listedRows)) {
		r := p.listedRows[name]
		write("row", r.Name, r.UID, r.Namespace, r.NodeName, r.BootID)
		if r.ObservationLabel != "" || r.HostnameLabel != "" {
			write("scope-labels", r.ObservationLabel, r.HostnameLabel)
		}
		if r.WorkerReservationLabel != "" {
			write("worker-reservation", r.WorkerReservationLabel)
		}
		if r.Deleting {
			write("deleting")
		}
		for _, s := range p.listedPodSlots[r.UID] {
			write("slot", s.kind, s.name, s.reportedContainerID)
		}
	}
	sum := [sha256.Size]byte(h.Sum(nil))
	return &sum
}
