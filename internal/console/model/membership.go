package model

import (
	"slices"
	"time"
)

// Membership records changes between published rosters. An open interval
// represents the last complete report, not evidence of continuous presence.
type Membership struct {
	SystemID       string     `json:"systemId"`
	EntityID       string     `json:"entityId"`
	HostID         string     `json:"hostId"`
	BootID         string     `json:"bootId"`
	From           time.Time  `json:"from"`
	FromSnapshotID string     `json:"fromSnapshotId"`
	To             *time.Time `json:"to"`
	ToSnapshotID   string     `json:"toSnapshotId"`
}

type memberKey struct{ system, entity, host, boot string }

// MembershipIndex tracks intervals across complete snapshots in source order.
type MembershipIndex struct {
	rows []Membership
	open map[memberKey]int
}

// Intervals consumes validated snapshots in source revision order.
func Intervals(snapshots []Snapshot) []Membership {
	var idx MembershipIndex
	for _, s := range snapshots {
		idx.Add(s)
	}
	return idx.rows
}

// Add leaves open intervals unchanged while a source is incomplete.
func (m *MembershipIndex) Add(s Snapshot) {
	if s.Completeness != "COMPLETE" {
		return
	}
	out, previous := m.rows, m.open
	boots := make(map[string]string, len(s.Hosts))
	for _, h := range s.Hosts {
		boots[h.ID] = h.BootID
	}
	hosts := make(map[string]string, len(s.Entities))
	for _, e := range s.Entities {
		hosts[e.ID] = e.HostID
	}
	current := map[memberKey]int{}
	for _, sys := range s.Systems {
		for _, id := range sys.EntityIDs {
			host := hosts[id]
			k := memberKey{sys.ID, id, host, boots[host]}
			idx, ok := previous[k]
			if !ok {
				idx = len(out)
				out = append(out, Membership{SystemID: sys.ID, EntityID: id, HostID: host, BootID: k.boot, From: s.AsOf, FromSnapshotID: s.SnapshotID})
			}
			current[k] = idx
		}
	}
	for k, i := range previous {
		if _, ok := current[k]; !ok {
			end := s.AsOf
			out[i].To = &end
			out[i].ToSnapshotID = s.SnapshotID
		}
	}
	m.rows, m.open = out, current
}

// Intervals returns a copy detached from subsequent updates.
func (m *MembershipIndex) Intervals() []Membership {
	out := slices.Clone(m.rows)
	for i, v := range out {
		if v.To != nil {
			end := *v.To
			out[i].To = &end
		}
	}
	return out
}
