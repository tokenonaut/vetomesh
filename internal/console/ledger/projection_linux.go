package ledger

import (
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// projection indexes continuity across verified reports. Snapshot bodies remain
// in the archive and are read only for selection or a late event's origin.
type projection struct {
	summaries      []model.Summary
	byID           map[string]int
	latestComplete string
	events         eventIndex
	membership     model.MembershipIndex
	recovery       recoveryIndex
	gaps           []bool
	policies       map[[2]string][]policyChange
}

type policyChange struct {
	revision int64
	policy   model.Policy
}

// history is a read-only view for the duration of a locked transaction.
func (p *projection) history() []model.Summary { return p.summaries }

func (p *projection) head() (revision, complete int64) {
	if n := len(p.summaries); n > 0 {
		revision = p.summaries[n-1].Revision
	}
	if p.latestComplete != "" {
		complete = p.summaries[p.byID[p.latestComplete]].Revision
	}
	return
}

func (p *projection) load(id string, lookup func(string) (model.Snapshot, error)) (model.Snapshot, error) {
	i, ok := p.byID[id]
	if !ok {
		return model.Snapshot{}, errors.New("unknown snapshot ID")
	}
	x, err := lookup(id)
	if err != nil {
		return model.Snapshot{}, err
	}
	sum, err := snapshotDigest(x)
	if err != nil || sum != p.summaries[i].SnapshotDigest || x.SnapshotID != id {
		return model.Snapshot{}, errors.New("archived snapshot mismatch")
	}
	return x, nil
}

func (p *projection) add(x model.Snapshot, sum string, lookup func(string) (model.Snapshot, error)) error {
	apply, err := p.prepare(x, sum, lookup)
	if err != nil {
		return err
	}
	apply()
	return nil
}

// prepare validates a single revision against a locked, verified prefix.
// Apply once under the same lock, only when this revision is durable.
func (p *projection) prepare(x model.Snapshot, sum string, lookup func(string) (model.Snapshot, error)) (func(), error) {
	n := len(p.summaries)
	if _, exists := p.byID[x.SnapshotID]; exists || n > 0 && (x.Revision <= p.summaries[n-1].Revision || x.AsOf.Before(p.summaries[n-1].AsOf)) {
		return nil, ErrRejected
	}
	var cached origin
	var last string
	older := func(id string) (origin, error) {
		i, ok := p.byID[id]
		if !ok || p.summaries[i].Completeness != "COMPLETE" {
			return origin{}, ErrRejected
		}
		if id != last {
			s, err := p.load(id, lookup)
			if err != nil {
				return origin{}, err
			}
			cached, last = indexOrigin(s), id
		}
		return cached, nil
	}
	events, err := p.events.prepare(x, indexOrigin(x), older)
	if err != nil {
		return nil, err
	}
	return func() {
		events()
		if p.byID == nil {
			p.byID = map[string]int{}
			p.policies = map[[2]string][]policyChange{}
		}
		p.membership.Add(x)
		p.gaps = append(p.gaps, p.recovery.observe(x.Recovery))
		p.byID[x.SnapshotID] = n
		p.summaries = append(p.summaries, model.Summary{
			SnapshotID: x.SnapshotID, Revision: x.Revision, AsOf: x.AsOf, ExpiresAt: x.ExpiresAt,
			Completeness: x.Completeness, Gaps: slices.Clone(x.Gaps), SnapshotDigest: sum,
		})
		if x.Completeness == "COMPLETE" {
			p.latestComplete = x.SnapshotID
			for _, v := range x.Policies {
				k := [2]string{v.ID, v.Version}
				history := p.policies[k]
				if len(history) == 0 || history[len(history)-1].policy != v {
					p.policies[k] = append(history, policyChange{x.Revision, v})
				}
			}
		}
	}, nil
}

func (p *projection) state(id string, now time.Time, lookup func(string) (model.Snapshot, error)) (model.State, error) {
	return p.window(id, now, lookup, 0)
}

func (p *projection) window(id string, now time.Time, lookup func(string) (model.Snapshot, error), limit int) (model.State, error) {
	out, err := p.selection(id, now, lookup)
	if err != nil {
		return model.State{}, err
	}
	summaries := p.summaries
	if limit > 0 && len(summaries) > limit {
		summaries = summaries[len(summaries)-limit:]
	}
	out.History = slices.Clone(summaries)
	out.Alerts = slices.Clone(p.events.out)
	out.Membership = p.membership.Intervals()
	for i := range out.History {
		out.History[i].Gaps = slices.Clone(out.History[i].Gaps)
	}
	for i := range out.Alerts {
		out.Alerts[i].Alert = cloneAlert(out.Alerts[i].Alert)
	}
	return out, nil
}

func (p *projection) selection(id string, now time.Time, lookup func(string) (model.Snapshot, error)) (model.State, error) {
	out := model.State{Freshness: "EMPTY"}
	if id == "" {
		id = p.latestComplete
	}
	if id == "" {
		if len(p.summaries) > 0 {
			out.Freshness = "PARTIAL"
		}
		return out, nil
	}
	x, err := p.load(id, lookup)
	if err != nil {
		return model.State{}, err
	}
	selected := p.byID[id]
	out.Snapshot = cloneSnapshot(x)
	out.RecoveryGap = p.gaps[selected]
	out.SnapshotDigest = p.summaries[selected].SnapshotDigest
	out.Freshness = freshness(&x, now, id == p.latestComplete, selected < len(p.summaries)-1)
	out.PolicyVersions = make(map[string]map[string]model.Policy)
	for k, history := range p.policies {
		i := sort.Search(len(history), func(i int) bool { return history[i].revision > x.Revision })
		if i == 0 {
			continue
		}
		if out.PolicyVersions[k[0]] == nil {
			out.PolicyVersions[k[0]] = make(map[string]model.Policy)
		}
		out.PolicyVersions[k[0]][k[1]] = history[i-1].policy
	}
	return out, nil
}

func cloneAlert(a model.Alert) model.Alert {
	a.Actions = slices.Clone(a.Actions)
	a.Evidence = slices.Clone(a.Evidence)
	a.Gaps = slices.Clone(a.Gaps)
	a.DeliveryGaps = slices.Clone(a.DeliveryGaps)
	return a
}

// A lookup can reuse an archived snapshot. No reader may mutate its slices.
func cloneSnapshot(x model.Snapshot) *model.Snapshot {
	x.Gaps = slices.Clone(x.Gaps)
	x.Systems = slices.Clone(x.Systems)
	for i, s := range x.Systems {
		x.Systems[i].EntityIDs = slices.Clone(s.EntityIDs)
	}
	x.Hosts = slices.Clone(x.Hosts)
	for i, h := range x.Hosts {
		x.Hosts[i].Gaps = slices.Clone(h.Gaps)
	}
	x.Entities = slices.Clone(x.Entities)
	for i, e := range x.Entities {
		x.Entities[i].Dependencies = slices.Clone(e.Dependencies)
	}
	x.Software = slices.Clone(x.Software)
	for i, s := range x.Software {
		x.Software[i].Dependencies = slices.Clone(s.Dependencies)
	}
	x.Usages = slices.Clone(x.Usages)
	x.Policies = slices.Clone(x.Policies)
	x.Assignments = slices.Clone(x.Assignments)
	x.Alerts = slices.Clone(x.Alerts)
	for i, a := range x.Alerts {
		x.Alerts[i] = cloneAlert(a)
	}
	x.Recovery.RevokedDigests = slices.Clone(x.Recovery.RevokedDigests)
	return &x
}
