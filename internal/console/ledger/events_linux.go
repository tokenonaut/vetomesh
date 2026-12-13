package ledger

import (
	"cmp"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type entityKey struct {
	host, kind, uid, container, boot, start string
	image, path, build, pod                 string
	pid                                     int
}

// Missing executable metadata cannot erase earlier evidence or establish
// an identity change. A different known binary requires a new execution ID.
func (k entityKey) observe(e model.Entity, boot, podUID string) (entityKey, error) {
	next := entityKey{host: e.HostID, kind: e.Kind, uid: e.UID, container: e.ContainerID}
	switch e.Kind {
	case "PROCESS", "KERNEL_THREAD":
		next.boot, next.pid, next.start = boot, e.PID, e.StartedAt
		next.path, next.build = cmp.Or(e.Path, k.path), cmp.Or(e.BuildID, k.build)
		k.path, k.build = cmp.Or(k.path, e.Path), cmp.Or(k.build, e.BuildID)
	case "CONTAINER":
		next.boot, next.image, next.pod = boot, e.ImageDigest, podUID
	}
	if k.host != "" && k != next {
		return entityKey{}, errors.New("entity ID reused for another instance")
	}
	return next, nil
}

type origin struct {
	complete bool
	boots    map[string]string
	policies map[string]*model.Policy
	entities map[string]*model.Entity
}

func (o origin) matches(a model.Alert) bool {
	p := o.policies[a.PolicyID]
	if p == nil || a.BootID != o.boots[a.HostID] || p.Version != a.Version || p.Digest != a.Digest || p.Scenario != a.Scenario || p.Effect != a.Effect {
		return false
	}
	if a.EntityID == "" {
		return true
	}
	e := o.entities[a.EntityID]
	if e == nil || e.HostID != a.HostID {
		return false
	}
	if e.StartedAt == "" {
		return true
	}
	observed, err := time.Parse(time.RFC3339, a.ObservedAt)
	started, startErr := time.Parse(time.RFC3339, e.StartedAt)
	return err == nil && startErr == nil && !observed.Before(started)
}

// events and the streaming projection share all cross-snapshot checks.
func events(history []model.Snapshot) ([]model.Event, error) {
	var idx eventIndex
	origins := map[string]origin{}
	lookup := func(id string) (origin, error) { return origins[id], nil }
	for _, s := range history {
		current := indexOrigin(s)
		if err := idx.add(s, current, lookup); err != nil {
			return nil, err
		}
		origins[s.SnapshotID] = current
	}
	return idx.out, nil
}

type eventIndex struct {
	owners   map[string]string
	versions map[[2]string]model.Policy
	hosts    map[string][3]string
	entities map[string]entityKey
	byID     map[string]int
	out      []model.Event
}

func indexOrigin(s model.Snapshot) origin {
	o := origin{
		complete: s.Completeness == "COMPLETE", policies: map[string]*model.Policy{},
		boots: map[string]string{}, entities: map[string]*model.Entity{},
	}
	for i, p := range s.Policies {
		o.policies[p.ID] = &s.Policies[i]
	}
	for _, h := range s.Hosts {
		o.boots[h.ID] = h.BootID
	}
	for i, e := range s.Entities {
		o.entities[e.ID] = &s.Entities[i]
	}
	return o
}

func (idx *eventIndex) add(s model.Snapshot, current origin, lookup func(string) (origin, error)) error {
	apply, err := idx.prepare(s, current, lookup)
	if err != nil {
		return err
	}
	apply()
	return nil
}

// Stage only facts from this validated snapshot. IDs are unique within each
// collection. Do not modify previous facts until all checks and writes succeed.
func (idx *eventIndex) prepare(s model.Snapshot, current origin, lookup func(string) (origin, error)) (func(), error) {
	for _, p := range s.Policies {
		key := [2]string{p.ID, p.Version}
		// Suppression is lifecycle status, independent of policy content.
		p.Suppressed = false
		if previous, ok := idx.versions[key]; ok && previous != p || idx.owners[p.ID] != "" && idx.owners[p.ID] != p.Owner {
			return nil, errors.Join(ErrRejected, errors.New("policy owner or version conflict"))
		}
	}
	for _, h := range s.Hosts {
		key := [3]string{h.Kind, h.ClusterUID, h.NodeUID}
		if previous, ok := idx.hosts[h.ID]; ok && previous != key {
			return nil, errors.Join(ErrRejected, errors.New("host ID reused for another node"))
		}
	}
	keys := make([]entityKey, len(s.Entities))
	for i, e := range s.Entities {
		var podUID string
		if pod := current.entities[e.PlacementID]; pod != nil && pod.Kind == "POD" {
			podUID = pod.UID
		}
		key, err := idx.entities[e.ID].observe(e, current.boots[e.HostID], podUID)
		if err != nil {
			return nil, errors.Join(ErrRejected, err)
		}
		keys[i] = key
	}

	changes := make([]model.Event, 0, len(s.Alerts))
	for _, a := range s.Alerts {
		a = cloneAlert(a)
		if i, ok := idx.byID[a.EventID]; ok {
			event := idx.out[i]
			if !merge(&event.Alert, a) {
				return nil, errors.Join(ErrRejected, errors.New("event ID conflict"))
			}
			changes = append(changes, event)
			continue
		}
		id, o := s.SnapshotID, current
		if a.OriginSnapshotID != "" {
			if a.OriginSnapshotID != id {
				id = a.OriginSnapshotID
				var err error
				o, err = lookup(id)
				if err != nil {
					return nil, err
				}
			}
			if !o.complete {
				return nil, errors.Join(ErrRejected, errors.New("unknown or incomplete event origin"))
			}
		}
		if a.Correlation == "EXACT" && !o.matches(a) {
			return nil, errors.Join(ErrRejected, errors.New("event instance or policy mismatch"))
		}
		changes = append(changes, model.Event{Alert: a, SnapshotID: id})
	}
	return func() {
		if idx.byID == nil {
			idx.owners = map[string]string{}
			idx.versions = map[[2]string]model.Policy{}
			idx.hosts = map[string][3]string{}
			idx.entities = map[string]entityKey{}
			idx.byID = map[string]int{}
		}
		if idx.out == nil && s.Alerts != nil {
			idx.out = []model.Event{}
		}
		for _, policy := range s.Policies {
			policy.Suppressed = false
			idx.owners[policy.ID] = policy.Owner
			idx.versions[[2]string{policy.ID, policy.Version}] = policy
		}
		for _, h := range s.Hosts {
			idx.hosts[h.ID] = [3]string{h.Kind, h.ClusterUID, h.NodeUID}
		}
		for i, e := range s.Entities {
			idx.entities[e.ID] = keys[i]
		}
		for _, event := range changes {
			if i, ok := idx.byID[event.EventID]; ok {
				idx.out[i] = event
			} else {
				idx.byID[event.EventID] = len(idx.out)
				idx.out = append(idx.out, event)
			}
		}
	}, nil
}

func original(a model.Alert) model.Alert {
	a.ReceiptAt, a.Boundary, a.Actions = "", "", nil
	// Only the delivery fact may arrive separately. Never edit a stored slice.
	a.Evidence = slices.DeleteFunc(slices.Clone(a.Evidence), func(f string) bool { return f == "RECEIVED_DURABLY" })
	if len(a.Evidence) == 0 {
		a.Evidence = nil
	}
	// The canonical ledger omits an empty optional delivery gap list.
	if len(a.DeliveryGaps) == 0 {
		a.DeliveryGaps = nil
	}
	return a
}

func merge(old *model.Alert, next model.Alert) bool {
	if !reflect.DeepEqual(original(*old), original(next)) {
		return false
	}
	if old.ReceiptAt != "" && next.ReceiptAt != "" && (old.ReceiptAt != next.ReceiptAt || old.Boundary != next.Boundary) {
		return false
	}
	n := min(len(old.Actions), len(next.Actions))
	if !slices.Equal(old.Actions[:n], next.Actions[:n]) {
		return false
	}
	if len(old.Actions) < len(next.Actions) {
		old.Actions = next.Actions
	}
	if old.ReceiptAt == "" && next.ReceiptAt != "" {
		old.ReceiptAt, old.Boundary, old.Evidence = next.ReceiptAt, next.Boundary, next.Evidence
	}
	return true
}
