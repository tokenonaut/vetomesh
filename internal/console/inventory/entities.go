package inventory

import (
	"errors"
	"fmt"
	"math"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func (idx index) membership(s model.Snapshot) error {
	type process struct {
		host string
		pid  int
	}
	pids := make(set[process])
	containers := make(set[[2]string])
	objects := make(map[[2]string]*model.Entity)
	projections := make(set[[2]string])
	for i := range s.Entities {
		e := &s.Entities[i]
		h := idx.hosts[e.HostID]
		if h.BootID == "" || !reported(h.EntitiesState) || !ids(e.ID) || idx.entities[e.ID] != nil || !text(e.Name) {
			return fmt.Errorf("entities[%d]: invalid host or entity identity", i)
		}
		if e.StartedAt != "" {
			if _, ok := observed(e.StartedAt, s.AsOf); !ok {
				return fmt.Errorf("entities[%d]: invalid execution time", i)
			}
		}
		if e.PID < 0 || e.PID > math.MaxInt32 || e.NamespacePID < 0 || e.NamespacePID > math.MaxInt32 || e.Restarts < 0 || e.Restarts > math.MaxInt32 {
			return fmt.Errorf("entities[%d]: invalid counters", i)
		}
		switch e.Kind {
		case "PROCESS", "KERNEL_THREAD":
			if e.PID == 0 || e.StartedAt == "" || !pids.add(process{e.HostID, e.PID}) {
				return fmt.Errorf("entities[%d]: missing execution identity or duplicate live PID", i)
			}
		case "WORKLOAD", "POD":
			if h.Kind != "KUBERNETES" || !ids(e.UID, e.Namespace) || !projections.add([2]string{h.ID, e.UID}) {
				return fmt.Errorf("entities[%d]: invalid Kubernetes identity", i)
			}
			// A workload may own Pods on several hosts. A Pod has one placement.
			key := [2]string{h.ClusterUID, e.UID}
			if prev := objects[key]; prev != nil && (e.Kind == "POD" || prev.Kind != e.Kind || prev.Name != e.Name || prev.Namespace != e.Namespace) {
				return fmt.Errorf("entities[%d]: conflicting Kubernetes UID", i)
			}
			objects[key] = e
		case "CONTAINER":
			if !ids(e.ContainerID) || !containers.add([2]string{e.HostID, e.ContainerID}) || !text(e.Root) || !digest.MatchString(e.ImageDigest) ||
				!oneOf(e.Role, "REGULAR", "INIT", "EPHEMERAL", "SIDECAR", "STANDALONE") {
				return fmt.Errorf("entities[%d]: invalid container identity", i)
			}
		case "GROUP", "TASK", "SERVICE", "SESSION", "MODULE", "TIMER", "PROJECT":
		default:
			return fmt.Errorf("entities[%d]: invalid kind", i)
		}
		idx.entities[e.ID] = e
	}
	for i := range s.Entities {
		if !idx.links(&s.Entities[i]) {
			return fmt.Errorf("entities[%d]: invalid relationship", i)
		}
	}
	for _, next := range []func(*model.Entity) string{
		func(e *model.Entity) string { return e.PlacementID },
		func(e *model.Entity) string { return e.ParentID },
		func(e *model.Entity) string { return e.OwnerID },
	} {
		if idx.cyclic(next) {
			return errors.New("cyclic placement, parentage or ownership")
		}
	}
	for i, system := range s.Systems {
		if !ids(system.ID, system.SelectorRevision) || !idx.systems.add(system.ID) || !text(system.Name, system.Owner, system.Scope) ||
			s.Completeness == "COMPLETE" && system.EntityIDs == nil {
			return fmt.Errorf("systems[%d]: invalid system or missing membership", i)
		}
		members := make(set[string])
		for _, id := range system.EntityIDs {
			if idx.entities[id] == nil || !members.add(id) {
				return fmt.Errorf("systems[%d]: invalid or duplicate member", i)
			}
		}
	}
	return nil
}

func reported(state string) bool { return state == "COMPLETE" || state == "PARTIAL" }

func (idx index) links(e *model.Entity) bool {
	for _, id := range []string{e.PlacementID, e.ParentID, e.OwnerID} {
		if id != "" && (idx.entities[id] == nil || idx.entities[id].HostID != e.HostID) {
			return false
		}
	}
	if e.Kind == "CONTAINER" {
		placement := idx.entities[e.PlacementID]
		inPod := placement != nil && placement.Kind == "POD"
		if inPod != (e.Role != "STANDALONE") {
			return false
		}
	}
	if e.OwnerID != "" && oneOf(e.Kind, "WORKLOAD", "POD") {
		owner := idx.entities[e.OwnerID]
		if owner.Kind != "WORKLOAD" || owner.Namespace != e.Namespace {
			return false
		}
	}
	deps := make(set[string])
	for _, id := range e.Dependencies {
		if id == e.ID || idx.entities[id] == nil || !deps.add(id) {
			return false
		}
	}
	return true
}

// Traverse each single-parent graph independently. A dependency can point
// outside the placement tree. Long chains need no recursion or depth limit.
func (idx index) cyclic(next func(*model.Entity) string) bool {
	visited := make(map[string]string, len(idx.entities))
	for root := range idx.entities {
		for id := root; id != ""; id = next(idx.entities[id]) {
			if visited[id] == root {
				return true
			}
			if visited[id] != "" {
				break
			}
			visited[id] = root
		}
	}
	return false
}
