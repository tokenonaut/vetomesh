package observation

import (
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

// bindingMatch is a single corroborated candidate for a future roster join.
// Its input windows are deliberately separate. It grants no authority, does
// not establish runtime evidence freshness or completeness, and is not CAS.
type bindingMatch struct {
	pods, nodes kubeinventory.ListLineage
	frame       runtimeBoundFrame
}

type bindingMatchScope struct {
	tenant, clusterUID, namespace string
	intent                        intent
}

// matchBinding returns false for unresolved work; it neither publishes a
// result nor removes the declared slot from the expected roster. Collectors
// and the scope must come from the same trusted process configuration.
func matchBinding(pods, nodes *kubeinventory.Collector, scope bindingMatchScope, frame runtimeBoundFrame) (bindingMatch, bool) {
	c := frame.claim
	if !c.valid() || frame.original == "" || frame.digest == (digest{}) || frame.trustRevision == 0 ||
		c.scope.tenant != scope.tenant || c.scope.clusterUID != scope.clusterUID || c.intent != scope.intent ||
		!qualifiedContainerID(c.workload.containerID) {
		return bindingMatch{}, false
	}
	pl, name, containerID, found := pods.OriginalPodSlot(c.workload.podUID, c.workload.containerSlot)
	if !found || pl.Namespace != scope.namespace || name == "" || containerID != c.workload.containerID {
		return bindingMatch{}, false
	}
	nl, node, found := nodes.OriginalNode(name)
	if !found || nl.Namespace != "" || node.UID != c.scope.nodeUID || node.BootID == "" || node.BootID != c.scope.bootID {
		return bindingMatch{}, false
	}
	now := wall(time.Now())
	if !validListWindow(pl, now) || !validListWindow(nl, now) ||
		!pods.OriginalListStillAvailable(pl) || !nodes.OriginalListStillAvailable(nl) {
		return bindingMatch{}, false
	}
	return bindingMatch{pods: pl, nodes: nl, frame: frame}, true
}

func validListWindow(list kubeinventory.ListLineage, now time.Time) bool {
	start, end := wall(list.StartedAt), wall(list.CompletedAt)
	return !start.IsZero() && !end.Before(start) && !now.Before(end) && now.Before(wall(list.WatchDeadline))
}

// Bare IDs are deliberately unresolved. Never drop a runtime prefix to
// manufacture a match between independently reported container identities.
func qualifiedContainerID(value string) bool {
	kind, id, ok := strings.Cut(value, "://")
	return ok && namespace(kind) && bounded(id, 256, false) && !strings.Contains(id, "://")
}
