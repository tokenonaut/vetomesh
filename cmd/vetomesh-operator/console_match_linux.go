package main

import (
	"errors"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

// matchConsoleRoster compares a validated snapshot with the original LISTs
// used by JoinExpected. The reported slots carry no runtime evidence.
func matchConsoleRoster(s model.Snapshot, in observation.RosterInputs) error {
	scope := in.PodSource
	if s.Completeness != "COMPLETE" || s.Entities == nil || scope.Namespace == "" ||
		scope.Tenant == "" || scope.Tenant != s.TenantID || scope.Tenant != in.NodeSource.Tenant ||
		scope.ClusterUID == "" || scope.ClusterUID != in.NodeSource.ClusterUID {
		return errors.New("incomplete or conflicting console roster scope")
	}

	nodes := make(map[string]kubeinventory.Row, len(in.Nodes))
	for _, n := range in.Nodes {
		if n.Deleting || n.BootID == "" || n.Name == "" || n.UID == "" || nodes[n.Name].UID != "" {
			return errors.New("unresolved console roster node")
		}
		nodes[n.Name] = n.Row
	}
	hostIDs := make(map[string]string, len(s.Hosts))
	for _, h := range s.Hosts {
		n, ok := nodes[h.Name]
		if !ok || h.Kind != "KUBERNETES" || h.ClusterUID != scope.ClusterUID || h.NodeUID != n.UID || h.BootID != n.BootID {
			return errors.New("console host differs from original node")
		}
		hostIDs[h.Name] = h.ID
		delete(nodes, h.Name)
	}
	if len(nodes) > 0 {
		return errors.New("console roster omitted a node")
	}

	type slotKey struct{ podID, name string }
	pods := make(map[string]*model.Entity)
	slots := make(map[slotKey]*model.Entity)
	for i := range s.Entities {
		e := &s.Entities[i]
		switch e.Kind {
		case "WORKLOAD", "POD":
			if e.Namespace != scope.Namespace {
				return errors.New("console object outside roster namespace")
			}
			if e.Kind == "POD" {
				pods[e.UID] = e
			}
		case "CONTAINER":
			key := slotKey{e.PlacementID, e.Name}
			if slots[key] != nil || e.Namespace != "" && e.Namespace != scope.Namespace {
				return errors.New("ambiguous console container or conflicting namespace")
			}
			slots[key] = e
		}
	}

	roles := map[string]string{"regular": "REGULAR", "init": "INIT", "ephemeral": "EPHEMERAL"}
	for _, p := range in.Pods {
		pod := pods[p.UID]
		if p.Deleting || len(p.Slots) == 0 || p.Namespace != scope.Namespace || pod == nil ||
			pod.Name != p.Name || pod.HostID != hostIDs[p.NodeName] {
			return errors.New("console Pod differs from original placement or identity")
		}
		delete(pods, p.UID)
		for _, slot := range p.Slots {
			key := slotKey{pod.ID, slot.Name}
			c := slots[key]
			if c == nil || c.HostID != pod.HostID || c.Role != roles[slot.Kind] ||
				c.ContainerID != slot.ContainerID || !qualifiedConsoleContainerID(slot.ContainerID) {
				return errors.New("console container differs from original slot")
			}
			delete(slots, key)
		}
	}
	if len(pods) != 0 || len(slots) != 0 {
		return errors.New("console roster contains extra Pods or containers")
	}
	return nil
}

// Match observation.qualifiedContainerID. Console validation already rejects
// invalid UTF-8, whitespace and control characters in container IDs.
func qualifiedConsoleContainerID(value string) bool {
	runtime, id, ok := strings.Cut(value, "://")
	return ok && len(validation.IsDNS1123Label(runtime)) == 0 && id != "" && len(id) <= 256 && !strings.Contains(id, "://")
}
