package inventory

import (
	"errors"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// LinuxSystem defines roster membership independently of host reports.
type LinuxSystem struct {
	ID               string        `json:"id"`
	Name             string        `json:"name"`
	Owner            string        `json:"owner"`
	Scope            string        `json:"scope"`
	SelectorRevision string        `json:"selectorRevision"`
	Members          []LinuxMember `json:"members"`
}

// LinuxMember pins an entity to the host authorized to report it.
type LinuxMember struct {
	HostID   string `json:"hostId"`
	EntityID string `json:"entityId"`
}

// JoinLinux fills a complete roster header with authenticated single-host
// reports in roster order. Policy, assignment and alert state stays unknown.
// The caller checks source pins, signatures and freshness at assembly time.
func JoinLinux(cut model.Snapshot, offline []model.Host, systems []LinuxSystem, leaves []model.Snapshot) (model.Snapshot, error) {
	if cut.Completeness != "COMPLETE" || cut.Hosts != nil || cut.Systems != nil || cut.Entities != nil ||
		cut.Software != nil || cut.Usages != nil || cut.Policies != nil || cut.Assignments != nil ||
		cut.Alerts != nil || cut.Recovery.Epoch != "" || cut.Recovery.Outcome != "" || cut.Recovery.RevokedDigests != nil {
		return model.Snapshot{}, errors.New("expected only a complete Linux roster header")
	}
	if offline == nil || systems == nil || len(leaves)+len(offline) == 0 {
		return model.Snapshot{}, errors.New("incomplete Linux roster")
	}
	for _, host := range offline {
		if host.Kind != "LINUX" || host.Status != "OFFLINE" || host.EntitiesState != "UNKNOWN" ||
			host.SoftwareState != "UNKNOWN" || host.UsagesState != "UNKNOWN" {
			return model.Snapshot{}, errors.New("invalid offline Linux host")
		}
	}
	cut.Hosts = make([]model.Host, 0, len(leaves)+len(offline))
	sources := set[string]{cut.SourceID: true}
	for _, leaf := range leaves {
		if !sources.add(leaf.SourceID) || leaf.TenantID != cut.TenantID || leaf.AsOf.After(cut.AsOf) {
			return model.Snapshot{}, errors.New("Linux report outside roster scope or time")
		}
		if err := validateLinuxLeaf(leaf); err != nil {
			return model.Snapshot{}, err
		}
		if leaf.ExpiresAt.Before(cut.ExpiresAt) {
			cut.ExpiresAt = leaf.ExpiresAt
		}
		cut.Hosts = append(cut.Hosts, leaf.Hosts...)
		cut.Entities = appendDomain(cut.Entities, leaf.Entities)
		cut.Software = appendDomain(cut.Software, leaf.Software)
		cut.Usages = appendDomain(cut.Usages, leaf.Usages)
	}
	cut.Hosts = append(cut.Hosts, offline...)
	resolved, err := linuxSystems(systems, cut.Entities)
	if err != nil {
		return model.Snapshot{}, err
	}
	cut.Systems = resolved
	if err := Validate(cut); err != nil {
		return model.Snapshot{}, err
	}
	return cut, nil
}

func linuxSystems(systems []LinuxSystem, entities []model.Entity) ([]model.System, error) {
	hosts := make(map[string]string, len(entities))
	for _, entity := range entities {
		hosts[entity.ID] = entity.HostID
	}
	resolved := make([]model.System, 0, len(systems))
	for _, system := range systems {
		if system.Members == nil {
			return nil, errors.New("missing system membership")
		}
		members := make([]string, 0, len(system.Members))
		for _, member := range system.Members {
			if member.HostID == "" || hosts[member.EntityID] != member.HostID {
				return nil, errors.New("system member outside approved host")
			}
			members = append(members, member.EntityID)
		}
		resolved = append(resolved, model.System{
			ID: system.ID, Name: system.Name, Owner: system.Owner, Scope: system.Scope,
			SelectorRevision: system.SelectorRevision, EntityIDs: members,
		})
	}
	return resolved, nil
}

func validateLinuxLeaf(leaf model.Snapshot) error {
	if leaf.Completeness != "COMPLETE" || len(leaf.Hosts) != 1 || len(leaf.Systems) != 0 ||
		len(leaf.Policies) != 0 || len(leaf.Assignments) != 0 || len(leaf.Alerts) != 0 ||
		leaf.Recovery.Epoch != "" || leaf.Recovery.Outcome != "" || len(leaf.Recovery.RevokedDigests) != 0 {
		return errors.New("expected a single-host report limited to Linux inventory")
	}
	host := leaf.Hosts[0]
	seen, ok := parseTime(host.LastSeen)
	if host.Kind != "LINUX" || host.Status != "ONLINE" || !ok || !seen.Equal(leaf.AsOf) {
		return errors.New("missing online Linux host at report time")
	}
	// A reference must resolve within the report that supplied it.
	return Validate(leaf)
}

// An explicit empty collection can attest to a known count of zero.
func appendDomain[T any](dst, src []T) []T {
	if dst == nil && src != nil {
		dst = []T{}
	}
	return append(dst, src...)
}
