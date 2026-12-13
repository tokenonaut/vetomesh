// Package inventory validates console source reports. It does not authenticate
// the source, verify runtime facts or authorize policy activation.
package inventory

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// Validate checks one snapshot. The ledger checks continuity between snapshots,
// including the original target and policy version of a replayed event.
func Validate(s model.Snapshot) error {
	if s.APIVersion != "v1alpha1" || !ids(s.TenantID, s.SourceID, s.SnapshotID) || s.Revision < 1 || s.Revision >= 1<<53 {
		return errors.New("invalid snapshot version, identity or revision")
	}
	if s.AsOf.IsZero() || !s.ExpiresAt.After(s.AsOf) {
		return errors.New("invalid snapshot observation window")
	}
	// Roster completeness does not imply that a host has reported any data.
	switch s.Completeness {
	case "COMPLETE":
		if s.Hosts == nil || s.Systems == nil || len(s.Gaps) > 0 {
			return errors.New("incomplete host or system roster")
		}
	case "PARTIAL":
		if len(s.Gaps) == 0 || !text(s.Gaps...) {
			return errors.New("missing roster gap reason")
		}
	default:
		return errors.New("invalid roster completeness")
	}
	hosts := make(map[string]model.Host, len(s.Hosts))
	nodes := make(set[[2]string])
	for i, h := range s.Hosts {
		if hosts[h.ID].ID != "" || !validHost(h, s) {
			return fmt.Errorf("hosts[%d]: invalid or duplicate host", i)
		}
		switch h.Kind {
		case "LINUX":
			if h.ClusterUID != "" || h.NodeUID != "" {
				return fmt.Errorf("hosts[%d]: standalone host has cluster identity", i)
			}
		case "KUBERNETES":
			if !ids(h.ClusterUID, h.NodeUID) || !nodes.add([2]string{h.ClusterUID, h.NodeUID}) {
				return fmt.Errorf("hosts[%d]: invalid or duplicate Kubernetes node", i)
			}
		default:
			return fmt.Errorf("hosts[%d]: invalid kind", i)
		}
		hosts[h.ID] = h
	}
	idx := index{hosts: hosts, entities: make(map[string]*model.Entity, len(s.Entities)), systems: make(set[string])}
	if err := idx.membership(s); err != nil {
		return err
	}
	if err := idx.software(s); err != nil {
		return err
	}
	if err := idx.policies(s); err != nil {
		return err
	}
	return alerts(s)
}

type index struct {
	hosts    map[string]model.Host
	entities map[string]*model.Entity
	systems  set[string]
}

var digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func validHost(h model.Host, s model.Snapshot) bool {
	if !ids(h.ID) || !text(h.Name) || !text(h.Gaps...) || !oneOf(h.Status, "ONLINE", "OFFLINE", "UNENROLLED", "UNKNOWN") {
		return false
	}
	if h.Status == "ONLINE" && (h.BootID == "" || h.LastSeen == "") {
		return false
	}
	if h.BootID != "" && !ids(h.BootID) {
		return false
	}
	if h.LastSeen != "" {
		if _, ok := observed(h.LastSeen, s.AsOf); !ok {
			return false
		}
	}
	return domain(h.EntitiesState, s.Entities != nil, h.Gaps) &&
		domain(h.SoftwareState, s.Software != nil, h.Gaps) &&
		domain(h.UsagesState, s.Usages != nil, h.Gaps)
}

func domain(state string, supplied bool, gaps []string) bool {
	if state == "COMPLETE" {
		return supplied
	}
	return len(gaps) > 0 && oneOf(state, "PARTIAL", "UNKNOWN", "UNSUPPORTED", "DENIED", "PENDING")
}

type set[T comparable] map[T]bool

func (s set[T]) add(k T) bool {
	if s[k] {
		return false
	}
	s[k] = true
	return true
}

func oneOf(value string, choices ...string) bool { return slices.Contains(choices, value) }

func text(values ...string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) == "" || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func ids(values ...string) bool {
	for _, v := range values {
		if len(v) > model.MaxIDBytes || !text(v) || strings.IndexFunc(v, unicode.IsSpace) >= 0 {
			return false
		}
	}
	return true
}

// time.Parse alone also accepts comma fractions and out-of-range zone offsets.
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func observed(value string, cutoff time.Time) (time.Time, bool) {
	t, ok := parseTime(value)
	return t, ok && !t.After(cutoff)
}

func parseTime(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, value)
	return t, err == nil && timestamp.MatchString(value) && !t.IsZero()
}

// ParseWindow checks the original strings before time.Time can normalize them.
func ParseWindow(asOf, expiresAt string) (time.Time, time.Time, error) {
	start, startOK := parseTime(asOf)
	end, endOK := parseTime(expiresAt)
	if !startOK || !endOK || !end.After(start) {
		return time.Time{}, time.Time{}, errors.New("invalid snapshot observation window")
	}
	return start, end, nil
}
