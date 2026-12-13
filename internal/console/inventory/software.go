package inventory

import (
	"fmt"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func (idx index) software(s model.Snapshot) error {
	locations := make(map[string]string, len(s.Software))
	for i, c := range s.Software {
		if !ids(c.ID) || locations[c.ID] != "" || !reported(idx.hosts[c.HostID].SoftwareState) ||
			!text(c.Name, c.Root, c.Provenance) || !oneOf(c.Kind, "INSTALLED", "IMAGE", "EMBEDDED", "UNOWNED") ||
			c.Kind == "UNOWNED" && !text(c.Reason) || c.Digest != "" && !digest.MatchString(c.Digest) {
			return fmt.Errorf("software[%d]: invalid component or installation", i)
		}
		locations[c.ID] = c.HostID
	}
	for i, c := range s.Software {
		deps := make(set[string])
		for _, id := range c.Dependencies {
			if id == c.ID || locations[id] != c.HostID || !deps.add(id) {
				return fmt.Errorf("software[%d]: invalid dependency", i)
			}
		}
	}

	// One installation may have many consumers and each can retain a different
	// version. Never replace a runtime observation with the version on disk.
	seen := make(set[model.Usage])
	for i, u := range s.Usages {
		e := idx.entities[u.EntityID]
		if e == nil || locations[u.SoftwareID] != e.HostID || !reported(idx.hosts[e.HostID].UsagesState) || !seen.add(u) {
			return fmt.Errorf("usages[%d]: invalid consumer, component or duplicate observation", i)
		}
		if !oneOf(u.Kind, "EXECUTABLE", "LOADED", "EMBEDDED", "INTERPRETER", "IMPORTED") ||
			!text(u.Source, u.Quality) || u.Digest != "" && !digest.MatchString(u.Digest) ||
			strings.EqualFold(strings.TrimSpace(u.Source), "SBOM") && u.Kind != "EMBEDDED" {
			return fmt.Errorf("usages[%d]: invalid observation provenance or kind", i)
		}
		t, ok := observed(u.ObservedAt, s.AsOf)
		if !ok {
			return fmt.Errorf("usages[%d]: invalid observation time", i)
		}
		if e.StartedAt != "" {
			start, err := time.Parse(time.RFC3339, e.StartedAt)
			if err != nil || start.After(t) {
				return fmt.Errorf("usages[%d]: observation predates consumer", i)
			}
		}
	}
	return nil
}
