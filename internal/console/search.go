package console

import (
	"strings"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type consumer struct {
	Usage  model.Usage  `json:"usage"`
	Entity model.Entity `json:"entity"`
}
type result struct {
	Software  model.Software `json:"software"`
	Host      model.Host     `json:"host"`
	Consumers []consumer     `json:"consumers"`
}
type report struct {
	Hosts          []model.Host `json:"hosts"`
	SnapshotDigest string       `json:"snapshotDigest"`
	Freshness      string       `json:"freshness"`
	Results        []result     `json:"results"`
}

// A matching consumer selects its entire installation, including consumers
// on other builds. Version comparisons only test exact equality.
func search(state model.State, query string) report {
	s := state.Snapshot
	q := strings.ToLower(strings.TrimSpace(query))
	contains := func(values ...string) bool {
		for _, v := range values {
			if strings.Contains(strings.ToLower(v), q) {
				return true
			}
		}
		return false
	}
	hosts := map[string]model.Host{}
	for _, h := range s.Hosts {
		hosts[h.ID] = h
	}
	entities := map[string]model.Entity{}
	for _, e := range s.Entities {
		entities[e.ID] = e
	}
	bySoftware := map[string][]consumer{}
	for _, u := range s.Usages {
		bySoftware[u.SoftwareID] = append(bySoftware[u.SoftwareID], consumer{u, entities[u.EntityID]})
	}
	out := report{SnapshotDigest: state.SnapshotDigest, Freshness: state.Freshness}
	if s.Software != nil {
		out.Results = []result{}
	}
	if s.Hosts != nil {
		out.Hosts = []model.Host{}
	}
	included := map[string]bool{}
	for _, item := range s.Software {
		host := hosts[item.HostID]
		matched := contains(host.ID, host.Name, item.ID, item.Name, item.Provenance, item.Ecosystem, item.PURL, item.Arch, item.Distribution, item.Kind, item.License, item.Path, item.Root, item.Digest, item.BuildID, item.Reason, item.Supplier, item.Version) || contains(item.Dependencies...)
		group := bySoftware[item.ID]
		mismatch := false
		for _, c := range group {
			u := c.Usage
			if item.Version != "" && u.Version != "" && item.Version != u.Version {
				mismatch = true
			}
			matched = matched || contains(c.Entity.Name, c.Entity.ID, u.Path, u.Digest, u.BuildID, u.Version)
		}
		if q == "version:mismatch" {
			matched = mismatch
		}
		if matched {
			included[host.ID] = true
			if group == nil && host.UsagesState == "COMPLETE" {
				group = []consumer{}
			}
			out.Results = append(out.Results, result{item, host, group})
		}
	}
	for _, host := range s.Hosts {
		if included[host.ID] || contains(host.ID, host.Name, host.SoftwareState, host.UsagesState) || contains(host.Gaps...) {
			out.Hosts = append(out.Hosts, host)
		}
	}
	return out
}
