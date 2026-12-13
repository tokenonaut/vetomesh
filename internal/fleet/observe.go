package fleet

import (
	"slices"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

// ObserveSource preserves the identity and original bounds of an independently
// enrolled input. ResourceVersion identifies an original Kubernetes LIST only.
type ObserveSource struct {
	ID, Digest, ResourceVersion string
	StartedAt                   inventory.Timestamp
	Window                      inventory.Window
}

type ObservePresence struct {
	ClusterUID, NodeUID, BootID, AgentID, EnrollmentDigest string
	Epoch                                                  uint64
	Window                                                 inventory.Window
	ReaderExpired                                          bool `json:",omitempty"`
}

type ObserveDeployment struct {
	Namespace, Name, UID, ResourceVersion, IntentDigest string
	Generation                                          int64
	ObservedAt                                          inventory.Timestamp
}

// ObserveAssessment is supplied by the trusted installed OBSERVE adapter.
// AgentOnline is derived at assessment time from the original observations.
type ObserveAssessment struct {
	EnrollmentDigest, CohortDigest, ReleaseDigest string
	AuthorityID, AuthorityKeyDigest               string
	CompatibilityID, AttestedReportDigest         string
	ReleaseWindow                                 inventory.Window
	Deployment                                    ObserveDeployment
	Sources                                       []ObserveSource
	Presence                                      []ObservePresence
}

func (r Request) snapshotAt(now inventory.Timestamp) (*inventory.TargetSnapshot, inventory.Timestamp, error) {
	if r.Assessment == nil {
		snapshot, err := inventory.BuildSnapshot(r.Roster)
		return snapshot, 0, err
	}
	a := r.Assessment
	d := a.Deployment
	if r.Coverage.Effect != domain.Observe || r.Retire || len(r.Coverage.Operations) != 0 || len(r.Health) != 0 ||
		!validDigest(a.EnrollmentDigest) || !validDigest(a.CohortDigest) || a.ReleaseDigest != r.Coverage.ScenarioDigest ||
		!identifier(a.AuthorityID) || !validDigest(a.AuthorityKeyDigest) || !identifier(a.CompatibilityID) || !validDigest(a.AttestedReportDigest) ||
		d.Namespace == "" || d.Name == "" || d.UID == "" || d.UID != r.DeploymentUID || d.Generation != r.Generation ||
		d.ResourceVersion == "" || !validDigest(d.IntentDigest) || d.ObservedAt == 0 || d.ObservedAt > r.Roster.Window.ObservedAt ||
		a.ReleaseWindow.ObservedAt >= a.ReleaseWindow.ExpiresAt ||
		len(a.Sources) != 3 || len(a.Presence) > len(r.Roster.Targets) {
		return nil, 0, invalid("invalid scoped OBSERVE assessment")
	}
	ids := map[string]bool{"kubernetes-pods": false, "kubernetes-nodes": false, "eligibility-authority": false}
	for _, source := range a.Sources {
		seen, known := ids[source.ID]
		if !known || seen || !validDigest(source.Digest) || source.StartedAt > source.Window.ObservedAt || source.Window.ObservedAt >= source.Window.ExpiresAt ||
			source.Window.ObservedAt > r.Roster.Window.ObservedAt || source.Window.ExpiresAt < r.Roster.Window.ExpiresAt {
			return nil, 0, invalid("OBSERVE assessment lost an original source bound")
		}
		ids[source.ID] = true
	}
	type node struct{ cluster, uid, boot string }
	observed := make(map[node]ObservePresence, len(a.Presence))
	expected := make(map[node]bool)
	for _, t := range r.Roster.Targets {
		expected[node{t.Key.ClusterUID, t.Key.NodeUID, t.Key.BootID}] = true
	}
	for _, p := range a.Presence {
		key := node{p.ClusterUID, p.NodeUID, p.BootID}
		if !expected[key] || observed[key].Epoch != 0 || p.Epoch == 0 || p.AgentID == "" || !validDigest(p.EnrollmentDigest) ||
			p.Window.ObservedAt >= p.Window.ExpiresAt || p.Window.ExpiresAt-p.Window.ObservedAt > 5000 {
			return nil, 0, invalid("invalid or duplicate OBSERVE presence evidence")
		}
		observed[key] = p
	}
	var until inventory.Timestamp
	in := r.Roster
	in.Targets = slices.Clone(in.Targets)
	for i, t := range in.Targets {
		if t.AgentOnline {
			return nil, 0, invalid("OBSERVE presence must be evaluated from its original evidence")
		}
		p, found := observed[node{t.Key.ClusterUID, t.Key.NodeUID, t.Key.BootID}]
		if found && !p.ReaderExpired && p.Window.Current(now) {
			in.Targets[i].AgentOnline = true
			if until == 0 || p.Window.ExpiresAt < until {
				until = p.Window.ExpiresAt
			}
		}
	}
	snapshot, err := inventory.BuildSnapshot(in)
	return snapshot, until, err
}
