// Package inventory accounts for defensive coverage from prepared, trusted
// records. It does not authenticate receipts or authorize activation.
package inventory

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Timestamp is UTC epoch milliseconds.
type Timestamp = uint64

// Window is half-open: [ObservedAt, ExpiresAt).
type Window struct {
	ObservedAt Timestamp
	ExpiresAt  Timestamp
}

func (w Window) Current(now Timestamp) bool {
	return w.ObservedAt <= now && now < w.ExpiresAt
}

type TargetKind string

const (
	Host     TargetKind = "HOST"
	Workload TargetKind = "WORKLOAD"
)

// TargetKey identifies a runtime instance, not a workload's display name.
// Empty boot or container identifiers explicitly represent missing evidence.
type TargetKey struct {
	ClusterUID  string
	NodeUID     string
	BootID      string
	Kind        TargetKind
	PodUID      string
	ContainerID string
}

func HostKey(cluster, node, boot string) TargetKey {
	return TargetKey{ClusterUID: cluster, NodeUID: node, BootID: boot, Kind: Host}
}

func WorkloadKey(cluster, node, boot, pod, container string) TargetKey {
	return TargetKey{ClusterUID: cluster, NodeUID: node, BootID: boot, Kind: Workload, PodUID: pod, ContainerID: container}
}

func (k TargetKey) valid() bool {
	if !present(k.ClusterUID) || !present(k.NodeUID) || !optional(k.BootID) {
		return false
	}
	switch k.Kind {
	case Host:
		return k.PodUID == "" && k.ContainerID == ""
	case Workload:
		return present(k.PodUID) && optional(k.ContainerID)
	default:
		return false
	}
}

func (k TargetKey) knownInstance() bool {
	return k.BootID != "" && (k.Kind == Host || k.ContainerID != "")
}

func present(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func optional(s string) bool { return s == "" || present(s) }

type Target struct {
	Key TargetKey
	// RunningBuild is the executing build, not a file installed on disk.
	RunningBuild string
	// AgentOnline tracks independently confirmed presence without shrinking the roster.
	AgentOnline bool
}

type SnapshotInput struct {
	SourceDigest   string
	IntentRevision string
	Window         Window
	Complete       bool
	Targets        []Target
}

// TargetSnapshot is a validated immutable copy of a complete expected roster.
// Its source digest and completeness are supplied by the trusted collector.
type TargetSnapshot struct {
	sourceDigest   string
	intentRevision string
	window         Window
	targets        []Target
}

var (
	ErrIncompleteSnapshot        = errors.New("incomplete inventory snapshot")
	ErrInvalidSnapshot           = errors.New("invalid inventory snapshot")
	ErrStaleSnapshot             = errors.New("inventory snapshot is expired or not yet current")
	ErrInvalidEvaluationIdentity = errors.New("invalid scenario identity")
)

// BuildSnapshot rejects incomplete, contradictory and duplicate rosters rather
// than treating missing expected targets as covered.
func BuildSnapshot(in SnapshotInput) (*TargetSnapshot, error) {
	if !in.Complete {
		return nil, ErrIncompleteSnapshot
	}
	if !present(in.SourceDigest) || !present(in.IntentRevision) || in.Window.ObservedAt >= in.Window.ExpiresAt {
		return nil, ErrInvalidSnapshot
	}
	type nodeKey struct{ cluster, node string }
	seen := make(map[TargetKey]struct{}, len(in.Targets))
	nodeBoots := make(map[nodeKey]string)
	hostSeen := make(map[nodeKey]struct{})
	for _, target := range in.Targets {
		key := target.Key
		if !key.valid() || !optional(target.RunningBuild) {
			return nil, ErrInvalidSnapshot
		}
		if _, exists := seen[key]; exists {
			return nil, ErrInvalidSnapshot
		}
		seen[key] = struct{}{}
		node := nodeKey{key.ClusterUID, key.NodeUID}
		if key.Kind == Host {
			if _, exists := hostSeen[node]; exists {
				return nil, ErrInvalidSnapshot
			}
			hostSeen[node] = struct{}{}
		}
		if key.BootID != "" {
			if previous := nodeBoots[node]; previous != "" && previous != key.BootID {
				return nil, ErrInvalidSnapshot
			}
			nodeBoots[node] = key.BootID
		}
	}
	targets := slices.Clone(in.Targets)
	slices.SortFunc(targets, func(a, b Target) int { return compareKeys(a.Key, b.Key) })
	return &TargetSnapshot{
		sourceDigest: in.SourceDigest, intentRevision: in.IntentRevision,
		window: in.Window, targets: targets,
	}, nil
}

func compareKeys(a, b TargetKey) int {
	return cmp.Or(
		cmp.Compare(a.ClusterUID, b.ClusterUID), cmp.Compare(a.NodeUID, b.NodeUID),
		cmp.Compare(a.BootID, b.BootID), cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.PodUID, b.PodUID), cmp.Compare(a.ContainerID, b.ContainerID),
	)
}

func (s *TargetSnapshot) SourceDigest() string   { return s.sourceDigest }
func (s *TargetSnapshot) IntentRevision() string { return s.intentRevision }
func (s *TargetSnapshot) Window() Window         { return s.window }

// Targets returns an independent copy in deterministic runtime identity order.
func (s *TargetSnapshot) Targets() []Target { return slices.Clone(s.targets) }

func (s *TargetSnapshot) validateEvaluation(scenarioDigest string, now Timestamp) error {
	if s == nil || !present(s.sourceDigest) {
		return ErrInvalidSnapshot
	}
	if !present(scenarioDigest) {
		return ErrInvalidEvaluationIdentity
	}
	if !s.window.Current(now) {
		return ErrStaleSnapshot
	}
	return nil
}
