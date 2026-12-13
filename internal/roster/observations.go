// Package roster joins independently scoped observations from their issuer.
// Results describe expected membership and corroborated runtime identity.
package roster

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	issuer "github.com/tokenonaut/vetomesh/internal/observation"
)

var (
	ErrScope       = errors.New("roster source does not match enrolled scope")
	ErrIncomplete  = errors.New("roster source is incomplete")
	ErrStale       = errors.New("roster observation is stale or outside profile time bounds")
	ErrInvalidRows = errors.New("roster source contains invalid or ambiguous rows")
	ErrLimits      = errors.New("roster source exceeds configured bounds")
	ErrUntrusted   = errors.New("roster input was not issued by this verifier")
)

type sourceScope struct {
	Kind, SourceID, Reader, Epoch         string
	ClusterUID, Enrollment, Endpoint      string
	Namespace, Selector, IntentRevision   string
	Tenant, IntentDigest, NodeUID, BootID string
	TrustRevision                         uint64
}

// ObservationWindow is the UTC epoch-millisecond projection used by the join.
// SourceVector.OriginalWindow preserves the publisher's full time precision.
type ObservationWindow struct {
	StartedAt, ObservedAt, ExpiresAt uint64
}

type sourceInput struct {
	Scope           sourceScope
	ResourceVersion string
	Generation      uint64
	Complete        bool
	Window          ObservationWindow
	OriginalWindow  issuer.SourceWindow
	OriginalDigest  string
}

// SourceVector is copied provenance. Distinct resource versions are opaque
// and are never compared. EndpointID is an enrollment identifier, not a URL
// with transport credentials.
type SourceVector struct {
	Kind, SourceID, Reader, Epoch         string
	ClusterUID, Enrollment, EndpointID    string
	Namespace, Selector, IntentRevision   string
	Generation                            uint64
	ResourceVersion, ContentDigest        string
	Window                                ObservationWindow
	OriginalWindow                        issuer.SourceWindow
	Tenant, IntentDigest, NodeUID, BootID string
	TrustRevision                         uint64
}

type containerRef struct{ Slot, ID string }
type podRow struct {
	UID, Name, Namespace, NodeName string
	Containers                     []containerRef
}
type nodeRow struct{ UID, Name, BootID string }
type bindingRow struct {
	ClusterUID, PodUID, NodeUID, BootID, Slot, ContainerID string
	AgentOnline                                            bool
	Window                                                 ObservationWindow
}

// Only the guarded join and package tests can issue observations.
type observation[T any] struct {
	issuer *joiner
	source SourceVector
	rows   []T
}

type joinPolicy struct {
	Pods, Nodes, Runtime              sourceScope
	Slots                             []string
	UseDeclaredSlots                  bool
	MaxMembers, MaxNodes, MaxBindings int
	MaxAgeMS, MaxSkewMS               uint64
}
type joiner struct{ policy joinPolicy }

func newJoiner(policy joinPolicy) (*joiner, error) {
	scopes := []sourceScope{policy.Pods, policy.Nodes}
	if policy.Runtime != (sourceScope{}) {
		scopes = append(scopes, policy.Runtime)
	}
	for _, scope := range scopes {
		if !required(scope.Kind, scope.SourceID, scope.Reader, scope.Epoch, scope.ClusterUID,
			scope.Enrollment, scope.Endpoint, scope.IntentRevision, scope.Tenant, scope.IntentDigest) ||
			scope.ClusterUID != policy.Pods.ClusterUID || scope.Tenant != policy.Pods.Tenant ||
			scope.IntentRevision != policy.Pods.IntentRevision || scope.IntentDigest != policy.Pods.IntentDigest ||
			scope.TrustRevision == 0 || scope.TrustRevision != policy.Pods.TrustRevision || !validSelector(scope.Selector) {
			return nil, ErrScope
		}
	}
	// Deliberately narrow first slice: exactly one authorized Pod namespace
	// and a full, unfiltered Node view so it cannot hide relevant Node rows.
	if policy.Pods.Kind != "pods" || policy.Nodes.Kind != "nodes" || !required(policy.Pods.Namespace) ||
		policy.Pods.SourceID == policy.Nodes.SourceID || policy.Nodes.Namespace != "" || policy.Nodes.Selector != "" {
		return nil, ErrScope
	}
	if rt := policy.Runtime; rt != (sourceScope{}) && (rt.Kind != "bindings" || rt.Namespace != policy.Pods.Namespace ||
		rt.SourceID == policy.Pods.SourceID || rt.SourceID == policy.Nodes.SourceID ||
		rt.Enrollment == policy.Pods.Enrollment || rt.Enrollment == policy.Nodes.Enrollment) {
		return nil, ErrScope
	}
	if policy.MaxMembers <= 0 || policy.MaxNodes <= 0 || policy.MaxBindings <= 0 ||
		policy.MaxAgeMS == 0 || len(policy.Slots) > policy.MaxMembers {
		return nil, ErrLimits
	}
	policy.Slots = slices.Clone(policy.Slots)
	if len(policy.Slots) == 0 {
		policy.Slots = []string{""}
	} else {
		slices.Sort(policy.Slots)
		if !required(policy.Slots...) {
			return nil, ErrInvalidRows
		}
		for i := 1; i < len(policy.Slots); i++ {
			if policy.Slots[i-1] == policy.Slots[i] {
				return nil, ErrInvalidRows
			}
		}
	}
	return &joiner{policy: policy}, nil
}

func (j *joiner) issuePods(input sourceInput, data []podRow) (*observation[podRow], error) {
	if len(data) > j.policy.MaxMembers/len(j.policy.Slots) {
		return nil, ErrLimits
	}
	if err := validateInput(input, j.policy.Pods); err != nil {
		return nil, err
	}
	pods := slices.Clone(data)
	names, uids := map[string]bool{}, map[string]bool{}
	totalSlots := 0
	for i, pod := range pods {
		if !required(pod.UID, pod.Name) || !optional(pod.NodeName) || pod.Namespace != j.policy.Pods.Namespace ||
			names[pod.Name] || uids[pod.UID] {
			return nil, ErrInvalidRows
		}
		names[pod.Name], uids[pod.UID] = true, true
		if len(pod.Containers) > j.policy.MaxMembers-totalSlots {
			return nil, ErrLimits
		}
		totalSlots += len(pod.Containers)
		containers := append([]containerRef{}, pod.Containers...)
		containerIDs := make(map[string]bool, len(containers))
		slices.SortFunc(containers, func(a, b containerRef) int { return cmp.Compare(a.Slot, b.Slot) })
		for i, item := range containers {
			if !required(item.Slot) || !optional(item.ID) || (item.ID != "" && containerIDs[item.ID]) ||
				(i > 0 && containers[i-1].Slot == item.Slot) {
				return nil, ErrInvalidRows
			}
			containerIDs[item.ID] = true
		}
		pods[i].Containers = containers
	}
	slices.SortFunc(pods, func(a, b podRow) int { return cmp.Compare(a.UID, b.UID) })
	return issue(j, input, pods)
}

func (j *joiner) issueNodes(input sourceInput, data []nodeRow) (*observation[nodeRow], error) {
	if len(data) > j.policy.MaxNodes {
		return nil, ErrLimits
	}
	if err := validateInput(input, j.policy.Nodes); err != nil {
		return nil, err
	}
	nodes := slices.Clone(data)
	names, uids := map[string]bool{}, map[string]bool{}
	for _, node := range nodes {
		if !required(node.UID, node.Name) || !optional(node.BootID) || names[node.Name] || uids[node.UID] {
			return nil, ErrInvalidRows
		}
		names[node.Name], uids[node.UID] = true, true
	}
	slices.SortFunc(nodes, func(a, b nodeRow) int { return cmp.Compare(a.UID, b.UID) })
	return issue(j, input, nodes)
}

func (j *joiner) issueBindings(input sourceInput, data []bindingRow) (*observation[bindingRow], error) {
	if j.policy.Runtime == (sourceScope{}) {
		return nil, ErrScope
	}
	if len(data) > j.policy.MaxBindings {
		return nil, ErrLimits
	}
	if err := validateInput(input, j.policy.Runtime); err != nil {
		return nil, err
	}
	rows := slices.Clone(data)
	for _, row := range rows {
		if !required(row.ClusterUID, row.PodUID, row.NodeUID, row.BootID, row.ContainerID) || !optional(row.Slot) ||
			!row.Window.valid() || row.Window.ObservedAt > input.Window.ObservedAt {
			return nil, ErrInvalidRows
		}
	}
	slices.SortFunc(rows, func(a, b bindingRow) int {
		return cmp.Or(cmp.Compare(a.ClusterUID, b.ClusterUID), cmp.Compare(a.PodUID, b.PodUID), cmp.Compare(a.Slot, b.Slot),
			cmp.Compare(a.NodeUID, b.NodeUID), cmp.Compare(a.BootID, b.BootID), cmp.Compare(a.ContainerID, b.ContainerID),
			cmp.Compare(a.Window.StartedAt, b.Window.StartedAt), cmp.Compare(a.Window.ObservedAt, b.Window.ObservedAt),
			cmp.Compare(a.Window.ExpiresAt, b.Window.ExpiresAt), cmp.Compare(onlineOrder(a.AgentOnline), onlineOrder(b.AgentOnline)))
	})
	return issue(j, input, rows)
}

func onlineOrder(online bool) int {
	if online {
		return 1
	}
	return 0
}

func validateInput(input sourceInput, want sourceScope) error {
	switch {
	case input.Scope != want:
		return ErrScope
	case !input.Complete:
		return ErrIncomplete
	case input.Generation == 0 || want.Kind == "bindings" && input.ResourceVersion != "" ||
		want.Kind != "bindings" && !validResourceVersion(input.ResourceVersion):
		return ErrInvalidRows
	case !input.Window.valid():
		return ErrStale
	default:
		return nil
	}
}

func validResourceVersion(s string) bool {
	return s != "" && len(s) <= 4096 && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func issue[T any](j *joiner, input sourceInput, rows []T) (*observation[T], error) {
	// Normalize nil and empty inputs to one representation.
	if rows == nil {
		rows = []T{}
	}
	digest := input.OriginalDigest
	if digest == "" {
		var err error
		digest, err = canonicalDigest(rows)
		if err != nil {
			return nil, err
		}
	}
	scope := input.Scope
	return &observation[T]{issuer: j, rows: rows, source: SourceVector{
		Kind: scope.Kind, SourceID: scope.SourceID, Reader: scope.Reader, Epoch: scope.Epoch,
		ClusterUID: scope.ClusterUID, Enrollment: scope.Enrollment, EndpointID: scope.Endpoint,
		Namespace: scope.Namespace, Selector: scope.Selector, IntentRevision: scope.IntentRevision,
		Generation: input.Generation, ResourceVersion: input.ResourceVersion, ContentDigest: digest,
		Window: input.Window, OriginalWindow: input.OriginalWindow, Tenant: scope.Tenant,
		IntentDigest: scope.IntentDigest, TrustRevision: scope.TrustRevision, NodeUID: scope.NodeUID, BootID: scope.BootID,
	}}, nil
}

func canonicalDigest(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("vetomesh-roster-json-v1\x00"), data...))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (w ObservationWindow) valid() bool {
	return w.StartedAt != 0 && w.StartedAt <= w.ObservedAt && w.ObservedAt < w.ExpiresAt
}

func (w ObservationWindow) validUntil(maxAge uint64) uint64 {
	if w.ExpiresAt-w.StartedAt <= maxAge {
		return w.ExpiresAt
	}
	return w.StartedAt + maxAge
}

func (w ObservationWindow) current(now, maxAge uint64) bool {
	return w.valid() && w.ObservedAt <= now && now < w.validUntil(maxAge)
}

func validSelector(s string) bool {
	return len(s) <= 1024 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

func optional(s string) bool { return s == "" || required(s) }

func required(values ...string) bool {
	for _, value := range values {
		if value == "" || len(value) > 1024 || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
			return false
		}
	}
	return true
}
