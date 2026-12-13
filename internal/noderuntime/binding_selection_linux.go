package noderuntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

var errSelection = errors.New("enrolled binding selection is unavailable or changed")
var uuidText = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// BindingAgentConfig is the root-installed selection for one observation. The Kubernetes
// credential needs only GET on the named Binding. PrimaryKey contains public bytes.
type BindingAgentConfig struct {
	Version, Origin, Token                                          string
	KubernetesCA, PrimaryKey                                        []byte
	Namespace, Name, BindingUID, Deployment, DeploymentUID          string
	Tenant, ClusterUID, NodeUID, BootID, PodUID, ContainerID, Owner string
	ReleaseDigest, ApprovalPolicy, CompatibilityID                  string
	BindingGeneration                                               int64
	DesiredGeneration                                               uint64
	Fence, Recovery, JournalGeneration                              *domain.UInt64
}

type bindingAgent struct {
	cfg       BindingAgentConfig
	client    *http.Client
	path      string
	serverUID uint32
	current   func() bool
	clock     func() (time.Time, int64, string, error)
}

func newBindingAgent(c BindingAgentConfig) (*bindingAgent, error) {
	origin, err := url.Parse(c.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		c.Version != "v1alpha1" || c.Token == "" || strings.ContainsAny(c.Token, " \t\r\n") ||
		len(validation.IsDNS1123Label(c.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(c.Name)) != 0 || len(validation.IsDNS1123Subdomain(c.Deployment)) != 0 ||
		!uuidText.MatchString(c.BindingUID) || !uuidText.MatchString(c.DeploymentUID) || !uuidText.MatchString(c.ClusterUID) ||
		!tetragon.ValidObservationTarget(c.Owner, c.NodeUID, c.BootID, c.PodUID, c.ContainerID) || !signatures.ValidEd25519Key(c.PrimaryKey) ||
		c.Tenant == "" || c.ApprovalPolicy == "" || c.CompatibilityID == "" || !shaPattern.MatchString(c.ReleaseDigest) ||
		c.BindingGeneration <= 0 || c.DesiredGeneration == 0 || c.Fence == nil || *c.Fence == 0 || c.Recovery == nil || c.JournalGeneration == nil {
		return nil, errSelection
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.KubernetesCA) {
		return nil, errSelection
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableCompression: true, MaxResponseHeaderBytes: 32768, IdleConnTimeout: 5 * time.Second}
	return &bindingAgent{cfg: c, path: socketPath(false), clock: nodeClock, client: &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func installedBindingAgent() (*bindingAgent, error) {
	raw, err := nodeinstall.Read("node-binding-agent.json")
	if err != nil {
		return nil, errSelection
	}
	var c BindingAgentConfig
	if issues, err := kjson.UnmarshalStrict(raw, &c); err != nil || len(issues) != 0 {
		return nil, errSelection
	}
	a, err := newBindingAgent(c)
	if err != nil {
		return nil, err
	}
	a.current = func() bool {
		next, err := nodeinstall.Read("node-binding-agent.json")
		return err == nil && bytes.Equal(raw, next)
	}
	return a, nil
}

// BindingSelection is the v1 signature input. Kubernetes resourceVersion is
// separately rechecked before dispatch so status-only writes preserve transaction identity.
type BindingSelection struct {
	Version, Namespace, Name, UID, Deployment, Tenant, Owner, CompatibilityID string
	Generation                                                                int64
	DesiredGeneration                                                         uint64
	ApprovalDigest                                                            string
	Workload                                                                  inventory.TargetKey
	JournalGeneration                                                         domain.UInt64
	Spec                                                                      api.MitigationBindingSpec
}

type bindingRead struct {
	selection                                 BindingSelection
	resourceVersion, digest, transaction, key string
	localUntil                                time.Time
	status                                    json.RawMessage
}

func (a *bindingAgent) read(ctx context.Context) (bindingRead, error) {
	c := a.cfg
	if !a.current() {
		return bindingRead{}, errSelection
	}
	path := "/apis/" + api.SchemeGroupVersion.String() + "/namespaces/" + c.Namespace + "/mitigationbindings/" + c.Name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Origin+path, nil)
	if err != nil {
		return bindingRead{}, errSelection
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return bindingRead{}, errSelection
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return bindingRead{}, errSelection
	}
	const limit = 512 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || !bindingauthority.CompleteSpec(raw) {
		return bindingRead{}, errSelection
	}
	var b api.MitigationBinding
	if issues, err := kjson.UnmarshalStrict(raw, &b); err != nil || len(issues) != 0 {
		return bindingRead{}, errSelection
	}
	s := b.Spec
	marker := b.Annotations[api.GroupName+"/binding-approval"]
	if b.APIVersion != api.SchemeGroupVersion.String() || b.Kind != "MitigationBinding" || b.Namespace != c.Namespace || b.Name != c.Name ||
		string(b.UID) != c.BindingUID || b.Generation != c.BindingGeneration || b.ResourceVersion == "" || b.ResourceVersion == "0" || len(b.ResourceVersion) > 256 || b.DeletionTimestamp != nil ||
		len(b.OwnerReferences) != 1 || b.Annotations[api.GroupName+"/pod-uid"] != c.PodUID || b.Annotations[api.GroupName+"/deployment-generation"] != strconv.FormatUint(c.DesiredGeneration, 10) ||
		!shaPattern.MatchString(marker) || string(s.DeploymentUID) != c.DeploymentUID || s.Node == nil ||
		s.Node.Message.GetClusterUid() != c.ClusterUID || s.Node.Message.GetNodeUid() != c.NodeUID || s.Node.Message.GetBootId() != c.BootID ||
		s.ScenarioDigest != c.ReleaseDigest || s.RequiredEffect != domain.Observe || s.AdaptationScope != domain.NodeRuntime || s.RestartAllowed || len(s.DependencyBindingUIDs) != 0 ||
		s.FencingEpoch != *c.Fence || s.RecoveryEpoch != *c.Recovery || uint64(s.ExpectedGeneration) >= c.DesiredGeneration ||
		!shaPattern.MatchString(s.IntentDigest) || !shaPattern.MatchString(s.PlanDigest) || !shaPattern.MatchString(s.TargetSnapshotDigest) ||
		!shaPattern.MatchString(s.AdapterDigest) || s.VariantID == "" || s.Authorization == nil || s.Budgets == nil {
		return bindingRead{}, errSelection
	}
	owner := b.OwnerReferences[0]
	auth := s.Authorization.Message
	expiry, err := time.Parse(time.RFC3339Nano, auth.GetExpiresAt())
	if owner.Kind != "MitigationDeployment" || owner.APIVersion != b.APIVersion || owner.Name != c.Deployment || string(owner.UID) != c.DeploymentUID || owner.Controller == nil || !*owner.Controller ||
		auth.GetPolicyId() != c.ApprovalPolicy || !uuidText.MatchString(auth.GetDecisionId()) || auth.GetDecisionId() == "00000000-0000-0000-0000-000000000000" || !shaPattern.MatchString(auth.GetDecisionDigest()) ||
		err != nil || s.NotAfter.IsZero() || s.NotAfter.After(expiry) {
		return bindingRead{}, errSelection
	}
	now, _, boot, err := a.clock()
	if err != nil || boot != c.BootID || s.NotAfter.Sub(now.UTC()) > time.Minute {
		return bindingRead{}, errSelection
	}
	selection := BindingSelection{Version: "binding-selection-v1", Namespace: c.Namespace, Name: c.Name, UID: c.BindingUID, Deployment: c.Deployment, Tenant: c.Tenant, Owner: c.Owner, CompatibilityID: c.CompatibilityID,
		Generation: b.Generation, DesiredGeneration: c.DesiredGeneration, ApprovalDigest: marker, Workload: inventory.WorkloadKey(c.ClusterUID, c.NodeUID, c.BootID, c.PodUID, c.ContainerID), JournalGeneration: *c.JournalGeneration, Spec: s}
	result, err := readBindingSelection(selection, b.ResourceVersion, now)
	var wire struct{ Status json.RawMessage }
	if json.Unmarshal(raw, &wire) != nil {
		return bindingRead{}, errSelection
	}
	result.status = wire.Status
	return result, err
}

func readBindingSelection(selection BindingSelection, resourceVersion string, now time.Time) (bindingRead, error) {
	body, err := json.Marshal(selection)
	if err != nil {
		return bindingRead{}, errSelection
	}
	digest := sum(body)
	id := sha256.Sum256([]byte("vetomesh/binding-activation/v1\n" + digest))
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	tx := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:16])
	return bindingRead{selection: selection, resourceVersion: resourceVersion, digest: digest,
		transaction: tx, key: "binding-" + digest[7:], localUntil: now.Add(selection.Spec.NotAfter.Time.Sub(now.UTC()))}, nil
}

func (r bindingRead) matches(p *planner.NodePlanData) bool {
	s := r.selection
	return p != nil && p.Candidate.Target == s.Workload && p.Tenant == s.Tenant && p.Owner == s.Owner && p.Slot == "target" &&
		p.IntentRevision == s.DesiredGeneration && p.IntentDigest == s.Spec.IntentDigest && p.Candidate.ReleaseDigest == s.Spec.ScenarioDigest &&
		p.Candidate.VariantID == s.Spec.VariantID && p.Candidate.Build.AdapterDigest == s.Spec.AdapterDigest && p.Candidate.CompatibilityID == s.CompatibilityID &&
		p.Candidate.Scope == domain.NodeRuntime && p.Candidate.Effect == domain.Observe && shaPattern.MatchString(p.PlanDigest)
}
