package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

const componentWindow = 10 * time.Second

var componentUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type componentEnrollment struct {
	Version        string    `json:"version"`
	ArtifactKind   string    `json:"artifactKind"`
	TenantID       string    `json:"tenantId"`
	ClusterUID     string    `json:"clusterUid"`
	Node           string    `json:"node"`
	NodeUID        string    `json:"nodeUid"`
	BootID         string    `json:"bootId"`
	Namespace      string    `json:"namespace"`
	Pod            string    `json:"pod"`
	PodUID         string    `json:"podUid"`
	Slot           string    `json:"slot"`
	ContainerID    string    `json:"containerId"`
	ManifestDigest string    `json:"manifestDigest"`
	PID            int32     `json:"pid"`
	StartTicks     uint64    `json:"startTicks"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Kubernetes     struct {
		Origin          string `json:"origin"`
		CAPEM           []byte `json:"caPem"`
		ServerKeyDigest string `json:"serverKeyDigest"`
		Token           string `json:"token"`
	} `json:"kubernetes"`
	CRI         componentCRIEnrollment          `json:"cri"`
	Mapped      *mappedComponentEnrollment      `json:"mapped,omitempty"`
	DirectImage *directComponentImageEnrollment `json:"directImage,omitempty"`
	Vendor      struct {
		inventory.ComponentVendorScope
		PublicKey       []byte `json:"publicKey"`
		StatementPath   string `json:"statementPath"`
		StatementDigest string `json:"statementDigest"`
	} `json:"vendor"`
}

type componentAPIState struct{ nodeRV, podRV, manifestDigest, imageID string }

// ReadRunningComponent performs one bounded, read-only observation under the
// root-owned local enrollment. It grants no operation, rollout or fleet authority.
func ReadRunningComponent(ctx context.Context, path string) (RunningComponentResult, error) {
	return readRunningComponent(ctx, path, nil)
}

func readRunningComponent(ctx context.Context, path string, acquired func(componentEnrollment, *componentProcess, componentCRIState, RunningComponentResult, time.Time) error) (RunningComponentResult, error) {
	input, err := readPrivateEnrollment(path, true)
	var e componentEnrollment
	if err != nil || !componentJSON(input, &e, true) || e.Version != "v1alpha1" {
		return UnknownRunningComponent("INVALID_ENROLLMENT"), errors.New("invalid root-owned running-component enrollment")
	}
	unknown := UnknownRunningComponent
	switch e.ArtifactKind {
	case inventory.ExecutableArtifact:
		if e.Mapped != nil {
			return unknown("INVALID_ENROLLMENT"), errors.New("invalid root-owned running-component enrollment")
		}
	case inventory.SharedObjectArtifact:
		unknown = unknownMappedComponent
		if e.DirectImage != nil {
			return unknown("INVALID_ENROLLMENT"), errors.New("invalid root-owned running-component enrollment")
		}
		if os.Geteuid() == 0 || e.Mapped == nil || !e.Mapped.valid() {
			return unknown("MOUNT_PROVENANCE_UNAVAILABLE"), nil
		}
		if goruntime.GOARCH != "amd64" && goruntime.GOARCH != "arm64" {
			return unknown("UNSUPPORTED_ARCHITECTURE"), nil
		}
	default:
		return UnknownRunningComponent("UNSUPPORTED_ARTIFACT_KIND"), nil
	}
	if !e.valid() {
		return unknown("INVALID_ENROLLMENT"), errors.New("invalid root-owned running-component enrollment")
	}
	if e.Vendor.Architecture != goruntime.GOARCH {
		return unknown("UNSUPPORTED_ARCHITECTURE"), nil
	}
	start := time.Now()
	if !start.UTC().Before(e.ExpiresAt) {
		return unknown("STALE_ENROLLMENT"), nil
	}
	ctx, cancel := context.WithTimeout(ctx, componentWindow)
	defer cancel()
	vendor, err := readPrivateEnrollment(e.Vendor.StatementPath, true)
	if err != nil {
		return unknown("VENDOR_EVIDENCE_UNAVAILABLE"), nil
	}
	var builds inventory.VerifiedComponentBuilds
	var direct directComponentImage
	var ok bool
	switch {
	case e.DirectImage != nil:
		if e.CRI.RuntimeVersion != directComponentRuntime || goruntime.GOARCH != "amd64" {
			return unknown("DIRECT_IMAGE_PROFILE_UNSUPPORTED"), nil
		}
		direct, ok = e.DirectImage.load(e.ManifestDigest, e.Vendor.Architecture)
		if !ok {
			return unknown("DIRECT_IMAGE_EVIDENCE_UNAVAILABLE"), nil
		}
		builds, ok = inventory.VerifyDirectComponentVendor(vendor, e.Vendor.PublicKey, e.Vendor.StatementDigest,
			e.DirectImage.Reference, direct.configDigest, e.Vendor.ComponentVendorScope, start.UTC())
	case e.Mapped != nil:
		builds, ok = inventory.VerifyMappedComponentVendor(vendor, e.Vendor.PublicKey, e.Vendor.StatementDigest, e.ManifestDigest, e.Mapped.ImageDigest, e.Vendor.ComponentVendorScope, start.UTC())
	default:
		builds, ok = inventory.VerifyComponentVendor(vendor, e.Vendor.PublicKey, e.Vendor.StatementDigest, e.ManifestDigest, e.Vendor.ComponentVendorScope, start.UTC())
	}
	if !ok {
		return unknown("VENDOR_EVIDENCE_UNVERIFIED_OR_STALE"), nil
	}
	boot, err := capabilities.LocalBootID()
	if err != nil || boot != e.BootID {
		return unknown("BOOT_IDENTITY_UNAVAILABLE"), nil
	}
	api, err := e.componentAPI(ctx)
	if err != nil {
		return unknown("KUBERNETES_IDENTITY_UNAVAILABLE"), nil
	}
	runtimeView, err := e.componentCRI(ctx, direct)
	if err != nil || runtimeView.manifestDigest != api.manifestDigest {
		return unknown("CRI_IDENTITY_UNAVAILABLE"), nil
	}
	procStart := time.Now()
	proc, err := openComponentProcess(e)
	if err != nil {
		return unknown("PROCESS_IDENTITY_UNAVAILABLE"), nil
	}
	defer proc.close()
	var artifact string
	var mapped *componentMount
	var witness *componentMountWitness
	var mappings []componentMapping
	var mountEvidence *ObservedComponentMount
	if e.Mapped == nil {
		if e.DirectImage != nil && !proc.directComponentExecutable() {
			return unknown("EXECUTABLE_PLATFORM_UNVERIFIED"), nil
		}
		artifact, err = proc.digest(ctx)
		if err != nil || !proc.current() {
			return unknown("EXECUTABLE_UNAVAILABLE_OR_CHANGED"), nil
		}
	} else {
		mapped, err = openComponentMount(e.Mapped.MountRoot, e.Mapped.Member)
		if err != nil {
			return unknown("MOUNT_PROVENANCE_UNAVAILABLE"), nil
		}
		defer mapped.close()
		mappings, err = proc.mappedMember(mapped)
		if err != nil || !proc.current() {
			return unknown("MAPPING_UNAVAILABLE_OR_AMBIGUOUS"), nil
		}
		witness, err = openComponentMountWitness(ctx, input, e, mapped)
		if err != nil {
			return unknown("MOUNT_PROVENANCE_UNAVAILABLE"), nil
		}
		defer witness.conn.Close()
		artifact, err = hashComponentFile(ctx, mapped.member, mapped.memberSize)
		if err != nil || artifact != witness.proof.MemberDigest || !mappedELF(mapped, mappings) {
			return unknown("MAPPED_ARTIFACT_UNVERIFIED"), nil
		}
	}
	latestAPI, apiErr := e.componentAPI(ctx)
	latestRuntime, criErr := e.componentCRI(ctx, direct)
	if apiErr != nil || criErr != nil || latestAPI != api || latestRuntime != runtimeView {
		return unknown("WORKLOAD_IDENTITY_CHANGED"), nil
	}
	if witness != nil {
		mountEvidence = witness.confirm()
		if mountEvidence == nil || !mapped.current(mountEvidence.DiskSequence) {
			return unknown("MOUNT_PROVENANCE_CHANGED"), nil
		}
	}
	currentConfig, configErr := readPrivateEnrollment(path, true)
	currentVendor, vendorErr := readPrivateEnrollment(e.Vendor.StatementPath, true)
	if configErr != nil || vendorErr != nil || !bytes.Equal(input, currentConfig) || !bytes.Equal(vendor, currentVendor) {
		return unknown("ENROLLMENT_OR_VENDOR_EVIDENCE_CHANGED"), nil
	}
	if e.DirectImage != nil {
		again, ok := e.DirectImage.load(e.ManifestDigest, e.Vendor.Architecture)
		if !ok || again != direct {
			return unknown("DIRECT_IMAGE_EVIDENCE_CHANGED"), nil
		}
	}
	boot, err = capabilities.LocalBootID()
	if err != nil || boot != e.BootID || !proc.current() {
		return unknown("PROCESS_OR_BOOT_CHANGED"), nil
	}
	observed := procStart.UTC()
	expires := earlier(earlier(e.ExpiresAt, builds.ExpiresAt()), start.UTC().Add(componentWindow))
	if witness != nil {
		expires = earlier(expires, witness.proof.ExpiresAt)
		current, err := proc.mappedMember(mapped)
		if err != nil || !slices.Equal(mappings, current) || !proc.current() {
			return unknown("MAPPING_CHANGED"), nil
		}
		if !mapped.current(witness.proof.DiskSequence) || !witness.proof.fresh() {
			return unknown("MOUNT_PROVENANCE_CHANGED"), nil
		}
	}
	now := time.Now()
	if ctx.Err() != nil || now.Before(procStart) || now.UTC().Before(observed) || !now.UTC().Before(expires) ||
		!now.Before(start.Add(expires.Sub(start.UTC()))) {
		return unknown("OBSERVATION_EXPIRED"), nil
	}
	result := unknown("ARTIFACT_NOT_DECLARED_BY_VENDOR")
	result.Target = &ObservedComponentTarget{
		TenantID: e.TenantID, ClusterUID: e.ClusterUID, APIServerKey: e.Kubernetes.ServerKeyDigest, NodeUID: e.NodeUID, BootID: e.BootID, PodUID: e.PodUID,
		Slot: e.Slot, ContainerID: e.ContainerID, SandboxID: e.CRI.SandboxID, ManifestDigest: e.ManifestDigest, PID: e.PID, StartTicks: e.StartTicks,
	}
	if e.DirectImage != nil {
		result.Target.ManifestDigest = ""
		result.ImageEvidence = &ObservedDirectComponentImage{
			Binding: "DIRECT_REQUEST_AND_RUNTIME_CONFIG", RequestedImage: e.DirectImage.Reference,
			RuntimeRequestedImage: runtimeView.requestedImage, KubernetesImageID: api.imageID, RuntimeImageRef: runtimeView.imageRef,
			RuntimeConfigDigest: runtimeView.configDigest, Platform: "linux/amd64",
		}
	}
	result.VendorScope = &e.Vendor.ComponentVendorScope
	result.VendorStatementDigest = e.Vendor.StatementDigest
	if witness == nil {
		result.ExecutableDigest = artifact
	} else {
		result.SharedObjectDigest = artifact
		result.MountEvidence = mountEvidence
	}
	age := now.Sub(procStart).Milliseconds()
	result.ObservedAt, result.ExpiresAt, result.AgeMillis = &observed, &expires, &age
	if build, ok := builds.Evaluate(artifact, now.UTC()); ok {
		result.Build, result.State, result.Reason = &build, build.State, "VERIFIED_RUNNING_COMPONENT"
	}
	if acquired != nil {
		if e.DirectImage == nil || result.Build == nil || !proc.current() {
			return result, errors.New("current directly pinned component is unavailable")
		}
		if err := acquired(e, proc, runtimeView, result, start.Add(expires.Sub(start.UTC()))); err != nil {
			return result, err
		}
	}
	return result, nil
}

func (e componentEnrollment) valid() bool {
	id, containerd := strings.CutPrefix(e.ContainerID, "containerd://")
	return exactToken(e.TenantID) && componentUUID.MatchString(e.ClusterUID) && componentUUID.MatchString(e.NodeUID) &&
		componentUUID.MatchString(e.BootID) && componentUUID.MatchString(e.PodUID) &&
		len(validation.IsDNS1123Subdomain(e.Node)) == 0 && len(validation.IsDNS1123Subdomain(e.Pod)) == 0 &&
		len(validation.IsDNS1123Label(e.Namespace)) == 0 && len(validation.IsDNS1123Label(e.Slot)) == 0 &&
		containerd && criID.MatchString(id) && capabilityDigest.MatchString(e.ManifestDigest) && e.PID > 0 && e.StartTicks > 0 &&
		!e.ExpiresAt.IsZero() && e.ExpiresAt.Location() == time.UTC && e.Vendor.ComponentVendorScope.Valid()
}

func (e componentEnrollment) componentAPI(ctx context.Context) (componentAPIState, error) {
	k := e.Kubernetes
	origin, err := enrolledHTTPSOrigin(k.Origin)
	if err != nil || !readerBearerToken(k.Token) || !capabilityDigest.MatchString(k.ServerKeyDigest) {
		return componentAPIState{}, errScope
	}
	roots, err := enrolledAPIRoots(k.CAPEM)
	if err != nil {
		return componentAPIState{}, err
	}
	get := func(path string, dst any) error {
		client := newKubeReader(origin, path, k.Token, roots)
		transport := client.Transport.(*kubeReaderTransport).transport
		transport.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || fmt.Sprintf("sha256:%x", sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)) != k.ServerKeyDigest {
				return errScope
			}
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Origin+path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errScope
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(body) > 1<<20 || !componentJSON(body, dst, false) {
			return errScope
		}
		return nil
	}
	var node registryNode
	var pod registryPod
	if get("/api/v1/nodes/"+e.Node, &node) != nil || get("/api/v1/namespaces/"+e.Namespace+"/pods/"+e.Pod, &pod) != nil ||
		node.Kind != "Node" || node.APIVersion != "v1" || node.Meta.Name != e.Node || node.Meta.Namespace != "" ||
		string(node.Meta.UID) != e.NodeUID || node.Meta.DeletionTimestamp != nil || node.Status.Info.BootID != e.BootID || !exactToken(node.Meta.ResourceVersion) ||
		pod.Kind != "Pod" || pod.APIVersion != "v1" || pod.Meta.Name != e.Pod || pod.Meta.Namespace != e.Namespace ||
		string(pod.Meta.UID) != e.PodUID || pod.Meta.DeletionTimestamp != nil || pod.Spec.Node != e.Node ||
		pod.Status.Phase != "Running" || !exactToken(pod.Meta.ResourceVersion) {
		return componentAPIState{}, errScope
	}
	ready, declared, running := 0, 0, 0
	var imageID string
	if e.DirectImage != nil && (node.Status.Info.Architecture != e.Vendor.Architecture || node.Status.Info.OperatingSystem != "linux") {
		return componentAPIState{}, errScope
	}
	for _, condition := range node.Status.Conditions {
		if condition.Type == "Ready" {
			if condition.Status != "True" {
				return componentAPIState{}, errScope
			}
			ready++
		}
	}
	for _, spec := range pod.Spec.Containers {
		if spec.Name == e.Slot {
			if e.DirectImage != nil && spec.Image != e.DirectImage.Reference {
				return componentAPIState{}, errScope
			}
			declared++
		}
	}
	for _, status := range pod.Status.Containers {
		if status.Name == e.Slot {
			state, ok := status.State["running"].(map[string]any)
			if !ok || state == nil || len(status.State) != 1 || status.ID != e.ContainerID || imageManifest(status.Image) != e.ManifestDigest {
				return componentAPIState{}, errScope
			}
			if e.DirectImage != nil {
				if strings.TrimPrefix(status.Image, "docker-pullable://") != e.DirectImage.Reference {
					return componentAPIState{}, errScope
				}
				imageID = status.Image
			}
			running++
		}
	}
	if ready != 1 || declared != 1 || running != 1 {
		return componentAPIState{}, errScope
	}
	return componentAPIState{node.Meta.ResourceVersion, pod.Meta.ResourceVersion, e.ManifestDigest, imageID}, nil
}

func componentJSON(raw []byte, out any, closed bool) bool {
	options := []kjson.StrictOption{kjson.DisallowDuplicateFields}
	if closed {
		options = append(options, kjson.DisallowUnknownFields)
	}
	issues, err := kjson.UnmarshalStrict(raw, out, options...)
	return err == nil && len(issues) == 0
}
