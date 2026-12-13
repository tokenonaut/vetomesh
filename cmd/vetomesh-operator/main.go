// Command vetomesh-operator previews bindings for a selected deployment.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	kjson "sigs.k8s.io/json"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runContext(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readJSON(r io.Reader, dst any) error {
	doc, err := scenario.Read(r, scenario.JSON)
	if err != nil {
		return err
	}
	problems, err := kjson.UnmarshalStrict(doc.JSON(), dst)
	if err != nil {
		return err
	}
	return errors.Join(problems...)
}

func readInput(path string, dst any) error {
	data, err := oci.ReadSidecar(path, scenario.MaxInputBytes)
	if err != nil {
		return err
	}
	return readJSON(bytes.NewReader(data), dst)
}

func lookup(ctx context.Context, origin string, want catalog.Release) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!(u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return errors.New("catalog requires an HTTPS origin or numeric loopback HTTP origin")
	}
	u.Path = "/v1/release"
	u.RawQuery = url.Values{"scenarioId": {want.ScenarioID}, "repository": {want.Repository}, "digest": {want.Digest}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("catalog lookup returned HTTP %d", res.StatusCode)
	}
	const maxBytes = 4096
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	var got catalog.Release
	if err != nil || len(raw) > maxBytes || readJSON(bytes.NewReader(raw), &got) != nil || got != want {
		return errors.New("catalog did not return the exact pinned release")
	}
	return nil
}

func run(args []string, out io.Writer) error {
	return runContext(context.Background(), args, out)
}

type previewOptions struct {
	origin, scenarioID, policy, publisher, attestation string
	ref                                                trust.BundleRef
	channels                                           channelOptions
}

func runContext(ctx context.Context, args []string, out io.Writer) error {
	return runOperator(ctx, args, out, openProjectorAuthority)
}

func runOperator(ctx context.Context, args []string, out io.Writer, openAuthority projectorAuthorityOpener) error {
	if len(args) > 0 && args[0] == "publish-observe-audit" {
		return publishObserveAudit(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "assess-observe-fleet" {
		return assessObserveFleet(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "observe-replacement" {
		return observeReplacement(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "agent-presence" {
		return agentPresence(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "expected-roster" {
		return expectedRoster(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "qualify-target" {
		return qualifyTarget(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "init-channel-state" {
		return initializeChannelState(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "rollout-history" {
		return rolloutHistory(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "binding-authority" {
		return bindingAuthorityCommand(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "coverage" {
		return administrativeCoverage(ctx, args[1:], out)
	}
	continuous := len(args) > 0 && args[0] == "reconcile-bindings"
	if len(args) == 0 || (args[0] != "preview" && args[0] != "reconcile" && args[0] != "write-binding" && !continuous) {
		return errors.New("usage: vetomesh-operator {preview|reconcile|expected-roster|agent-presence|publish-observe-audit|assess-observe-fleet|observe-replacement|qualify-target|reconcile-bindings|write-binding|binding-authority|rollout-history|coverage} --help")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	var deploymentPath, kubeAPI, namespace, name, ca, token, enrollment, authorities, writeState string
	var runtime targetFlags
	if args[0] == "preview" {
		flags.StringVar(&deploymentPath, "deployment", "", "authorized MitigationDeployment JSON export")
	} else {
		flags.StringVar(&kubeAPI, "kube-api", "", "Kubernetes API HTTPS origin")
		flags.StringVar(&namespace, "namespace", "", "namespace of the selected MitigationDeployment")
		flags.StringVar(&name, "name", "", "name of the selected MitigationDeployment")
		flags.StringVar(&ca, "kube-ca", "", "Kubernetes API CA PEM file")
		flags.StringVar(&token, "kube-token", "", "Kubernetes bearer token file")
		flags.StringVar(&enrollment, "enrollment", "", "administrator enrollment for live Kubernetes observations")
	}
	if args[0] == "write-binding" || continuous {
		flags.StringVar(&authorities, "write-authorities", "", "administrator pins for the independent approval and recovery fence ConfigMaps")
		flags.StringVar(&writeState, "write-state-dir", "", "existing private durable Linux directory shared by all writer invocations")
	}
	if args[0] == "reconcile" || continuous {
		runtime.register(flags)
	}
	viewPath := flags.String("view", "", "administrator-prepared observations JSON file")
	var opts previewOptions
	flags.StringVar(&opts.origin, "catalog", "", "catalog service origin")
	flags.StringVar(&opts.scenarioID, "scenario-id", "", "independently selected scenario ID")
	flags.StringVar(&opts.ref.Repository, "repository", "", "pinned registry host and repository")
	flags.StringVar(&opts.ref.Layout, "layout", "", "local OCI layout (default: remote registry)")
	flags.StringVar(&opts.policy, "policy", "", "administrator trust policy file")
	flags.StringVar(&opts.publisher, "publisher", "", "publisher envelope file")
	flags.StringVar(&opts.attestation, "attestation", "", "validation attestation envelope file")
	opts.channels.flags(flags)
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || opts.origin == "" || opts.policy == "" || (opts.publisher == "") != (opts.attestation == "") ||
		scenario.ValidateDefinition("Identifier", opts.scenarioID) != nil {
		return errors.New("missing or invalid operator arguments (see --help)")
	}
	if _, err := location.Parse(opts.ref.Repository); err != nil {
		return err
	}
	if args[0] == "write-binding" || continuous {
		if authorities == "" || writeState == "" || enrollment == "" || *viewPath != "" {
			return errors.New(args[0] + " requires --write-authorities, --write-state-dir and --enrollment with live Kubernetes input")
		}
		var proof *targetInput
		if continuous && runtime.configured() {
			input, err := runtime.load(enrollment, ca, token)
			if err != nil {
				return err
			}
			proof = &input
		}
		writer, err := proof.kubernetesIntent(kubeAPI, namespace, name, ca, token)
		if err != nil {
			return err
		}
		if continuous {
			return reconcileBindings(ctx, out, writer, opts, namespace, name, enrollment, authorities, writeState, openAuthority, proof)
		}
		return writeBinding(ctx, out, writer, opts, enrollment, authorities, writeState, openAuthority)
	}
	if args[0] == "reconcile" {
		if (*viewPath == "") == (enrollment == "") {
			return errors.New("reconcile requires either --enrollment or --view")
		}
		observations := observationInput{viewPath: *viewPath, enrollmentPath: enrollment}
		if runtime.configured() {
			if enrollment == "" {
				return errors.New("runtime reconciliation requires administrator --enrollment")
			}
			input, err := runtime.load(enrollment, ca, token)
			if err != nil {
				return err
			}
			observations.enrollment, observations.pinnedEnrollment, observations.runtime = input.enrollment, input.pinnedEnrollment, &input
		} else if enrollment != "" {
			data, err := oci.ReadSidecar(enrollment, scenario.MaxInputBytes)
			if err != nil || readJSON(bytes.NewReader(data), &observations.enrollment) != nil || observations.enrollment.Validate() != nil {
				return errors.New("invalid Kubernetes observations enrollment")
			}
			observations.pinnedEnrollment = data
		}
		intent, err := observations.runtime.kubernetesIntent(kubeAPI, namespace, name, ca, token)
		if err != nil {
			return err
		}
		return reconcile(ctx, intent, opts, observations, namespace, name, out)
	}
	if deploymentPath == "" || *viewPath == "" {
		return errors.New("preview requires --deployment and --view")
	}
	var d api.MitigationDeployment
	if err := readInput(deploymentPath, &d); err != nil {
		return fmt.Errorf("deployment: %w", err)
	}
	var v operator.PreparedView
	if err := readInput(*viewPath, &v); err != nil {
		return fmt.Errorf("prepared view: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	selected, err := opts.resolve(ctx, &d)
	if err != nil {
		return err
	}
	snapshot, err := opts.snapshot(ctx, selected)
	if err != nil {
		return err
	}
	bundle, err := opts.verify(ctx, selected, snapshot)
	if err != nil {
		return err
	}
	selected.evidenceID = snapshot.evidenceID
	currentTrust, err := opts.snapshot(ctx, selected)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil || !sameTrust(snapshot, currentTrust) {
		return errors.New("release trust inputs changed during verification")
	}
	if err := opts.revalidateChannel(ctx, &d, selected); err != nil {
		return err
	}
	return opts.publishPreparedPreview(ctx, out, d, v, selected, bundle, snapshot)
}

func (o previewOptions) publishPreparedPreview(ctx context.Context, out io.Writer, d api.MitigationDeployment, v operator.PreparedView, selected releaseSelection, bundle domain.VerifiedBundle, verified releaseTrustSnapshot) error {
	plan, err := operator.Preview(d, v, o.scenarioID, bundle, selected.resolutions()...)
	if err != nil {
		return err
	}
	report := reportPlan("PREPARED_OBSERVATIONS", plan, bundle.Reference().GetDigest())
	selected.annotate(&report)
	validity := selected.publicationValidity(bundle, v.Target.ExpiresAt)
	validUntil, err := validity.admit(ctx, func() error { return o.confirmPublication(ctx, selected, verified) })
	if err != nil {
		return err
	}
	if selected.channel != nil || selected.evidenceID != "" {
		report.ValidUntil = validUntil
	}
	return json.NewEncoder(out).Encode(report)
}

func (o previewOptions) verify(ctx context.Context, selected releaseSelection, snapshot releaseTrustSnapshot) (domain.VerifiedBundle, error) {
	ref := selected.ref
	if selected.channel == nil {
		want := catalog.Release{ScenarioID: o.scenarioID, Repository: ref.Repository, Digest: ref.Digest}
		if o.usesCatalogEvidence() {
			raw, err := o.readCatalogJSON(ctx, "/v1/release", releaseQuery(want), 4096)
			if err != nil {
				return domain.VerifiedBundle{}, err
			}
			var got catalog.Release
			if readJSON(bytes.NewReader(raw), &got) != nil || got != want {
				return domain.VerifiedBundle{}, errors.New("catalog did not return the exact pinned release")
			}
		} else if err := lookup(ctx, o.origin, want); err != nil {
			return domain.VerifiedBundle{}, err
		}
	}
	if ref.Layout != "" {
		return trust.VerifyBundle(ref, snapshot.TrustSnapshot)
	}
	return trust.VerifyRemoteBundle(ctx, ref, snapshot.TrustSnapshot)
}

type planReport struct {
	Source                string          `json:"source"`
	BindingAction         operator.Action `json:"bindingAction,omitempty"`
	Policy                string          `json:"policy,omitempty"`
	Generation            uint64          `json:"deploymentGeneration,omitempty"`
	Target                string          `json:"target,omitempty"`
	TargetGeneration      uint64          `json:"targetGeneration,omitempty"`
	IntentDigest          string          `json:"intentDigest,omitempty"`
	ReleaseDigest         string          `json:"releaseDigest,omitempty"`
	ReleaseEvidenceID     string          `json:"releaseEvidenceId,omitempty"`
	ChannelID             string          `json:"channelId,omitempty"`
	ChannelSequence       string          `json:"channelSequence,omitempty"`
	ChannelEnvelopeDigest string          `json:"channelEnvelopeDigest,omitempty"`
	ChannelExpiresAt      string          `json:"channelExpiresAt,omitempty"`
	ValidUntil            string          `json:"validUntil,omitempty"`
	KubernetesWrite       string          `json:"kubernetesWrite"`
	NodeState             string          `json:"nodeState"`
	ActivationAuthorized  bool            `json:"activationAuthorized"`
}

func reportPlan(source string, plan operator.Decision, digest string) planReport {
	return planReport{
		Source: source, BindingAction: plan.Action,
		Policy: plan.Intent.Policy, Generation: plan.Intent.Generation,
		Target: plan.Intent.Target, TargetGeneration: plan.Intent.TargetGeneration,
		IntentDigest: plan.Intent.Digest, ReleaseDigest: digest,
		KubernetesWrite: "NOT_ATTEMPTED", NodeState: "UNKNOWN", ActivationAuthorized: false,
	}
}
