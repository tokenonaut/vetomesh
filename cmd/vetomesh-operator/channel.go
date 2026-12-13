package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

type channelOptions struct {
	policy, state, tenant, catalogCA string
}

func (o *channelOptions) flags(f *flag.FlagSet) {
	f.StringVar(&o.policy, "channel-policy", "", "administrator-pinned channel signer policy")
	f.StringVar(&o.state, "channel-state", "", "initialized durable consumer state directory")
	f.StringVar(&o.tenant, "channel-tenant", "", "administrator-enrolled tenant for signed channels")
	f.StringVar(&o.catalogCA, "catalog-ca", "", "optional trusted CA PEM for signed-channel HTTPS lookup")
}

func initializeChannelState(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("init-channel-state", flag.ContinueOnError)
	dir := flags.String("channel-state", "", "existing private empty directory")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *dir == "" || flags.NArg() != 0 {
		return errors.New("init-channel-state requires --channel-state DIR")
	}
	return channel.Initialize(ctx, *dir, time.Now())
}

type releaseSelection struct {
	ref        trust.BundleRef
	channel    *channelRead
	evidenceID string
}

type channelRead struct {
	channel.Resolution
	policyDigest [sha256.Size]byte
}

func (r releaseSelection) resolutions() []channel.Resolution {
	if r.channel == nil {
		return nil
	}
	return []channel.Resolution{r.channel.Resolution}
}

func (r releaseSelection) annotate(report *planReport) {
	report.ReleaseEvidenceID = r.evidenceID
	if r.channel != nil {
		report.ChannelID = r.channel.Scope().Channel
		report.ChannelSequence = r.channel.Sequence()
		report.ChannelEnvelopeDigest = r.channel.EnvelopeDigest()
		report.ChannelExpiresAt = r.channel.Expires().Format(time.RFC3339Nano)
	}
}

type publicationValidity struct{ wall, elapsed time.Time }

var errPublicationExpired = errors.New("publication evidence has expired")

func (r releaseSelection) publicationValidity(bundle domain.VerifiedBundle, bounds ...time.Time) publicationValidity {
	bounds = append(bounds, bundle.ValidUntil(), bundle.ElapsedDeadline())
	if r.channel != nil {
		bounds = append(bounds, r.channel.Expires())
	}
	return validityFrom(time.Now(), bounds)
}

func validityFrom(now time.Time, bounds []time.Time) publicationValidity {
	var result publicationValidity
	for i, bound := range bounds {
		wall := bound.UTC()
		elapsed := now.Add(bound.Sub(now))
		if i == 0 || wall.Before(result.wall) {
			result.wall = wall
		}
		if i == 0 || elapsed.Before(result.elapsed) {
			result.elapsed = elapsed
		}
	}
	return result
}

func (v publicationValidity) current(ctx context.Context, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	wallNow := now.UTC()
	if !wallNow.Before(v.wall) || !now.Before(v.elapsed) {
		return "", errPublicationExpired
	}
	// Project the remaining elapsed budget onto the current UTC clock.
	until := wallNow.Add(v.elapsed.Sub(now))
	if v.wall.Before(until) {
		until = v.wall
	}
	return until.Format(time.RFC3339Nano), nil
}

// admit checks again after the final trust and checkpoint reads have returned.
func (v publicationValidity) admit(ctx context.Context, confirm func() error) (string, error) {
	if err := confirm(); err != nil {
		return "", err
	}
	return v.current(ctx, time.Now())
}

func (o previewOptions) resolve(ctx context.Context, d *api.MitigationDeployment) (releaseSelection, error) {
	selection := releaseSelection{ref: o.ref}
	scenario := d.Spec.Scenario
	if err := scenario.Validate(); err != nil {
		return releaseSelection{}, err
	}
	if scenario.PinnedDigest != nil {
		selection.ref.Digest = *scenario.PinnedDigest
		return selection, nil
	}
	if o.channels.policy == "" || o.channels.state == "" || o.channels.tenant == "" || o.channels.tenant != d.Spec.TenantID {
		return releaseSelection{}, errors.New("signed channels require local pins, initialized state and an enrolled deployment tenant")
	}
	expected := channel.Scope{
		Tenant: o.channels.tenant, Channel: scenario.SignedChannel.ID, Scenario: o.scenarioID,
		Repository: selection.ref.Repository, ReleasePolicy: scenario.SignedChannel.SignerPolicyID,
	}
	accept, err := o.channels.read(ctx, o.origin, expected)
	if err != nil {
		return releaseSelection{}, err
	}
	selection.ref.Digest, selection.channel = accept.Digest(), &accept
	return selection, nil
}

func (o channelOptions) store() channel.State { return channel.State{Path: o.state, Now: time.Now} }

func newCatalogHTTPSClient(caPath string) (*http.Client, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		raw, err := oci.ReadSidecar(caPath, 1<<20)
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid catalog CA file")
		}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: config, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (o channelOptions) read(ctx context.Context, origin string, expected channel.Scope) (channelRead, error) {
	state := o.store()
	observed, err := state.Begin(ctx, expected)
	if err != nil {
		return channelRead{}, err
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return channelRead{}, errors.New("signed channel lookup requires a configured HTTPS origin")
	}
	u.Path = "/v1/channel"
	u.RawQuery = url.Values{"channelId": {expected.Channel}}.Encode()
	client, err := newCatalogHTTPSClient(o.catalogCA)
	if err != nil {
		return channelRead{}, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return channelRead{}, err
	}
	res, err := client.Do(req)
	if err != nil {
		return channelRead{}, errors.New("authenticated channel lookup failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusGone {
		return channelRead{}, fmt.Errorf("channel lookup returned HTTP %d", res.StatusCode)
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	unsignedGone := res.StatusCode == http.StatusGone && media == "text/plain"
	if err != nil || (media != "application/json" && !unsignedGone) || res.Header.Get("Content-Encoding") != "" {
		return channelRead{}, errors.New("unexpected signed channel response format")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, signatures.MaxDocumentBytes+1))
	if err != nil || len(body) > signatures.MaxDocumentBytes {
		return channelRead{}, errors.New("could not read bounded signed channel response")
	}
	if unsignedGone {
		switch string(body) {
		case "channel expired\n", "channel release was removed from the catalog\n":
			return channelRead{}, errors.Join(channel.ErrUnavailable, state.MarkUnavailable(ctx, expected, observed))
		default:
			return channelRead{}, channel.ErrUnavailable
		}
	}
	pinned, err := oci.ReadSidecar(o.policy, signatures.MaxDocumentBytes)
	if err != nil {
		return channelRead{}, err
	}
	policy, err := signatures.ParseChannelPolicy(pinned)
	if err != nil {
		return channelRead{}, err
	}
	accepted, err := state.Accept(ctx, expected, body, policy, res.StatusCode == http.StatusOK)
	if err != nil {
		return channelRead{}, err
	}
	return channelRead{Resolution: accepted, policyDigest: sha256.Sum256(pinned)}, nil
}

func (o previewOptions) revalidateChannel(ctx context.Context, d *api.MitigationDeployment, selected releaseSelection) error {
	if selected.channel == nil {
		return nil
	}
	latest, err := o.resolve(ctx, d)
	if err != nil {
		return err
	}
	if latest.channel == nil || !selected.channel.Same(latest.channel.Resolution) ||
		selected.channel.policyDigest != latest.channel.policyDigest {
		return errors.New("signed channel changed during verification")
	}
	return nil
}

func (o previewOptions) confirmChannel(ctx context.Context, selected releaseSelection) error {
	if selected.channel == nil {
		return nil
	}
	pins, err := oci.ReadSidecar(o.channels.policy, signatures.MaxDocumentBytes)
	if err != nil || sha256.Sum256(pins) != selected.channel.policyDigest {
		return errors.New("signed channel pin changed before publication")
	}
	if err := o.channels.store().Confirm(ctx, selected.channel.Resolution); err != nil {
		return err
	}
	if !time.Now().UTC().Before(selected.channel.Expires()) {
		return channel.ErrUnavailable
	}
	return ctx.Err()
}
