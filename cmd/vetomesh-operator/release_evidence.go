package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

type releaseTrustSnapshot struct {
	trust.TrustSnapshot
	evidenceID string
}

func (o previewOptions) usesCatalogEvidence() bool { return o.publisher == "" && o.attestation == "" }

func (o previewOptions) snapshot(ctx context.Context, selected releaseSelection) (releaseTrustSnapshot, error) {
	snapshot, err := o.localSnapshot()
	if err != nil || !o.usesCatalogEvidence() {
		return snapshot, err
	}
	want := catalog.Release{ScenarioID: o.scenarioID, Repository: selected.ref.Repository, Digest: selected.ref.Digest}
	evidence, err := o.readReleaseEvidence(ctx, want, catalog.PolicyDigest(snapshot.Policy))
	if err != nil {
		return releaseTrustSnapshot{}, err
	}
	snapshot.Publisher, snapshot.Attestation, snapshot.evidenceID = evidence.Publisher, evidence.Attestation, evidence.EvidenceID
	return snapshot, nil
}

func (o previewOptions) localSnapshot() (releaseTrustSnapshot, error) {
	policy, err := oci.ReadSidecar(o.policy, signatures.MaxDocumentBytes)
	if err != nil {
		return releaseTrustSnapshot{}, fmt.Errorf("policy input: %w", err)
	}
	snapshot := releaseTrustSnapshot{TrustSnapshot: trust.TrustSnapshot{Now: time.Now, Policy: policy}}
	if o.usesCatalogEvidence() {
		return snapshot, nil
	}
	for _, sidecar := range []struct {
		name, path string
		dst        *[]byte
	}{{"publisher", o.publisher, &snapshot.Publisher}, {"attestation", o.attestation, &snapshot.Attestation}} {
		data, err := oci.ReadSidecar(sidecar.path, signatures.MaxDocumentBytes)
		if err != nil {
			return releaseTrustSnapshot{}, fmt.Errorf("%s input: %w", sidecar.name, err)
		}
		*sidecar.dst = data
	}
	return snapshot, nil
}

func (o previewOptions) confirmPublication(ctx context.Context, selected releaseSelection, verified releaseTrustSnapshot) error {
	if err := o.confirmChannel(ctx, selected); err != nil {
		return err
	}
	return o.confirmReleaseTrust(verified)
}

func (o previewOptions) confirmReleaseTrust(verified releaseTrustSnapshot) error {
	current, err := o.localSnapshot()
	if err != nil {
		return fmt.Errorf("release trust inputs became unavailable before publication: %w", err)
	}
	if !bytes.Equal(verified.Policy, current.Policy) {
		return errors.New("release trust policy changed or became unavailable before publication")
	}
	if !o.usesCatalogEvidence() && (!bytes.Equal(verified.Publisher, current.Publisher) || !bytes.Equal(verified.Attestation, current.Attestation)) {
		return errors.New("release trust sidecars changed before publication")
	}
	return nil
}

func (o previewOptions) readReleaseEvidence(ctx context.Context, want catalog.Release, policy string) (catalog.ReleaseEvidence, error) {
	q := releaseQuery(want)
	q.Set("policyDigest", policy)
	raw, err := o.readCatalogJSON(ctx, "/v1/release-evidence", q, catalog.MaxEvidenceBytes)
	if err != nil {
		return catalog.ReleaseEvidence{}, err
	}
	return catalog.ParseReleaseEvidence(raw, want, policy)
}

func releaseQuery(want catalog.Release) url.Values {
	return url.Values{"scenarioId": {want.ScenarioID}, "repository": {want.Repository}, "digest": {want.Digest}}
}

func (o previewOptions) readCatalogJSON(ctx context.Context, path string, q url.Values, limit int64) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	u, err := url.Parse(o.origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("release evidence lookup requires a configured HTTPS catalog origin")
	}
	u.Path, u.RawQuery = path, q.Encode()
	client, err := newCatalogHTTPSClient(o.channels.catalogCA)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if res != nil {
		defer res.Body.Close()
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, errors.New("authenticated release evidence request failed")
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release evidence request returned HTTP %d", res.StatusCode)
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return nil, errors.New("unexpected release evidence response format")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if err != nil || int64(len(body)) > limit {
		return nil, errors.New("could not read bounded release evidence response")
	}
	return body, nil
}
