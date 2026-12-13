package catalog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	kjson "sigs.k8s.io/json"
)

const MaxEvidenceBytes = 256 << 10

var ErrEvidenceConflict = errors.New("different evidence is already recorded for this release and policy snapshot")

// EvidenceInput contains detached signed documents and their exact release scope.
// The verification policy is independently supplied by the administrator.
type EvidenceInput struct {
	Version     string  `json:"version"`
	Release     Release `json:"release"`
	Publisher   []byte  `json:"publisher"`
	Attestation []byte  `json:"attestation"`
}

type EvidenceSource struct {
	ID            string  `json:"id"`
	URI           string  `json:"uri"`
	Kind          string  `json:"kind"`
	RecordedAt    string  `json:"recordedAt"`
	ContentDigest *string `json:"contentDigest"`
}

type EvidenceMetadata struct {
	Applicability            string           `json:"applicability"`
	EvidenceMaturity         string           `json:"evidenceMaturity"`
	LocalValidation          string           `json:"localValidation"`
	Sources                  []EvidenceSource `json:"sources"`
	PublicationPayloadDigest string           `json:"publicationPayloadDigest"`
	AttestationDigest        string           `json:"attestationStatementDigest"`
	ReportDigest             string           `json:"reportDigest"`
	ValidUntil               time.Time        `json:"validUntil"`
}

// ReleaseEvidence is a discovery record. Consumers must verify the attached
// documents and OCI bytes under their own policy before using the release.
type ReleaseEvidence struct {
	EvidenceInput
	PolicyDigest string           `json:"policyDigest"`
	EvidenceID   string           `json:"evidenceId"`
	Metadata     EvidenceMetadata `json:"metadata"`
}

func PolicyDigest(policy []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(policy)) }

func (e EvidenceInput) valid() bool {
	return e.Version == "v1alpha1" && e.Release.valid() && len(e.Publisher) > 0 &&
		len(e.Publisher) <= signatures.MaxDocumentBytes && len(e.Attestation) > 0 && len(e.Attestation) <= signatures.MaxDocumentBytes
}

func parseEvidenceObject(raw []byte, target any) error {
	if len(raw) > MaxEvidenceBytes {
		return errors.New("release evidence exceeds its size limit")
	}
	doc, err := scenario.Read(bytes.NewReader(raw), scenario.JSON)
	if err != nil {
		return err
	}
	problems, err := kjson.UnmarshalStrict(doc.JSON(), target)
	return errors.Join(append(problems, err)...)
}

func (e ReleaseEvidence) calculateID() (string, error) {
	e.EvidenceID = ""
	body, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return PolicyDigest(append([]byte("vetomesh-release-evidence-v1alpha1\n"), body...)), nil
}

// ParseReleaseEvidence checks bounded framing, exact scope and record identity.
// This does not verify signatures, establish report truth or grant permission.
func ParseReleaseEvidence(raw []byte, want Release, policyDigest string) (ReleaseEvidence, error) {
	var e ReleaseEvidence
	if err := parseEvidenceObject(raw, &e); err != nil {
		return ReleaseEvidence{}, err
	}
	if !e.EvidenceInput.valid() || e.Release != want ||
		scenario.ValidateDefinition("Sha256Digest", policyDigest) != nil || e.PolicyDigest != policyDigest {
		return ReleaseEvidence{}, errors.New("release evidence scope or policy digest differs from the request")
	}
	id, err := e.calculateID()
	if err != nil || id != e.EvidenceID {
		return ReleaseEvidence{}, errors.New("release evidence identity does not match the record")
	}
	return e, nil
}

// PublishEvidence adds one immutable evidence record after ordinary OCI and
// T02 verification. A fresh local policy snapshot selects a separate record.
func (c *Postgres) PublishEvidence(ctx context.Context, source io.Reader, policy []byte, layout string) error {
	if source == nil || len(policy) == 0 || len(policy) > signatures.MaxDocumentBytes {
		return errors.New("release evidence publication requires detached sidecars and local trust policy")
	}
	raw, err := io.ReadAll(io.LimitReader(source, MaxEvidenceBytes+1))
	if err != nil {
		return err
	}
	var input EvidenceInput
	if err := parseEvidenceObject(raw, &input); err != nil || !input.valid() {
		return errors.New("invalid or incomplete release evidence input")
	}
	record, err := verifiedEvidenceRecord(ctx, input, policy, layout)
	if err != nil {
		return err
	}
	body, err := json.Marshal(record)
	if err != nil || len(body) > MaxEvidenceBytes {
		return errors.New("verified release evidence exceeds its size limit")
	}
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return errors.New("could not begin release evidence publication")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return errors.New("could not configure the release evidence commit")
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO vetomesh_catalog.release_evidence (scenario_id, repository, digest, policy_digest, evidence_id, record)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (scenario_id, repository, digest, policy_digest) DO NOTHING`,
		input.Release.ScenarioID, input.Release.Repository, input.Release.Digest, record.PolicyDigest, record.EvidenceID, body)
	if err != nil {
		return errors.New("could not persist the verified release evidence")
	}
	n, err := result.RowsAffected()
	if err != nil {
		return errors.New("could not determine evidence publication outcome")
	}
	if n == 0 {
		previous, err := queryEvidence(ctx, tx, input.Release, record.PolicyDigest)
		if err != nil {
			return errors.New("could not read the previous release evidence")
		}
		if !bytes.Equal(previous, body) {
			return ErrEvidenceConflict
		}
		return nil
	}
	if err := tx.Commit(); err != nil {
		return errors.New("could not confirm release evidence publication")
	}
	return nil
}

func verifiedEvidenceRecord(ctx context.Context, input EvidenceInput, policy []byte, layout string) (ReleaseEvidence, error) {
	ref := trust.BundleRef{Layout: layout, Repository: input.Release.Repository, Digest: input.Release.Digest}
	snapshot := trust.TrustSnapshot{Policy: policy, Publisher: input.Publisher, Attestation: input.Attestation, Now: time.Now}
	var verified domain.VerifiedBundle
	var err error
	if ref.Layout == "" {
		verified, err = trust.VerifyRemoteBundle(ctx, ref, snapshot)
	} else {
		verified, err = trust.VerifyBundle(ref, snapshot)
	}
	if err != nil {
		return ReleaseEvidence{}, err
	}
	if err := context.Cause(ctx); err != nil {
		return ReleaseEvidence{}, err
	}
	var manifest struct {
		Metadata struct{ Name string }
		Spec     struct {
			Applicability    struct{ Status string }
			EvidenceMaturity string
			LocalValidation  string
			SourceEvidence   []EvidenceSource
		}
	}
	if err := json.Unmarshal(verified.ScenarioJSON(), &manifest); err != nil || manifest.Metadata.Name != input.Release.ScenarioID {
		return ReleaseEvidence{}, errors.New("verified release scenario does not match the evidence scope")
	}
	if !verified.CurrentAt(time.Now()) {
		return ReleaseEvidence{}, errors.New("release evidence expired before publication")
	}
	proof := verified.Evidence()
	result := ReleaseEvidence{EvidenceInput: input, PolicyDigest: proof.PolicyDigest, Metadata: EvidenceMetadata{
		Applicability: manifest.Spec.Applicability.Status, EvidenceMaturity: manifest.Spec.EvidenceMaturity,
		LocalValidation: manifest.Spec.LocalValidation, Sources: manifest.Spec.SourceEvidence,
		PublicationPayloadDigest: proof.PublicationDigest, AttestationDigest: proof.AttestationDigest,
		ReportDigest: proof.EvidenceDigest, ValidUntil: verified.ValidUntil().UTC(),
	}}
	result.EvidenceID, err = result.calculateID()
	return result, err
}

type evidenceQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func queryEvidence(ctx context.Context, q evidenceQuerier, release Release, policy string) ([]byte, error) {
	var body []byte
	err := q.QueryRowContext(ctx, `
		SELECT record FROM vetomesh_catalog.release_evidence
		WHERE scenario_id = $1 AND repository = $2 AND digest = $3 AND policy_digest = $4`,
		release.ScenarioID, release.Repository, release.Digest, policy).Scan(&body)
	return body, err
}

func (c *Postgres) WithEvidence(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/release-evidence" {
			next.ServeHTTP(w, r)
			return
		}
		c.serveEvidence(w, r)
	})
}

func (c *Postgres) serveEvidence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	if len(r.URL.RawQuery) > 2048 {
		http.Error(w, "query too long", http.StatusBadRequest)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	release := Release{ScenarioID: query.Get("scenarioId"), Repository: query.Get("repository"), Digest: query.Get("digest")}
	policy, id := query.Get("policyDigest"), query.Get("evidenceId")
	if err != nil || !validQuery(query, "scenarioId", "repository", "digest", "policyDigest", "evidenceId") || !release.valid() ||
		scenario.ValidateDefinition("Sha256Digest", policy) != nil || (id != "" && scenario.ValidateDefinition("Sha256Digest", id) != nil) {
		http.Error(w, "invalid release evidence query", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	body, err := queryEvidence(ctx, c.db, release, policy)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	record, parseErr := ParseReleaseEvidence(body, release, policy)
	if err != nil || parseErr != nil {
		http.Error(w, "release evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	if id != "" && id != record.EvidenceID {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}
