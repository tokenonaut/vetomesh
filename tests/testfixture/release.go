// Package testfixture builds signed, inert OCI inputs for repository tests.
package testfixture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/trust"
	"go.yaml.in/yaml/v3"
)

const (
	wrapperMedia   = "application/vnd.oci.image.manifest.v1+json"
	validationType = "https://vetomesh.security.example/attestations/validation/v1alpha1"
	validatorMedia = "application/vnd.in-toto+json"
)

type SignedLayout struct {
	Ref                     trust.BundleRef
	LayerPath, ConfigDigest string
	Signing
}

// Signing exposes unsigned inputs and ephemeral keys for trust-boundary mutation tests.
type Signing struct {
	PublisherKey, ValidatorKey     ed25519.PrivateKey
	Policy, Publication, Statement map[string]any
}

type Artifact struct{ ID, Role, Content string }

// Scenario loads a fresh copy of the documented, disabled schema fixture.
func Scenario(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/spec/contracts/scenario.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := yaml.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func manifestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func Digest(data []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

func NewKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func WriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeBlob(t *testing.T, layout, media string, data []byte) map[string]any {
	t.Helper()
	digest := Digest(data)
	WriteFile(t, filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:")), data)
	return map[string]any{"digest": digest, "size": len(data), "mediaType": media}
}

// WriteRelease adds the declared JSON artifacts to a scenario and writes an OCI
// layout. Its local roots and signatures are independent for every call.
func WriteRelease(t *testing.T, repository string, now time.Time, scenario map[string]any, contents []Artifact, reportID string) SignedLayout {
	t.Helper()
	layout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(layout, "blobs", "sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	WriteFile(t, filepath.Join(layout, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	var layers []any
	var layerPath, reportDigest string
	var artifacts []any
	for _, layer := range contents {
		desc := writeBlob(t, layout, "application/json", []byte(layer.Content))
		desc["annotations"] = map[string]string{"io.vetomesh.artifact.id": layer.ID, "io.vetomesh.artifact.role": layer.Role}
		layers = append(layers, desc)
		artifacts = append(artifacts, map[string]any{"id": layer.ID, "role": layer.Role, "mediaType": "application/json", "sizeBytes": len(layer.Content), "digest": desc["digest"]})
		digest := desc["digest"].(string)
		if layer.Role == "NATIVE_POLICY" {
			layerPath = filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
		} else if layer.ID == reportID {
			reportDigest = digest
		}
	}
	scenario["spec"].(map[string]any)["artifacts"] = artifacts
	config := writeBlob(t, layout, "application/vnd.vetomesh.scenario.v1+json", manifestJSON(t, scenario))
	body := map[string]any{"schemaVersion": 2, "mediaType": wrapperMedia, "artifactType": "application/vnd.vetomesh.bundle.v1", "config": config, "layers": layers}
	wrapper := writeBlob(t, layout, wrapperMedia, manifestJSON(t, body))
	index := map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{wrapper}}
	WriteFile(t, filepath.Join(layout, "index.json"), manifestJSON(t, index))
	digest := wrapper["digest"].(string)
	publisherKey, validatorKey := NewKey(t), NewKey(t)
	signer := func(ref, identity string, key ed25519.PrivateKey) map[string]any {
		return map[string]any{"policyRef": ref, "identity": identity, "issuer": "https://issuer.example", "publicKey": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	}
	publisher := signer("required-local-publisher-policy", "vetomesh.specification.example", publisherKey)
	validator := signer("required-local-validator-policy", "synthetic.validator.example", validatorKey)
	policy := map[string]any{
		"version": "v1alpha1", "repository": repository, "predicateType": validationType,
		"notBefore": now.Add(-time.Hour).Format(time.RFC3339), "notAfter": now.Add(time.Hour).Format(time.RFC3339),
		"revocationCheckedAt": now.Add(-30 * time.Minute).Format(time.RFC3339), "revocationNextUpdate": now.Add(30 * time.Minute).Format(time.RFC3339),
		"revokedDigests": []string{}, "publisher": publisher, "validator": validator,
	}
	publication := map[string]any{
		"critical": map[string]any{
			"identity": map[string]any{"docker-reference": repository},
			"image":    map[string]any{"docker-manifest-digest": digest},
			"type":     "cosign container image signature",
		},
		"optional": map[string]any{"identity": publisher["identity"], "issuer": publisher["issuer"]},
	}
	statement := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": validationType,
		"subject": []any{map[string]any{
			"name": repository, "digest": map[string]any{"sha256": strings.TrimPrefix(digest, "sha256:")},
		}},
		"predicate": map[string]any{
			"identity": validator["identity"], "issuer": validator["issuer"],
			"localValidation": "PASSED", "affectedness": "AFFECTED", "evidenceMaturity": "DOCUMENTED_MECHANISM",
			"evidenceDigest": reportDigest,
			"notBefore":      now.Add(-time.Hour).Format(time.RFC3339),
			"notAfter":       now.Add(20 * time.Minute).Format(time.RFC3339),
		},
	}
	return SignedLayout{
		Ref:       trust.BundleRef{Layout: layout, Repository: repository, Digest: digest},
		LayerPath: layerPath, ConfigDigest: config["digest"].(string),
		Signing: Signing{
			PublisherKey: publisherKey, ValidatorKey: validatorKey,
			Policy: policy, Publication: publication, Statement: statement,
		},
	}
}

// Snapshot signs the current boundary inputs with the fixture's ephemeral keys.
func (f Signing) Snapshot(t *testing.T, now time.Time) trust.TrustSnapshot {
	t.Helper()
	publication := manifestJSON(t, f.Publication)
	statement := manifestJSON(t, f.Statement)
	encode := base64.StdEncoding.EncodeToString
	// DSSE v1 pre-authentication encoding counts bytes. The publisher signs the raw JSON bytes.
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(validatorMedia), validatorMedia, len(statement), statement))
	publisherEnvelope := map[string]any{
		"keyid":   Digest(f.PublisherKey.Public().(ed25519.PublicKey)),
		"payload": encode(publication),
		"sig":     encode(ed25519.Sign(f.PublisherKey, publication)),
	}
	validatorSig := map[string]any{
		"keyid": Digest(f.ValidatorKey.Public().(ed25519.PublicKey)),
		"sig":   encode(ed25519.Sign(f.ValidatorKey, pae)),
	}
	validatorEnvelope := map[string]any{
		"payloadType": validatorMedia, "payload": encode(statement), "signatures": []any{validatorSig},
	}
	return trust.TrustSnapshot{
		Now: func() time.Time { return now }, Policy: manifestJSON(t, f.Policy),
		Publisher: manifestJSON(t, publisherEnvelope), Attestation: manifestJSON(t, validatorEnvelope),
	}
}
