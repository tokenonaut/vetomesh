// Package oci reads the content-addressed VetoMesh profile of a local OCI image
// layout. It authenticates bytes against a supplied digest, never an identity.
package oci

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

const (
	ManifestMediaType      = "application/vnd.oci.image.manifest.v1+json"
	ScenarioMediaType      = "application/vnd.vetomesh.scenario.v1+json"
	ArtifactType           = "application/vnd.vetomesh.bundle.v1"
	ArtifactIDAnnotation   = "io.vetomesh.artifact.id"
	ArtifactRoleAnnotation = "io.vetomesh.artifact.role"

	maxLayoutBytes   = 4096
	maxManifestBytes = 1 << 20
	maxLayers        = 128 // ScenarioBundle schema's artifacts.maxItems.
	maxLayerBytes    = 16 << 20
	maxBundleBytes   = 64 << 20 // Raw manifest, config, and all layer bytes.
)

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Bundle owns the exact layer bytes that were checked. Scenario is a validated
// T01 document. This result does not establish publisher or validator trust.
type Bundle struct {
	Scenario     domain.Document
	ManifestSize int64
	layers       map[string][]byte
}

// Layer returns a private copy and reports whether the digest was a bundle layer.
func (b Bundle) Layer(digest string) ([]byte, bool) {
	data, ok := b.layers[digest]
	return bytes.Clone(data), ok
}

type descriptor struct {
	mediaType, digest string
	size              int64
	annotations       map[string]string
}

func invalid(message string) error {
	return &domain.Error{Code: domain.CodeInvalidArgument, Message: message}
}

func integrity(message string) error {
	return &domain.Error{Code: domain.CodeIntegrityFailed, Message: message}
}

// Read resolves only the supplied SHA-256 in blobs/sha256. index.json is for
// discovery and may change independently. No tag or external URL is resolved.
func Read(layoutDir, digest string) (Bundle, error) {
	if layoutDir == "" || !sha256Digest.MatchString(digest) {
		return Bundle{}, invalid("local layout and canonical sha256 manifest digest are required")
	}
	root, err := openLayoutDir(layoutDir)
	if err != nil {
		return Bundle{}, err
	}
	defer root.Close()
	marker, err := readRegular(root, "oci-layout", maxLayoutBytes, -1)
	if err != nil {
		return Bundle{}, err
	}
	layout, err := jsonObject(marker)
	if err != nil || len(layout) != 1 || layout["imageLayoutVersion"] != "1.0.0" {
		return Bundle{}, invalid("invalid OCI image layout marker")
	}
	blobs, err := openDirectoryAt(root, "blobs")
	if err != nil {
		return Bundle{}, err
	}
	defer blobs.Close()
	store, err := openDirectoryAt(blobs, "sha256")
	if err != nil {
		return Bundle{}, err
	}
	defer store.Close()

	wrapper, err := readRegular(store, strings.TrimPrefix(digest, "sha256:"), maxManifestBytes, -1)
	if err != nil {
		return Bundle{}, err
	}
	return readBundle(digest, wrapper, func(desc descriptor) ([]byte, error) {
		return readRegular(store, strings.TrimPrefix(desc.digest, "sha256:"), desc.size, desc.size)
	})
}

// ReadSidecar reads a local evidence or policy file using the same inode and
// path checks as the offline layout. maxBytes must be between 1 byte and 1 MiB.
func ReadSidecar(path string, maxBytes int64) ([]byte, error) {
	if path == "" || maxBytes <= 0 || maxBytes > 1<<20 {
		return nil, invalid("invalid sidecar path or byte limit")
	}
	return readLocalFile(path, maxBytes)
}

// ReadLocalArtifact applies the layer byte limit to a standalone data artifact.
// Policy, signature, and report readers retain the smaller ReadSidecar limit.
func ReadLocalArtifact(path string, maxBytes int64) ([]byte, error) {
	if path == "" || maxBytes <= 0 || maxBytes > maxLayerBytes {
		return nil, invalid("invalid local artifact path or byte limit")
	}
	return readLocalFile(path, maxBytes)
}

func readLocalFile(path string, maxBytes int64) ([]byte, error) {
	dir, err := openLayoutDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return readRegular(dir, filepath.Base(path), maxBytes, -1)
}

func readBundle(digest string, wrapper []byte, readContent func(descriptor) ([]byte, error)) (Bundle, error) {
	if !matchesDigest(digest, wrapper) {
		return Bundle{}, integrity("OCI manifest SHA-256 mismatch")
	}
	readBlob := func(desc descriptor) ([]byte, error) {
		raw, err := readContent(desc)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) != desc.size {
			return nil, integrity("OCI descriptor size mismatch")
		}
		if !matchesDigest(desc.digest, raw) {
			return nil, integrity("OCI blob SHA-256 mismatch")
		}
		return raw, nil
	}
	config, layers, err := parseManifest(wrapper)
	if err != nil {
		return Bundle{}, err
	}
	total := int64(len(wrapper)) + config.size
	for _, layer := range layers {
		total += layer.size // Individual sizes and count are already bounded.
	}
	if total > maxBundleBytes {
		return Bundle{}, invalid("bundle exceeds 64 MiB")
	}
	raw, err := readBlob(config)
	if err != nil {
		return Bundle{}, err
	}
	doc, err := scenario.Read(bytes.NewReader(raw), scenario.JSON)
	if err != nil {
		return Bundle{}, invalid("invalid scenario JSON")
	}
	if validation := scenario.ValidateContract(doc); !validation.Valid {
		first := validation.Violations[0]
		return Bundle{}, &domain.Error{Code: first.Code, Message: "scenario contract: " + first.Path + " " + first.Message}
	}
	if err := matchArtifacts(doc, layers); err != nil {
		return Bundle{}, err
	}
	contents := make(map[string][]byte, len(layers))
	for _, layer := range layers {
		data, err := readBlob(layer)
		if err != nil {
			return Bundle{}, err
		}
		contents[layer.digest] = data
	}
	return Bundle{Scenario: doc, ManifestSize: int64(len(wrapper)), layers: contents}, nil
}

func matchesDigest(digest string, raw []byte) bool {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) == digest
}

func jsonObject(raw []byte) (map[string]any, error) {
	// Reuse T01 duplicate-key, UTF-8, number, depth and collection limits.
	doc, err := scenario.Read(bytes.NewReader(raw), scenario.JSON)
	if err != nil {
		return nil, invalid("invalid OCI JSON object")
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(doc.JSON()))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, invalid("invalid OCI JSON object")
	}
	return value, nil
}

// Test exact member names, including case. Struct decoding folds case by default.
func hasOnly(object map[string]any, allowed ...string) bool {
	for key := range object {
		if !slices.Contains(allowed, key) {
			return false
		}
	}
	return true
}

func parseAnnotations(value any) (map[string]string, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	annotations := make(map[string]string, len(object))
	for name, v := range object {
		text, ok := v.(string)
		if !ok {
			return nil, false
		}
		annotations[name] = text
	}
	return annotations, true
}

func parseDescriptor(value any, limit int64) (descriptor, error) {
	obj, ok := value.(map[string]any)
	if !ok || !hasOnly(obj, "mediaType", "digest", "size", "annotations") {
		return descriptor{}, invalid("unsupported OCI descriptor fields")
	}
	mediaType, _ := obj["mediaType"].(string)
	digest, _ := obj["digest"].(string)
	n, _ := obj["size"].(json.Number)
	size, err := n.Int64()
	if mediaType == "" || !sha256Digest.MatchString(digest) || err != nil || size < 0 || size > limit {
		return descriptor{}, invalid("invalid or oversized OCI descriptor")
	}
	var annotations map[string]string
	if value, exists := obj["annotations"]; exists {
		annotations, ok = parseAnnotations(value)
		if !ok {
			return descriptor{}, invalid("invalid OCI descriptor annotations")
		}
	}
	return descriptor{mediaType, digest, size, annotations}, nil
}

func parseManifest(raw []byte) (descriptor, []descriptor, error) {
	obj, err := jsonObject(raw)
	if err != nil {
		return descriptor{}, nil, err
	}
	if !hasOnly(obj, "schemaVersion", "mediaType", "artifactType", "annotations", "config", "layers") {
		return descriptor{}, nil, invalid("unsupported OCI image manifest fields")
	}
	if obj["schemaVersion"] != json.Number("2") {
		return descriptor{}, nil, &domain.Error{Code: domain.CodeUnsupportedVersion, Message: "unsupported OCI schemaVersion"}
	}
	if obj["mediaType"] != ManifestMediaType {
		return descriptor{}, nil, invalid("unexpected OCI manifest media type")
	}
	if value, ok := obj["artifactType"]; ok && value != ArtifactType {
		return descriptor{}, nil, invalid("unexpected OCI artifact type")
	}
	if value, ok := obj["annotations"]; ok {
		if _, ok := parseAnnotations(value); !ok {
			return descriptor{}, nil, invalid("invalid OCI manifest annotations")
		}
	}
	config, err := parseDescriptor(obj["config"], scenario.MaxInputBytes)
	if err != nil {
		return descriptor{}, nil, err
	}
	if config.mediaType != ScenarioMediaType {
		return descriptor{}, nil, invalid("unexpected scenario config media type")
	}
	items, ok := obj["layers"].([]any)
	if !ok || len(items) > maxLayers {
		return descriptor{}, nil, invalid("layers must be an array with at most 128 entries")
	}
	layers := make([]descriptor, 0, len(items))
	for _, value := range items {
		layer, err := parseDescriptor(value, maxLayerBytes)
		if err != nil {
			return descriptor{}, nil, err
		}
		layers = append(layers, layer)
	}
	return config, layers, nil
}

type artifact struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	// The validated schema bounds integers to the exact binary64 range. It
	// accepts JSON integer values in exponent notation as well.
	Size float64 `json:"sizeBytes"`
}

func matchArtifacts(doc domain.Document, layers []descriptor) error {
	var decl struct {
		Spec struct {
			Artifacts []artifact `json:"artifacts"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(doc.JSON(), &decl); err != nil {
		return invalid("invalid scenario artifact declaration")
	}
	artifacts := decl.Spec.Artifacts
	if len(artifacts) != len(layers) {
		return integrity("scenario artifact count differs from OCI layer count")
	}
	byID := make(map[string]artifact, len(artifacts))
	for _, artifact := range artifacts {
		byID[artifact.ID] = artifact
	}
	for _, layer := range layers {
		id := layer.annotations[ArtifactIDAnnotation]
		expected, ok := byID[id]
		switch {
		case !ok:
			return integrity("OCI layer has absent, unknown or duplicate artifact id")
		case expected.Role != layer.annotations[ArtifactRoleAnnotation]:
			return integrity("OCI layer role differs from scenario artifact")
		case expected.Digest != layer.digest:
			return integrity("OCI layer digest differs from scenario artifact")
		case expected.Size != float64(layer.size):
			return integrity("OCI layer size differs from scenario artifact")
		case expected.MediaType != layer.mediaType:
			return integrity("OCI layer media type differs from scenario artifact")
		}
		delete(byID, id) // Each declaration must account for exactly one descriptor.
	}
	return nil
}
