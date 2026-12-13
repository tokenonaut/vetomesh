package oci

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"

	kjson "sigs.k8s.io/json"
)

const (
	imageIndexMediaType  = "application/vnd.oci.image.index.v1+json"
	imageConfigMediaType = "application/vnd.oci.image.config.v1+json"
	imageLayerMediaType  = "application/vnd.oci.image.layer.v1.tar"
	maxPlatformDocument  = 256 << 10
)

var platformImageReference = regexp.MustCompile(`^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/)?(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*@sha256:[0-9a-f]{64}$`)

// PlatformImageAlias is an independently acquired index, platform manifest and
// config. The index is a reporting alias for the original direct request.
type PlatformImageAlias struct {
	Reference               string
	Index, Manifest, Config []byte
}

type imageDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Verify authenticates the alias and its unique Linux amd64 child against the
// enrolled direct reference. It returns the child's verified config digest.
func (a PlatformImageAlias) Verify(direct string) (string, bool) {
	repository, manifestDigest, valid := splitPlatformReference(direct)
	aliasRepository, indexDigest, aliasValid := splitPlatformReference(a.Reference)
	if !valid || !aliasValid || aliasRepository != repository || manifestDigest == indexDigest || !platformBytesMatch(a.Index, indexDigest, int64(len(a.Index))) {
		return "", false
	}
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			imageDescriptor
			Platform *struct {
				OS           string   `json:"os"`
				Architecture string   `json:"architecture"`
				Variant      string   `json:"variant,omitempty"`
				OSVersion    string   `json:"os.version,omitempty"`
				OSFeatures   []string `json:"os.features,omitempty"`
			} `json:"platform,omitempty"`
		} `json:"manifests"`
		Annotations map[string]string `json:"annotations,omitempty"`
	}
	if !platformJSON(a.Index, &index, true) || index.SchemaVersion != 2 || index.MediaType != imageIndexMediaType || len(index.Manifests) > maxLayers {
		return "", false
	}
	var selected *imageDescriptor
	seen := make(map[string]bool)
	for _, candidate := range index.Manifests {
		p := candidate.Platform
		if p == nil || p.OS == "" || p.Architecture == "" || candidate.MediaType != ManifestMediaType ||
			candidate.Size <= 0 || !sha256Digest.MatchString(candidate.Digest) || seen[candidate.Digest] {
			return "", false
		}
		seen[candidate.Digest] = true
		if !strings.EqualFold(p.OS, "linux") {
			continue
		}
		// Containerd normalizes these spellings to the same architecture.
		switch strings.ToLower(p.Architecture) {
		case "amd64", "x86_64", "x86-64":
		default:
			continue
		}
		if p.OS != "linux" || p.Architecture != "amd64" || selected != nil || candidate.Digest != manifestDigest ||
			p.Variant != "" || p.OSVersion != "" || len(p.OSFeatures) != 0 {
			return "", false
		}
		selected = &candidate.imageDescriptor
	}
	if selected == nil {
		return "", false
	}
	return VerifyPlatformImage(direct, manifestDigest, "amd64", selected.Size, a.Manifest, a.Config)
}

// VerifyPlatformImage checks original OCI platform manifest and config bytes.
// It resolves no image tags or indices and attests no runtime association.
func VerifyPlatformImage(reference, digest, architecture string, manifestSize int64, raw, config []byte) (string, bool) {
	_, expected, ok := splitPlatformReference(reference)
	if !ok || expected != digest || !platformBytesMatch(raw, digest, manifestSize) {
		return "", false
	}
	var manifest struct {
		SchemaVersion int               `json:"schemaVersion"`
		MediaType     string            `json:"mediaType"`
		Config        imageDescriptor   `json:"config"`
		Layers        []imageDescriptor `json:"layers"`
		Annotations   map[string]string `json:"annotations,omitempty"`
	}
	if !platformJSON(raw, &manifest, true) || manifest.SchemaVersion != 2 || manifest.MediaType != ManifestMediaType ||
		manifest.Config.MediaType != imageConfigMediaType || !platformBytesMatch(config, manifest.Config.Digest, manifest.Config.Size) ||
		len(manifest.Layers) < 1 || len(manifest.Layers) > maxLayers {
		return "", false
	}
	var image struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		RootFS       struct {
			Type    string   `json:"type"`
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if !platformJSON(config, &image, false) || image.OS != "linux" || image.Architecture != architecture ||
		architecture != "amd64" || image.RootFS.Type != "layers" || len(image.RootFS.DiffIDs) != len(manifest.Layers) {
		return "", false
	}
	for i, layer := range manifest.Layers {
		switch layer.MediaType {
		case imageLayerMediaType, imageLayerMediaType + "+gzip", imageLayerMediaType + "+zstd":
		default:
			return "", false
		}
		if layer.Size <= 0 || !sha256Digest.MatchString(layer.Digest) || !sha256Digest.MatchString(image.RootFS.DiffIDs[i]) {
			return "", false
		}
	}
	return manifest.Config.Digest, true
}

func splitPlatformReference(reference string) (string, string, bool) {
	repository, digest, ok := strings.Cut(reference, "@")
	registry, _, qualified := strings.Cut(repository, "/")
	return repository, digest, ok && qualified && strings.ContainsAny(registry, ".:") && len(reference) <= 384 && platformImageReference.MatchString(reference)
}

func platformBytesMatch(raw []byte, digest string, size int64) bool {
	return size > 0 && size <= maxPlatformDocument && size == int64(len(raw)) && fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) == digest
}

func platformJSON(raw []byte, out any, closed bool) bool {
	options := []kjson.StrictOption{kjson.DisallowDuplicateFields}
	if closed {
		options = append(options, kjson.DisallowUnknownFields)
	}
	issues, err := kjson.UnmarshalStrict(raw, out, options...)
	return err == nil && len(issues) == 0
}
