package inventory

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	kjson "sigs.k8s.io/json"
)

const (
	ExecutableArtifact   = "linux-executable"
	SharedObjectArtifact = "linux-shared-object"
)

type ComponentVendorScope struct {
	Issuer       string `json:"issuer"`
	Component    string `json:"component"`
	Package      string `json:"package"`
	Distribution string `json:"distribution"`
	Architecture string `json:"architecture"`
	Advisory     string `json:"advisory"`
}

// ComponentBuild describes the vendor's scoped claim about exact artifact bytes.
// It supplies no runtime identity, replacement lineage or operation authorization.
type ComponentBuild struct {
	Digest         string                     `json:"digest"`
	BuildID        string                     `json:"buildId"`
	PackageVersion string                     `json:"packageVersion"`
	State          domain.ApplicabilityStatus `json:"state"`
	FixKind        string                     `json:"fixKind,omitempty"`
	FixID          string                     `json:"fixId,omitempty"`
}

type componentBuildStatement struct {
	Version string `json:"version"`
	ComponentVendorScope
	ArtifactKind string           `json:"artifactKind"`
	NotBefore    time.Time        `json:"notBefore"`
	ExpiresAt    time.Time        `json:"expiresAt"`
	Builds       []ComponentBuild `json:"builds"`
}

type componentVendorStatement struct {
	componentBuildStatement
	ManifestDigest string `json:"manifestDigest"`
}

type mappedComponentVendorStatement struct {
	componentVendorStatement
	ImageDigest string `json:"imageDigest"`
}

type directComponentVendorStatement struct {
	componentBuildStatement
	RequestedImage string `json:"requestedImage"`
	ConfigDigest   string `json:"configDigest"`
}

type componentVendorEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type VerifiedComponentBuilds struct {
	statement componentBuildStatement
	digest    string
}

var componentToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+@~/-]{0,255}$`)
var componentDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func (s ComponentVendorScope) Valid() bool {
	return componentToken.MatchString(s.Issuer) && componentToken.MatchString(s.Component) && componentToken.MatchString(s.Package) &&
		componentToken.MatchString(s.Distribution) && componentToken.MatchString(s.Architecture) && componentToken.MatchString(s.Advisory)
}

// VerifyComponentVendor checks the enrolled key, complete declaration bytes, image
// and subject. CurrentAt must still hold when an independently observed file is joined.
func VerifyComponentVendor(raw, key []byte, digest, manifest string, scope ComponentVendorScope, now time.Time) (VerifiedComponentBuilds, bool) {
	return verifyComponentVendor(raw, key, digest, manifest, "", ExecutableArtifact, scope, now)
}

// VerifyMappedComponentVendor also pins the independently measured filesystem image.
func VerifyMappedComponentVendor(raw, key []byte, digest, manifest, image string, scope ComponentVendorScope, now time.Time) (VerifiedComponentBuilds, bool) {
	if !componentDigest.MatchString(image) {
		return VerifiedComponentBuilds{}, false
	}
	return verifyComponentVendor(raw, key, digest, manifest, image, SharedObjectArtifact, scope, now)
}

// VerifyDirectComponentVendor verifies a declaration for the requested image
// and locally observed config. Its scope is the exact measured executable.
func VerifyDirectComponentVendor(raw, key []byte, digest, requestedImage, configDigest string, scope ComponentVendorScope, now time.Time) (VerifiedComponentBuilds, bool) {
	const purpose = "vetomesh-running-component-direct-image-v1\x00"
	repo, manifest, ok := strings.Cut(requestedImage, "@")
	if !ok || !strings.Contains(repo, "/") || !componentToken.MatchString(repo) ||
		!componentDigest.MatchString(manifest) || !componentDigest.MatchString(configDigest) {
		return VerifiedComponentBuilds{}, false
	}
	payload, ok := checkedComponentPayload(raw, key, digest, purpose)
	var s directComponentVendorStatement
	if !ok || !strictComponentJSON(payload, &s) || s.RequestedImage != requestedImage || s.ConfigDigest != configDigest {
		return VerifiedComponentBuilds{}, false
	}
	return verifyComponentBuilds(s.componentBuildStatement, digest, ExecutableArtifact, scope, now)
}

func verifyComponentVendor(raw, key []byte, digest, manifest, image, kind string, scope ComponentVendorScope, now time.Time) (VerifiedComponentBuilds, bool) {
	const purpose = "vetomesh-running-component-v1\x00"
	var s componentVendorStatement
	payload, ok := checkedComponentPayload(raw, key, digest, purpose)
	if !ok || !componentDigest.MatchString(manifest) {
		return VerifiedComponentBuilds{}, false
	}
	if kind == SharedObjectArtifact {
		var mapped mappedComponentVendorStatement
		if !strictComponentJSON(payload, &mapped) || mapped.ImageDigest != image {
			return VerifiedComponentBuilds{}, false
		}
		s = mapped.componentVendorStatement
	} else if !strictComponentJSON(payload, &s) {
		return VerifiedComponentBuilds{}, false
	}
	if s.ManifestDigest != manifest {
		return VerifiedComponentBuilds{}, false
	}
	return verifyComponentBuilds(s.componentBuildStatement, digest, kind, scope, now)
}

func checkedComponentPayload(raw, key []byte, digest, purpose string) ([]byte, bool) {
	var envelope componentVendorEnvelope
	if len(raw) == 0 || len(raw) > 64<<10 || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != digest ||
		!signatures.ValidEd25519Key(key) || !strictComponentJSON(raw, &envelope) ||
		len(envelope.Signature) != ed25519.SignatureSize || len(envelope.Payload) > 48<<10 ||
		!ed25519.Verify(key, append([]byte(purpose), envelope.Payload...), envelope.Signature) {
		return nil, false
	}
	return envelope.Payload, true
}

func verifyComponentBuilds(s componentBuildStatement, digest, kind string, scope ComponentVendorScope, now time.Time) (VerifiedComponentBuilds, bool) {
	if !scope.Valid() || s.Version != "v1alpha1" || s.ComponentVendorScope != scope || s.ArtifactKind != kind ||
		s.NotBefore.IsZero() || s.ExpiresAt.IsZero() || s.NotBefore.Location() != time.UTC || s.ExpiresAt.Location() != time.UTC ||
		!s.NotBefore.Before(s.ExpiresAt) || len(s.Builds) == 0 || len(s.Builds) > 64 {
		return VerifiedComponentBuilds{}, false
	}
	seen := make(map[string]bool, len(s.Builds))
	for _, b := range s.Builds {
		if seen[b.Digest] || !componentDigest.MatchString(b.Digest) || !componentToken.MatchString(b.BuildID) || !componentToken.MatchString(b.PackageVersion) {
			return VerifiedComponentBuilds{}, false
		}
		seen[b.Digest] = true
		switch b.State {
		case domain.Fixed:
			if (b.FixKind != "vendor-backport" && b.FixKind != "upstream") || !componentToken.MatchString(b.FixID) {
				return VerifiedComponentBuilds{}, false
			}
		case domain.Affected, domain.NotAffected:
			if b.FixKind != "" || b.FixID != "" {
				return VerifiedComponentBuilds{}, false
			}
		default:
			return VerifiedComponentBuilds{}, false
		}
	}
	checked := VerifiedComponentBuilds{statement: s, digest: digest}
	return checked, checked.CurrentAt(now)
}

func (v VerifiedComponentBuilds) CurrentAt(now time.Time) bool {
	return v.digest != "" && !now.Before(v.statement.NotBefore) && now.Before(v.statement.ExpiresAt)
}

func (v VerifiedComponentBuilds) ExpiresAt() time.Time { return v.statement.ExpiresAt }

func (v VerifiedComponentBuilds) Evaluate(artifactDigest string, now time.Time) (ComponentBuild, bool) {
	if v.CurrentAt(now) {
		for _, build := range v.statement.Builds {
			if build.Digest == artifactDigest {
				return build, true
			}
		}
	}
	return ComponentBuild{}, false
}

func strictComponentJSON(raw []byte, out any) bool {
	issues, err := kjson.UnmarshalStrict(raw, out, kjson.DisallowDuplicateFields, kjson.DisallowUnknownFields)
	return err == nil && len(issues) == 0
}
