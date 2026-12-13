// Package sbom projects a flat CycloneDX JSON profile into reported image metadata.
package sbom

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// MaxBytes bounds one input document before decoding.
const MaxBytes = 1 << 20

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type document struct {
	Format       string      `json:"bomFormat"`
	Spec         string      `json:"specVersion"`
	Version      *int        `json:"version"`
	Components   []component `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

type component struct {
	Type     string `json:"type"`
	Ref      string `json:"bom-ref"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Supplier *struct {
		Name string `json:"name"`
	} `json:"supplier"`
	Licenses []struct {
		License *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
		Expression string `json:"expression"`
	} `json:"licenses"`
	Hashes []struct {
		Algorithm string `json:"alg"`
		Content   string `json:"content"`
	} `json:"hashes"`
}

// Components binds reported components to a caller-supplied host and root.
// The caller approves the source and validates the joined inventory.
func Components(raw []byte, hostID, root string) ([]model.Software, error) {
	if !identifier(hostID) || !identifier(root) {
		return nil, errors.New("invalid SBOM host or root")
	}
	if !bounded(raw) {
		return nil, errors.New("invalid or oversized CycloneDX JSON")
	}
	var doc document
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("invalid or unsupported CycloneDX JSON")
	}
	if doc.Format != "CycloneDX" || doc.Spec != "1.5" && doc.Spec != "1.6" ||
		doc.Version != nil && *doc.Version < 1 || len(doc.Components) == 0 || len(doc.Components) > 2048 ||
		len(doc.Dependencies) > len(doc.Components) {
		return nil, errors.New("invalid CycloneDX header or component count")
	}
	provenance := fmt.Sprintf("CycloneDX %s sha256:%x", doc.Spec, sha256.Sum256(raw))
	prefix := fmt.Sprintf("sbom:%x:", sha256.Sum256([]byte(hostID+"\x00"+root)))
	out := make([]model.Software, len(doc.Components))
	byRef := make(map[string]*model.Software, len(out))
	for i, c := range doc.Components {
		if !identifier(c.Ref) || byRef[c.Ref] != nil || c.Name == "" || c.Version == "" {
			return nil, fmt.Errorf("components[%d]: invalid identity or duplicate bom-ref", i)
		}
		s := &out[i]
		*s = model.Software{ID: prefix + c.Ref, HostID: hostID, Root: root, Kind: "IMAGE",
			Name: c.Name, Version: c.Version, PURL: c.PURL, Provenance: provenance}
		if err := c.metadata(s); err != nil {
			return nil, fmt.Errorf("components[%d]: %w", i, err)
		}
		byRef[c.Ref] = s
	}
	edges := 0
	for i, d := range doc.Dependencies {
		s := byRef[d.Ref]
		edges += len(d.DependsOn)
		if s == nil || s.Dependencies != nil || d.DependsOn == nil || edges > 8192 {
			return nil, fmt.Errorf("dependencies[%d]: invalid or oversized dependency list", i)
		}
		seen := make(map[string]bool, len(d.DependsOn))
		s.Dependencies = make([]string, len(d.DependsOn))
		for j, ref := range d.DependsOn {
			if byRef[ref] == nil || ref == d.Ref || seen[ref] {
				return nil, fmt.Errorf("dependencies[%d]: invalid or duplicate dependency", i)
			}
			seen[ref] = true
			s.Dependencies[j] = byRef[ref].ID
		}
	}
	return out, nil
}

func (c component) metadata(s *model.Software) error {
	switch c.Type {
	case "application", "library", "framework", "container", "operating-system":
	default:
		return errors.New("unsupported component type")
	}
	if c.Supplier != nil {
		if c.Supplier.Name == "" {
			return errors.New("missing supplier name")
		}
		s.Supplier = c.Supplier.Name
	}
	if len(c.Licenses) > 1 || len(c.Hashes) > 1 {
		return errors.New("multiple licenses or hashes")
	}
	for _, l := range c.Licenses {
		switch {
		case l.Expression != "" && l.License == nil:
			s.License = l.Expression
		case l.Expression == "" && l.License != nil && (l.License.ID == "") != (l.License.Name == ""):
			s.License = cmp.Or(l.License.ID, l.License.Name)
		default:
			return errors.New("expected one license ID, name or expression")
		}
	}
	for _, h := range c.Hashes {
		if h.Algorithm != "SHA-256" || !sha256Hex.MatchString(h.Content) {
			return errors.New("invalid SHA-256")
		}
		s.Digest = "sha256:" + strings.ToLower(h.Content)
	}
	if c.PURL != "" && !packageMetadata(s) {
		return errors.New("invalid or inconsistent PURL")
	}
	return nil
}

var packageType = regexp.MustCompile(`^pkg:[a-z][a-z0-9.+-]*$`)
var packagePart = regexp.MustCompile(`^[a-zA-Z0-9._~+%:-]+$`)

func decodePart(raw string) string {
	v, err := url.PathUnescape(raw)
	if err != nil || !packagePart.MatchString(raw) || !identifier(v) ||
		v == "." || v == ".." || strings.ContainsAny(v, `/\?#`) {
		return ""
	}
	return v
}

// Keep the PURL as supplied. Decode only the supported package coordinates
// and qualifiers. A literal plus belongs to the package version.
func packageMetadata(s *model.Software) bool {
	path, query, qualifiers := strings.Cut(s.PURL, "?")
	path, version, versioned := strings.Cut(path, "@")
	kind, path, ok := strings.Cut(path, "/")
	if !ok || !packageType.MatchString(kind) || versioned && decodePart(version) != s.Version {
		return false
	}
	s.Ecosystem = strings.TrimPrefix(kind, "pkg:")
	var name string
	for part := range strings.SplitSeq(path, "/") {
		name = decodePart(part)
		if name == "" {
			return false
		}
	}
	if name != s.Name {
		return false
	}
	if !qualifiers {
		return true
	}
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		value = decodePart(value)
		switch {
		case value == "":
			return false
		case key == "arch" && s.Arch == "":
			s.Arch = value
		case key == "distro" && s.Distribution == "":
			s.Distribution = value
		default:
			return false
		}
	}
	return true
}

func identifier(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) &&
		strings.IndexFunc(s, unicode.IsControl) < 0 && strings.IndexFunc(s, unicode.IsSpace) < 0
}

// Reject nulls before decoding optional fields. Bound allocation even for
// documents containing large arrays of empty objects.
func bounded(raw []byte) bool {
	if len(raw) > MaxBytes {
		return false
	}
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for range 131072 {
		t, err := d.ReadToken()
		if err == io.EOF {
			return true
		}
		if err != nil || d.StackDepth() > 6 || t.Kind() == 'n' {
			return false
		}
		if t.Kind() == '"' {
			s := t.String()
			if len(s) > 1024 || strings.TrimSpace(s) == "" || strings.IndexFunc(s, unicode.IsControl) >= 0 {
				return false
			}
		}
	}
	return false
}
