package sbom_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/sbom"
)

const example = `{
	"bomFormat":"CycloneDX","specVersion":"1.6","version":2,
	"components":[
		{"type":"application","bom-ref":"app","name":"example","version":"2"},
		{"type":"library","bom-ref":"lib","name":"libfoo","version":"1:2.3-4+deb12u1",
		 "purl":"pkg:deb/debian/libfoo@1%3A2.3-4+deb12u1?arch=amd64&distro=bookworm",
		 "supplier":{"name":"Example Labs"},"licenses":[{"license":{"id":"MIT"}}],
		 "hashes":[{"alg":"SHA-256","content":"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"}]}
	],
	"dependencies":[{"ref":"app","dependsOn":["lib"]},{"ref":"lib","dependsOn":[]}]
}`

func TestComponents(t *testing.T) {
	for _, spec := range []string{"1.5", "1.6"} {
		raw := []byte(strings.Replace(example, "1.6", spec, 1))
		got, err := sbom.Components(raw, "host", "fs")
		if err != nil || len(got) != 2 {
			t.Fatalf("CycloneDX %s: got %v, %v", spec, got, err)
		}
		app, lib := got[0], got[1]
		if app.Name != "example" || app.Version != "2" || app.ID == lib.ID ||
			len(app.Dependencies) != 1 || app.Dependencies[0] != lib.ID ||
			lib.Dependencies == nil || len(lib.Dependencies) != 0 {
			t.Fatalf("invalid graph: %+v", got)
		}
		if lib.Kind != "IMAGE" || lib.HostID != "host" || lib.Root != "fs" || lib.Path != "" ||
			lib.Name != "libfoo" || lib.Version != "1:2.3-4+deb12u1" || lib.Supplier != "Example Labs" ||
			lib.License != "MIT" || lib.Ecosystem != "deb" || lib.Arch != "amd64" || lib.Distribution != "bookworm" ||
			lib.PURL != "pkg:deb/debian/libfoo@1%3A2.3-4+deb12u1?arch=amd64&distro=bookworm" ||
			lib.Digest != "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" ||
			!strings.HasPrefix(lib.Provenance, "CycloneDX "+spec+" sha256:") || app.Provenance != lib.Provenance {
			t.Fatalf("invalid image metadata: %+v", lib)
		}
	}
}

func TestRejectInvalidDocument(t *testing.T) {
	tests := []struct{ name, old, replacement string }{
		{"wrong format", "CycloneDX", "SPDX"},
		{"wrong spec", "1.6", "1.7"},
		{"invalid revision", `"version":2`, `"version":0`},
		{"null", `"version":2`, `"version":null`},
		{"duplicate key", `"name":"libfoo"`, `"name":"libfoo","\u006eame":"other"`},
		{"wrong case", `"name":"libfoo"`, `"Name":"libfoo"`},
		{"nested", `"name":"libfoo"`, `"name":"libfoo","components":[]`},
		{"unknown supplier field", `"name":"Example Labs"`, `"name":"Example Labs","url":["https://invalid.example"]`},
		{"control", "Example Labs", `Example\nLabs`},
		{"unpaired surrogate", "Example Labs", `\ud800`},
		{"missing name", `"name":"libfoo",`, ""},
		{"missing version", `,"version":"2"`, ""},
		{"missing type", `"type":"library",`, ""},
		{"unsupported type", "library", "unsupported"},
		{"missing ref", `"bom-ref":"lib",`, ""},
		{"duplicate ref", `"bom-ref":"lib"`, `"bom-ref":"app"`},
		{"unknown ref", `"ref":"app"`, `"ref":"unknown"`},
		{"missing dependsOn", `,"dependsOn":[]`, ""},
		{"unknown edge", `["lib"]`, `["other"]`},
		{"self edge", `["lib"]`, `["app"]`},
		{"duplicate edge", `["lib"]`, `["lib","lib"]`},
		{"duplicate source", `"ref":"lib"`, `"ref":"app"`},
		{"missing supplier", `"name":"Example Labs"`, ""},
		{"bad license", `"id":"MIT"`, `"id":"MIT","name":"OTHER"`},
		{"ambiguous license", `"license":`, `"expression":"MIT","license":`},
		{"multiple licenses", `"licenses":[`, `"licenses":[{"expression":"MIT"},`},
		{"wrong algorithm", "SHA-256", "SHA-1"},
		{"wrong digest", "ABCDEF", "ABCDEZ"},
		{"multiple hashes", `"hashes":[`, `"hashes":[{},`},
		{"oversize string", "Example Labs", strings.Repeat("x", 1025)},
		{"non-PURL", "pkg:deb", "https:/"},
		{"PURL empty type", "pkg:deb", "pkg:"},
		{"PURL bad escape", "%3A", "%GG"},
		{"PURL version conflict", "%3A2", "%3A3"},
		{"PURL name conflict", "libfoo@", "other@"},
		{"PURL ambiguous path", "debian/", "%2f/"},
		{"PURL duplicate qualifier", "distro=", "arch="},
		{"PURL control", "amd64", "%0A"},
		{"PURL subpath", "bookworm", "bookworm#subpath"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := strings.Replace(example, tt.old, tt.replacement, 1)
			if raw == example {
				t.Fatal("broken fixture")
			}
			if got, err := sbom.Components([]byte(raw), "h", "fs"); err == nil || got != nil {
				t.Fatal("accepted invalid document or returned partial results")
			}
		})
	}
}

func TestLicenseFormsAndUnversionedPURL(t *testing.T) {
	const raw = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
		{"type":"framework","bom-ref":"a","name":"foo","version":"2",
		 "purl":"pkg:npm/%40team/foo","licenses":[{"license":{"name":"Sample"}}]},
		{"type":"library","bom-ref":"b","name":"bar","version":"3",
		 "licenses":[{"expression":"MIT OR Apache-2.0"}]}
	]}`
	got, err := sbom.Components([]byte(raw), "h", "fs")
	if err != nil || len(got) != 2 || got[0].Ecosystem != "npm" || got[0].License != "Sample" ||
		got[1].License != "MIT OR Apache-2.0" || got[1].Ecosystem != "" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestScopeAndProvenance(t *testing.T) {
	raw := strings.Replace(example, `,{"ref":"lib","dependsOn":[]}`, "", 1)
	for _, invalid := range [][2]string{{"", "fs"}, {"h", ""}, {"a b", "fs"}, {"h", "\x00"}, {"h", strings.Repeat("r", 257)}} {
		if got, err := sbom.Components([]byte(raw), invalid[0], invalid[1]); err == nil || got != nil {
			t.Fatal("accepted invalid scope")
		}
	}
	var ids, sources []string
	for _, scope := range [][2]string{{"h", "fs"}, {"host", "fs"}, {"h", "other"}} {
		got, err := sbom.Components([]byte(raw), scope[0], scope[1])
		if err != nil || len(got) != 2 || got[1].Dependencies != nil || slices.Contains(ids, got[1].ID) {
			t.Fatalf("scope %v: got %v, %v", scope, got, err)
		}
		ids = append(ids, got[1].ID)
		sources = append(sources, got[1].Provenance)
	}
	next, err := sbom.Components([]byte(raw+"\n"), "h", "fs")
	if err != nil || len(next) != 2 || ids[0] != next[1].ID || sources[0] == next[1].Provenance {
		t.Fatal("stable ID or document provenance lost")
	}
}

func TestSizeLimits(t *testing.T) {
	padded := []byte(example + strings.Repeat(" ", 1<<20-len(example)))
	if _, err := sbom.Components(padded, "h", "fs"); err != nil {
		t.Fatal(err)
	}
	if _, err := sbom.Components(append(padded, ' '), "h", "fs"); err == nil {
		t.Fatal("accepted oversized document")
	}
	const format = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[%s],"dependencies":[%s]}`
	var components, dependencies, refs []string
	for i := range 2049 {
		components = append(components, fmt.Sprintf(`{"type":"library","bom-ref":"l%d","name":"lib","version":"1"}`, i))
		if i >= 8 && i < 1032 {
			refs = append(refs, fmt.Sprintf(`"l%d"`, i))
		}
	}
	for i := range 8 {
		dependencies = append(dependencies, fmt.Sprintf(`{"ref":"l%d","dependsOn":[%s]}`, i, strings.Join(refs, ",")))
	}
	for _, tt := range []struct {
		count, lists int
		valid        bool
	}{{0, 0, false}, {2048, 8, true}, {2049, 8, false}, {2048, 9, false}} {
		deps := append(dependencies, `{"ref":"l8","dependsOn":["l9"]}`)
		raw := fmt.Sprintf(format, strings.Join(components[:tt.count], ","), strings.Join(deps[:tt.lists], ","))
		if _, err := sbom.Components([]byte(raw), "h", "fs"); (err == nil) != tt.valid {
			t.Errorf("%+v: %v", tt, err)
		}
	}
}
