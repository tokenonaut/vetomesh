package oci

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"

	"github.com/tokenonaut/vetomesh/internal/scenario"
)

const (
	wrapperType  = "application/vnd.oci.image.manifest.v1+json"
	configType   = "application/vnd.vetomesh.scenario.v1+json"
	artifactID   = "io.vetomesh.artifact.id"
	artifactRole = "io.vetomesh.artifact.role"
)

type object = map[string]any

func encode(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func blob(t *testing.T, dir, mediaType string, raw []byte) object {
	t.Helper()
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	write(t, filepath.Join(dir, "blobs", "sha256", sum), raw)
	return object{"mediaType": mediaType, "digest": "sha256:" + sum, "size": len(raw)}
}

type fixture struct {
	dir      string
	manifest object
	document object
	layer    object
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	example, err := os.ReadFile("../../../docs/spec/contracts/scenario.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := scenario.Read(bytes.NewReader(example), scenario.YAML)
	if err != nil {
		t.Fatal(err)
	}
	var obj object
	if err := json.Unmarshal(doc.JSON(), &obj); err != nil {
		t.Fatal(err)
	}
	layer := blob(t, dir, "text/plain", []byte("example report"))
	layer["annotations"] = object{artifactID: "report", artifactRole: "TEST_REPORT"}
	obj["spec"].(object)["artifacts"] = []object{{"id": "report", "role": "TEST_REPORT", "digest": layer["digest"], "mediaType": "text/plain", "sizeBytes": layer["size"]}}
	config := blob(t, dir, configType, encode(t, obj))
	return fixture{dir, object{"schemaVersion": 2, "mediaType": wrapperType, "config": config, "layers": []object{layer}}, obj, layer}
}

func (f fixture) pin(t *testing.T) string {
	t.Helper()
	desc := blob(t, f.dir, wrapperType, encode(t, f.manifest))
	write(t, filepath.Join(f.dir, "index.json"), encode(t, object{"schemaVersion": 2, "manifests": []object{desc}}))
	return desc["digest"].(string)
}

func TestReadPinnedLayout(t *testing.T) {
	f := newFixture(t)
	pin := f.pin(t)
	b, err := Read(f.dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	if b.ManifestSize != int64(len(encode(t, f.manifest))) || !bytes.Equal(b.Scenario.JSON(), encode(t, f.document)) {
		t.Fatal("returned wrong manifest size or scenario")
	}
	digest := f.layer["digest"].(string)
	data, ok := b.Layer(digest)
	if !ok || string(data) != "example report" {
		t.Fatal("missing verified layer content")
	}
	data[0] = 'X'
	fresh, _ := b.Layer(digest)
	if string(fresh) != "example report" {
		t.Fatal("layer content changed after returning to caller")
	}
}

func TestReadUsesRawDigestAndIgnoresIndexForDiscovery(t *testing.T) {
	f := newFixture(t)
	// A signature pins the exact serialized bytes, including insignificant whitespace.
	data := append(encode(t, f.manifest), '\n')
	desc := blob(t, f.dir, wrapperType, data)
	write(t, filepath.Join(f.dir, "index.json"), []byte(`{"schemaVersion":2,"manifests":[]}`))
	b, err := Read(f.dir, desc["digest"].(string))
	if err != nil || b.ManifestSize != int64(len(data)) {
		t.Fatalf("size=%v err=%v", b.ManifestSize, err)
	}
}

func TestScenarioArtifactJSONInteger(t *testing.T) {
	f := newFixture(t)
	raw := bytes.Replace(encode(t, f.document), []byte(`"sizeBytes":14`), []byte(`"sizeBytes":1.4e1`), 1)
	f.manifest["config"] = blob(t, f.dir, configType, raw)
	if _, err := Read(f.dir, f.pin(t)); err != nil {
		t.Fatal(err)
	}
}

func expectRejection(t *testing.T, dir, pin string, want domain.ErrorCode) {
	t.Helper()
	b, err := Read(dir, pin)
	var cause *domain.Error
	if !errors.As(err, &cause) || cause.Code != want {
		t.Fatalf("Read returned %v, want %s", err, want)
	}
	if b.ManifestSize != 0 || len(b.Scenario.JSON()) != 0 {
		t.Fatal("partial result after failure")
	}
}

func TestReadRejectsUnboundLayers(t *testing.T) {
	cases := map[string]func(f fixture){
		"unlisted layer":      func(f fixture) { f.manifest["layers"] = []object{f.layer, f.layer} },
		"missing layer":       func(f fixture) { f.manifest["layers"] = []object{} },
		"missing annotations": func(f fixture) { delete(f.layer, "annotations") },
		"wrong id":            func(f fixture) { f.layer["annotations"].(object)[artifactID] = "different" },
		"wrong role":          func(f fixture) { f.layer["annotations"].(object)[artifactRole] = "SBOM" },
		"wrong digest":        func(f fixture) { f.layer["digest"] = "sha256:" + strings.Repeat("0", 64) },
		"wrong size":          func(f fixture) { f.layer["size"] = 13 },
		"wrong media type":    func(f fixture) { f.layer["mediaType"] = "application/json" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			change(f)
			expectRejection(t, f.dir, f.pin(t), domain.CodeIntegrityFailed)
		})
	}
}

func TestReadRejectsAmbiguousOrExternalDescriptors(t *testing.T) {
	cases := map[string]func(f fixture){
		"missing layers":        func(f fixture) { delete(f.manifest, "layers") },
		"null layers":           func(f fixture) { f.manifest["layers"] = nil },
		"index media type":      func(f fixture) { f.manifest["mediaType"] = "application/vnd.oci.image.index.v1+json" },
		"wrong config type":     func(f fixture) { f.manifest["config"].(object)["mediaType"] = "application/json" },
		"subject":               func(f fixture) { f.manifest["subject"] = f.layer },
		"unknown artifact type": func(f fixture) { f.manifest["artifactType"] = "text/plain" },
		"inline data":           func(f fixture) { f.layer["data"] = "ZXZpZGVuY2U=" },
		"remote URL":            func(f fixture) { f.layer["urls"] = []string{"https://example.invalid/layer"} },
		"case alias":            func(f fixture) { f.layer["Size"] = 3 },
		"missing size":          func(f fixture) { delete(f.layer, "size") },
		"negative size":         func(f fixture) { f.layer["size"] = -1 },
		"config traversal":      func(f fixture) { f.manifest["config"].(object)["digest"] = "../../outside" },
		"layer traversal":       func(f fixture) { f.layer["digest"] = "sha256:../unsafe" },
		"unsupported hash":      func(f fixture) { f.layer["digest"] = "sha512:" + strings.Repeat("0", 128) },
		"invalid annotation":    func(f fixture) { f.layer["annotations"].(object)["number"] = 6 },
		"too many layers": func(f fixture) {
			layers := make([]object, 129)
			for i := range layers {
				layers[i] = f.layer
			}
			f.manifest["layers"] = layers
		},
		"oversized layer":  func(f fixture) { f.layer["size"] = (16 << 20) + 1 },
		"oversized config": func(f fixture) { f.manifest["config"].(object)["size"] = (1 << 20) + 1 },
		"oversized bundle": func(f fixture) {
			f.layer["size"] = 16 << 20
			f.manifest["layers"] = []object{f.layer, f.layer, f.layer, f.layer}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			change(f)
			expectRejection(t, f.dir, f.pin(t), domain.CodeInvalidArgument)
		})
	}
}

func TestRejectAmbiguousJSONAndUnsupportedVersion(t *testing.T) {
	f := newFixture(t)
	raw := bytes.Replace(encode(t, f.manifest), []byte(`"schemaVersion":2`), []byte(`"schemaVersion":2,"schemaVersion":2`), 1)
	desc := blob(t, f.dir, wrapperType, raw)
	expectRejection(t, f.dir, desc["digest"].(string), domain.CodeInvalidArgument)
	f.manifest["schemaVersion"] = 3
	expectRejection(t, f.dir, f.pin(t), domain.CodeUnsupportedVersion)

	f.manifest["schemaVersion"] = 2
	f.document["spec"].(object)["specVersion"] = "99.0.0"
	f.manifest["config"] = blob(t, f.dir, configType, encode(t, f.document))
	expectRejection(t, f.dir, f.pin(t), domain.CodeUnsupportedVersion)
	f.manifest["config"] = blob(t, f.dir, configType, []byte(`{"spec":{},"spec":{}}`))
	expectRejection(t, f.dir, f.pin(t), domain.CodeInvalidArgument)
}

func blobPath(dir, digest string) string {
	return filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
}

func TestRejectChangedOrMissingContent(t *testing.T) {
	for _, target := range []string{"wrapper", "config", "layer"} {
		for _, change := range []string{"hash", "length", "absent"} {
			t.Run(target+"/"+change, func(t *testing.T) {
				f := newFixture(t)
				pin := f.pin(t)
				digest := map[string]string{"wrapper": pin, "config": f.manifest["config"].(object)["digest"].(string), "layer": f.layer["digest"].(string)}[target]
				path := blobPath(f.dir, digest)
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				switch change {
				case "hash":
					raw[0] ^= 1
					write(t, path, raw)
				case "length":
					write(t, path, raw[:len(raw)-1])
				case "absent":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				expectRejection(t, f.dir, pin, domain.CodeIntegrityFailed)
			})
		}
	}
}

func TestReadRejectsInvalidRoot(t *testing.T) {
	f := newFixture(t)
	pin := f.pin(t)
	for _, bad := range []string{"", "latest", "sha256:../oci-layout", strings.ToUpper(pin), "sha256:" + strings.Repeat("f", 65)} {
		expectRejection(t, f.dir, bad, domain.CodeInvalidArgument)
	}
	if err := os.Truncate(blobPath(f.dir, pin), (1<<20)+1); err != nil {
		t.Fatal(err)
	}
	expectRejection(t, f.dir, pin, domain.CodeInvalidArgument)
	write(t, filepath.Join(f.dir, "oci-layout"), []byte(`{"imageLayoutVersion":"unknown"}`))
	expectRejection(t, f.dir, pin, domain.CodeInvalidArgument)
}
