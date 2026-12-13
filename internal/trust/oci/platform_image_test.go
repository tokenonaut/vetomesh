package oci

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestPlatformImageAliasChecksOriginalTetragonBytes(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("testdata/tetragon-v1.8.0/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const repo = "quay.io/cilium/tetragon@"
	const indexDigest = "sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
	const platformDigest = "sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f"
	const configDigest = "sha256:189763672677480d714c762aeb693e129d186597e7d84319c66615c1725ec297"
	index, manifest, config := read("index"), read("manifest-linux-amd64"), read("image-config")
	var doc struct {
		SchemaVersion int               `json:"schemaVersion"`
		MediaType     string            `json:"mediaType"`
		Manifests     []json.RawMessage `json:"manifests"`
	}
	if err := json.Unmarshal(index, &doc); err != nil || len(doc.Manifests) != 2 {
		t.Fatal(err)
	}
	duplicate := doc
	duplicate.Manifests = []json.RawMessage{doc.Manifests[0], doc.Manifests[1], doc.Manifests[0]}
	ambiguous, err := json.Marshal(duplicate)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, direct, alias     string
		index, manifest, config []byte
		valid                   bool
	}{
		{"pinned original bytes", repo + platformDigest, repo + indexDigest, index, manifest, config, true},
		{"different repository", repo + platformDigest, "other.example/tetragon@" + indexDigest, index, manifest, config, false},
		{"index as desired platform", repo + indexDigest, repo + indexDigest, index, index, config, false},
		{"duplicate matching platform", repo + platformDigest, fmt.Sprintf("%ssha256:%x", repo, sha256.Sum256(ambiguous)), ambiguous, manifest, config, false},
		{"index drift", repo + platformDigest, repo + indexDigest, append(bytes.Clone(index), ' '), manifest, config, false},
		{"platform drift", repo + platformDigest, repo + indexDigest, index, append(bytes.Clone(manifest), ' '), config, false},
		{"config drift", repo + platformDigest, repo + indexDigest, index, manifest, append(bytes.Clone(config), ' '), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin := PlatformImageAlias{Reference: tc.alias, Index: tc.index, Manifest: tc.manifest, Config: tc.config}
			got, ok := pin.Verify(tc.direct)
			if ok != tc.valid || ok && got != configDigest {
				t.Fatalf("verified = %t with config %q", ok, got)
			}
		})
	}
	for _, platform := range []struct {
		name, os, arch, variant string
	}{
		{name: "distinct canonical match", os: "linux", arch: "amd64"},
		{name: "OS case", os: "Linux", arch: "amd64"},
		{name: "architecture case", os: "linux", arch: "AMD64"},
		{name: "x86 underscore", os: "linux", arch: "x86_64"},
		{name: "x86 hyphen", os: "linux", arch: "x86-64"},
		{name: "AMD64 v1 variant", os: "linux", arch: "amd64", variant: "v1"},
		{name: "AMD64 v3 variant", os: "linux", arch: "amd64", variant: "v3"},
	} {
		t.Run(platform.name, func(t *testing.T) {
			var other map[string]json.RawMessage
			if err := json.Unmarshal(doc.Manifests[1], &other); err != nil {
				t.Fatal(err)
			}
			platformBytes, err := json.Marshal(map[string]string{
				"os": platform.os, "architecture": platform.arch, "variant": platform.variant,
			})
			if err != nil {
				t.Fatal(err)
			}
			other["platform"] = platformBytes
			otherBytes, err := json.Marshal(other)
			if err != nil {
				t.Fatal(err)
			}
			mutated := doc
			mutated.Manifests = []json.RawMessage{doc.Manifests[0], otherBytes}
			indexBytes, err := json.Marshal(mutated)
			if err != nil {
				t.Fatal(err)
			}
			pin := PlatformImageAlias{
				Reference: fmt.Sprintf("%ssha256:%x", repo, sha256.Sum256(indexBytes)),
				Index:     indexBytes, Manifest: manifest, Config: config,
			}
			if _, ok := pin.Verify(repo + platformDigest); ok {
				t.Fatal("verified an index with a competing Linux amd64 descriptor")
			}
		})
	}
}
