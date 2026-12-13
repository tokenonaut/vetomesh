package observation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestDirectPlatformDescriptorRequiresPinnedOriginalBytes(t *testing.T) {
	config := []byte(`{"architecture":"amd64","os":"linux","config":{"Env":["PRIVATE=ignored"]},"rootfs":{"type":"layers","diff_ids":["sha256:` + strings.Repeat("a", 64) + `"]}}`)
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(config))
	manifest := func(size int, mediaType string) []byte {
		t.Helper()
		wire, err := json.Marshal(map[string]any{
			"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
			"config": map[string]any{"mediaType": mediaType, "digest": configDigest, "size": size},
			"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + strings.Repeat("b", 64), "size": 87}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	const configType = "application/vnd.oci.image.config.v1+json"
	valid := manifest(len(config), configType)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(valid))
	const repo = "registry.example/a/tool@"
	for _, trial := range []struct {
		name         string
		wire, config []byte
		pin          string
		size         int
		arch         string
		prefix       string
		want         bool
	}{
		{"original platform bytes", valid, config, digest, len(valid), "amd64", repo, true},
		{"wrong config descriptor size", manifest(len(config)-1, configType), config, "", 0, "amd64", repo, false},
		{"wrong config media type", manifest(len(config), "application/octet-stream"), config, "", 0, "amd64", repo, false},
		{"different platform", valid, config, digest, len(valid), "arm64", repo, false},
		{"wrong manifest descriptor size", valid, config, digest, len(valid) - 1, "amd64", repo, false},
		{"changed manifest with same config", append(append([]byte(nil), valid...), '\n'), config, digest, 0, "amd64", repo, false},
		{"changed config", valid, append(append([]byte(nil), config...), '\n'), digest, len(valid), "amd64", repo, false},
		{"unqualified named image", valid, config, digest, len(valid), "amd64", "tool@", false},
		{"image index", []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`), config, "", 0, "amd64", repo, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			if trial.pin == "" {
				trial.pin = fmt.Sprintf("sha256:%x", sha256.Sum256(trial.wire))
			}
			if trial.size == 0 {
				trial.size = len(trial.wire)
			}
			e := directComponentImageEnrollment{Reference: trial.prefix + trial.pin, ManifestSize: int64(trial.size)}
			got, ok := verifyDirectComponentImage(e, trial.pin, trial.arch, trial.wire, trial.config)
			if ok != trial.want || ok && got.configDigest != configDigest {
				t.Fatalf("image association = %+v, verified = %t", got, ok)
			}
		})
	}
}
