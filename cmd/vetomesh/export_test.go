package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
)

func TestExportRejectsUnsupportedProfileBeforeOutput(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"export", "other", "json", "unused"}, &out); code == 0 || out.Len() != 0 {
		t.Fatalf("unsupported mapping emitted %d bytes, exit %d", out.Len(), code)
	}
}

func TestNormalizedExportRetainsAndRestoresExactNativeBytes(t *testing.T) {
	path := "../../internal/exporters/testdata/native.json"
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(original))
	store := t.TempDir()
	var out, diagnostics bytes.Buffer
	for _, profile := range []string{exporters.ECSProfile, exporters.OCSFProfile} {
		args := []string{profile, "json", path, "--native-store", store}
		out.Reset()
		if code := runExport(args, &out, &diagnostics); code != 0 || !bytes.Contains(out.Bytes(), []byte(digest)) {
			t.Fatalf("%s export exit %d: %s", profile, code, diagnostics.String())
		}
		once := append([]byte(nil), out.Bytes()...)
		out.Reset()
		if code := runExport(args, &out, &diagnostics); code != 0 || !bytes.Equal(once, out.Bytes()) {
			t.Fatalf("%s duplicate export changed the record", profile)
		}
	}
	out.Reset()
	if code := runExport([]string{"native-ref-v1", digest, store}, &out, &diagnostics); code != 0 || !bytes.Equal(out.Bytes(), original) {
		t.Fatalf("could not restore exact source bytes: %s", diagnostics.String())
	}
	name, err := nativeObjectName(digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, name), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"native-ref-v1", digest, store},
		{exporters.ECSProfile, "json", path, "--native-store", store},
		{exporters.OCSFProfile, "json", path, "--native-store", filepath.Join(store, "absent")},
	} {
		out.Reset()
		if code := runExport(args, &out, &diagnostics); code == 0 || out.Len() != 0 {
			t.Fatal("export emitted a record without retained verified original bytes")
		}
	}
}

type shortOutput struct{}

func (shortOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, errors.New("output failure") }

func TestExportFileAndOutputFailures(t *testing.T) {
	path := "../../internal/exporters/testdata/native.json"
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"otlp-logs-v1", "json", path}
	var out, diagnostics bytes.Buffer
	if code := runExport(args, &out, &diagnostics); code != 0 || !bytes.Contains(out.Bytes(), []byte("resourceLogs")) {
		t.Fatalf("export exit %d: %s", code, diagnostics.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("source file changed")
	}
	if code := runExport(args, shortOutput{}, &diagnostics); code == 0 {
		t.Fatal("ignored short write")
	}
	if code := runExport(args, brokenOutput{}, &diagnostics); code == 0 {
		t.Fatal("ignored write failure")
	}
	dir := t.TempDir()
	for _, tc := range []struct{ name, body string }{
		{"invalid", "{}"}, {"unknown native field", strings.Replace(string(original), `"schema_version"`, `"new_authority":true,"schema_version"`, 1)},
		{"unsupported version", strings.Replace(string(original), "v1alpha1", "v2", 1)},
		{"oversized", strings.Repeat(" ", plugin.MaxEnvelopeBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(dir, tc.name)
			if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if code := runExport([]string{"otlp-logs-v1", "json", file}, &out, &diagnostics); code == 0 || out.Len() != 0 {
				t.Fatal("invalid source emitted a record")
			}
		})
	}
}
