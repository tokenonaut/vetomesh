package main_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCLIValidateReportsContractOnly(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "vetomesh")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	for _, tc := range []struct {
		name  string
		args  []string
		exit  int
		valid bool
		code  string
	}{
		{"valid", []string{"validate", "../../docs/spec/contracts/scenario.example.yaml"}, 0, true, ""},
		{"duplicate", []string{"validate", "../../tests/fixtures/scenario/duplicate-key.json"}, 1, false, "INVALID_ARGUMENT"},
		{"unsupported version", []string{"validate", "../../tests/fixtures/scenario/unsupported-version.json"}, 1, false, "UNSUPPORTED_VERSION"},
		{"missing file", []string{"validate", "../../tests/fixtures/scenario/absent.yaml"}, 2, false, "INVALID_ARGUMENT"},
		{"usage", nil, 2, false, "INVALID_ARGUMENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(binary, tc.args...)
			output, err := cmd.Output()
			exit := 0
			if err != nil {
				if failure, ok := err.(*exec.ExitError); ok {
					exit = failure.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			if exit != tc.exit {
				t.Fatalf("exit = %d, want %d; %s", exit, tc.exit, output)
			}
			var report struct {
				Scope                string `json:"scope"`
				Valid                bool   `json:"valid"`
				ActivationAuthorized *bool  `json:"activationAuthorized"`
				Violations           []struct {
					Code    string `json:"code"`
					Path    string `json:"path"`
					Message string `json:"message"`
				} `json:"violations"`
			}
			if err := json.Unmarshal(output, &report); err != nil {
				t.Fatalf("non-JSON result: %v\n%s", err, output)
			}
			if report.Scope != "CONTRACT_ONLY" || report.Valid != tc.valid || report.ActivationAuthorized == nil || *report.ActivationAuthorized {
				t.Fatalf("misleading CLI result: %s", output)
			}
			if tc.code != "" && (len(report.Violations) == 0 || report.Violations[0].Code != tc.code) {
				t.Fatalf("missing error code %s: %s", tc.code, output)
			}
		})
	}
}
