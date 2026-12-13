package operator

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAuditStatusPatchesOnlyOwnedStatusWithExactCAS(t *testing.T) {
	const objectPath = "/apis/vetomesh.security.example/v1alpha1/namespaces/apps/mitigationdeployments/audit"
	for _, test := range []struct {
		name, status string
		stale        bool
	}{
		{"absent status", "", false},
		{"preserve existing status", `,"status":{"bindingUIDs":["existing-uid"]}`, false},
		{"stale resource version", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			patches := make(chan []string, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == objectPath && r.Method == http.MethodGet && r.Header.Get("Authorization") == "Bearer reader":
					fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","metadata":{"name":"audit","namespace":"apps","uid":"uid-fixture","resourceVersion":"7","generation":3},"spec":{"ownerMode":"API"}%s}`, test.status)
				case r.URL.Path == objectPath+"/status" && r.Method == http.MethodPatch && r.Header.Get("Authorization") == "Bearer status-writer":
					if r.Header.Get("Content-Type") != "application/json-patch+json" {
						t.Error("wrong patch content type")
					}
					var ops []struct {
						Op, Path string
						Value    json.RawMessage
					}
					if err := json.NewDecoder(r.Body).Decode(&ops); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					var got []string
					for _, op := range ops {
						got = append(got, op.Op+" "+op.Path+" "+string(op.Value))
					}
					patches <- got
					if test.stale {
						w.WriteHeader(http.StatusUnprocessableEntity)
					}
				default:
					t.Errorf("unexpected method, path or credential: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			readerPath, writerPath := filepath.Join(dir, "reader"), filepath.Join(dir, "writer")
			if err := os.WriteFile(readerPath, []byte("reader"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(writerPath, []byte("status-writer"), 0600); err != nil {
				t.Fatal(err)
			}
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			reader, err := NewKubernetesIntentWithCA(server.URL, "apps", "audit", readerPath, ca)
			if err != nil {
				t.Fatal(err)
			}
			writer, err := NewKubernetesIntentWithCA(server.URL, "apps", "audit", writerPath, ca)
			if err != nil {
				t.Fatal(err)
			}
			d, hasStatus, err := reader.ReadAuditTarget(t.Context())
			if err != nil || hasStatus != (test.status != "") {
				t.Fatal(hasStatus, err)
			}
			if err := writer.PatchInitialAudit(t.Context(), d, hasStatus); (err != nil) != test.stale {
				t.Fatal(err)
			}
			want := []string{`test /metadata/uid "uid-fixture"`, `test /metadata/resourceVersion "7"`, `test /metadata/generation 3`}
			if hasStatus {
				want = append(want, `add /status/phase "Audit"`, `add /status/observedGeneration 3`)
			} else {
				want = append(want, `add /status {"observedGeneration":3,"phase":"Audit"}`)
			}
			if got := <-patches; !slices.Equal(got, want) {
				t.Fatalf("patch %q, want %q", got, want)
			}
		})
	}
}
