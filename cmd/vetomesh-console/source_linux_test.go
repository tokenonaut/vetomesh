package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func startConsole(t *testing.T, args []string) (string, string, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, args, nil, writer)
		writer.CloseWithError(err)
		done <- err
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		reader.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	lines := bufio.NewScanner(reader)
	if !lines.Scan() {
		t.Fatalf("start console: %v", lines.Err())
	}
	base := strings.TrimPrefix(lines.Text(), "Local console ")
	if !lines.Scan() {
		t.Fatal("missing session information")
	}
	return base, strings.TrimPrefix(lines.Text(), "Access token: "), stop
}

func TestSignedReportsDuringSession(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-dir", filepath.Join(t.TempDir(), "state"), "-tenant", "team", "-source", "approved", "-port", "0", "-source-key", hex.EncodeToString(pub)}
	base, token, stop := startConsole(t, args)
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	const raw = `{"apiVersion":"v1alpha1","tenantId":"team","sourceId":"approved","snapshotId":"s1","revision":1,"asOf":"2026-01-01T00:00:00Z","expiresAt":"2026-01-02T00:00:00Z","completeness":"COMPLETE","hosts":[],"systems":[],"entities":[],"software":[],"usages":[]}`
	sign := func(body string) string {
		return hex.EncodeToString(ed25519.Sign(key, []byte("vetomesh.console.snapshot.v1\x00"+body)))
	}
	state := func() model.State {
		t.Helper()
		req, _ := http.NewRequest("GET", base+"ui/v1/state", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var s model.State
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&s) != nil {
			t.Fatal("state unavailable")
		}
		if s.SourceKeyID != fmt.Sprintf("sha256:%x", sha256.Sum256(pub)) {
			t.Fatal("missing source identity")
		}
		return s
	}
	post := func(body, sig string, header string, code int) {
		t.Helper()
		req, _ := http.NewRequest("POST", base+"ingest/v1/snapshots", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if sig != "" {
			req.Header.Set("X-VetoMesh-Signature", sig)
		}
		switch header {
		case "bearer":
			req.Header.Set("Authorization", "Bearer "+token)
		case "origin":
			req.Header.Set("Origin", strings.TrimSuffix(base, "/"))
		case "duplicate":
			req.Header.Add("X-VetoMesh-Signature", sig)
		case "query":
			req.URL.RawQuery = "source=other"
		case "encoded":
			req.Header.Set("Content-Encoding", "gzip")
		case "host":
			req.Host = "example.invalid"
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != code {
			t.Errorf("%s got %d, want %d", header, res.StatusCode, code)
		}
	}
	post(raw, "", "", 401)
	post(raw, sign(raw), "origin", 403)
	post(raw, sign(raw), "bearer", 403)
	post(raw, sign(raw), "duplicate", 401)
	post(raw, sign(raw), "host", 403)
	post(raw, sign(raw), "query", 400)
	post(raw, sign(raw), "encoded", 415)
	post(raw+" ", sign(raw), "", 401)
	other := strings.Replace(raw, "team", "other", 1)
	post(other, sign(other), "", 409)
	if s := state(); s.Freshness != "EMPTY" || len(s.History) != 0 {
		t.Fatal("failed requests changed state")
	}
	post(raw, sign(raw), "", 204)
	post(raw, sign(raw), "", 204)
	stop()
	base, token, _ = startConsole(t, args)
	if s := state(); s.Freshness != "STALE" || len(s.History) != 1 || s.Snapshot.SnapshotID != "s1" {
		t.Fatal("restart or duplicate changed state")
	}
}

func TestSignedModeRejectsAmbiguousStartup(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(pub)
	for _, flags := range [][]string{{"-source-key="}, {"-source-key", "bad"}, {"-source-key", pin, "-source-key", pin}, {"-source-key", pin, "-import", "-"}} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		args := []string{"-dir", filepath.Join(t.TempDir(), "state"), "-tenant", "team", "-source", "approved", "-port", "0"}
		if run(ctx, append(args, flags...), strings.NewReader("{}"), io.Discard) == nil {
			t.Fatal("ambiguous startup accepted")
		}
	}
}
