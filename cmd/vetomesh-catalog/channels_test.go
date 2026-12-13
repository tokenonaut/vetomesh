package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

const (
	channelMedia = "application/vnd.vetomesh.release-channel.v1alpha1+json"
	channelRepo  = "registry.example/catalog/observation"
	channelSHA   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestCatalogChannelProcess(t *testing.T) {
	if os.Getenv("VETOMESH_CATALOG_CHANNEL_TEST_CHILD") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append(os.Args[:1:1], os.Args[i+1:]...)
			break
		}
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
}

func channelPolicyJSON(t *testing.T, pub ed25519.PublicKey, now time.Time) []byte {
	t.Helper()
	pin := func(id string) map[string]any {
		return map[string]any{
			"channelId": id, "scenarioId": "observer", "repository": channelRepo, "releasePolicyId": "approved",
			"notBefore": now.Add(-time.Hour).Format(time.RFC3339Nano), "notAfter": now.Add(time.Hour).Format(time.RFC3339Nano),
			"signer": map[string]string{"identity": "publisher", "issuer": "https://issuer.example", "publicKey": base64.StdEncoding.EncodeToString(pub)},
		}
	}
	return jsonBytes(t, map[string]any{"version": "v1alpha1", "channels": []any{pin("stable"), pin("short")}})
}

func channelClaims(id string, sequence uint64, now time.Time) signatures.ChannelClaims {
	return signatures.ChannelClaims{
		Version: "v1alpha1", ChannelID: id, ScenarioID: "observer", Repository: channelRepo, Digest: channelSHA,
		ReleasePolicyID: "approved", Sequence: strconv.FormatUint(sequence, 10),
		PublishedAt: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(30 * time.Minute).Format(time.RFC3339Nano),
		Identity: "publisher", Issuer: "https://issuer.example", State: signatures.ChannelRelease,
	}
}

func signChannel(t *testing.T, claims signatures.ChannelClaims, private ed25519.PrivateKey, pinned ed25519.PublicKey, pad bool) []byte {
	t.Helper()
	payload := jsonBytes(t, claims)
	if pad {
		payload = append([]byte(" \n\t"), payload...)
	}
	pae := append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(channelMedia), channelMedia, len(payload)), payload...)
	return jsonBytes(t, map[string]any{
		"payloadType": channelMedia, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"keyid": fmt.Sprintf("sha256:%x", sha256.Sum256(pinned)),
			"sig":   base64.StdEncoding.EncodeToString(ed25519.Sign(private, pae)),
		}},
	})
}

func jsonBytes(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestChannelPinsExactScopeAndSignedBytes(t *testing.T) {
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotatedKey, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	policy, err := signatures.ParseChannelPolicy(channelPolicyJSON(t, pub, now))
	if err != nil {
		t.Fatal(err)
	}
	claims := channelClaims("stable", 1, now)
	genuine := signChannel(t, claims, secret, pub, true)
	if got, err := policy.Verify(genuine, now); err != nil || got.ChannelClaims != claims {
		t.Fatalf("signed noncanonical whitespace was not verified as exact bytes: %+v %v", got, err)
	}
	for _, tt := range []struct {
		change func(*signatures.ChannelClaims)
	}{
		{func(c *signatures.ChannelClaims) { c.ChannelID = "unapproved" }},
		{func(c *signatures.ChannelClaims) { c.ScenarioID = "other" }},
		{func(c *signatures.ChannelClaims) { c.Repository = "other.example/catalog/observation" }},
		{func(c *signatures.ChannelClaims) { c.ReleasePolicyID = "other" }},
		{func(c *signatures.ChannelClaims) { c.Issuer = "https://other.example" }},
		{func(c *signatures.ChannelClaims) { c.Sequence = "18446744073709551616" }},
		{func(c *signatures.ChannelClaims) { c.State = signatures.ChannelWithdrawal }},
	} {
		bad := claims
		tt.change(&bad)
		if _, err := policy.Verify(signChannel(t, bad, secret, pub, false), now); err == nil {
			t.Errorf("accepted altered claims %+v", bad)
		}
	}
	if _, err := policy.Verify(signChannel(t, claims, other, pub, false), now); err == nil {
		t.Fatal("accepted signature from an unpinned key")
	}
	if _, err := policy.Verify(genuine, now.Add(30*time.Minute)); err == nil {
		t.Fatal("accepted an expired channel")
	}
	rotated, err := signatures.ParseChannelPolicy(channelPolicyJSON(t, rotatedKey, now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Verify(genuine, now); err == nil {
		t.Fatal("accepted a retired signing key after policy rotation")
	}
	if _, err := rotated.Verify(signChannel(t, claims, other, rotatedKey, false), now); err != nil {
		t.Fatalf("rejected the newly pinned signing key: %v", err)
	}
}

func TestPostgresSignedChannelCLI(t *testing.T) {
	dsn := os.Getenv("VETOMESH_CHANNEL_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_CHANNEL_TEST_DSN to an empty disposable PostgreSQL database")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, file := range []string{"postgres.sql", "channels.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "catalog", file))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	readerDSN := channelLogin(t, db, dsn, "reader")
	writerDSN := channelLogin(t, db, dsn, "channel")
	snapshotDSN := channelLogin(t, db, dsn, "snapshot")
	if _, err := db.ExecContext(t.Context(), `
		ALTER TABLE vetomesh_catalog.current_snapshot
		ADD CONSTRAINT test_synchronous_snapshot_publication
		CHECK (current_setting('synchronous_commit') = 'on') NOT VALID
	`); err != nil {
		t.Fatal(err)
	}
	snapshotDB, err := sql.Open("postgres", snapshotDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshotDB.Close()
	var commitMode string
	if err := snapshotDB.QueryRowContext(t.Context(), `SHOW synchronous_commit`).Scan(&commitMode); err != nil || commitMode != "off" {
		t.Fatalf("snapshot publisher session default = %q, err=%v", commitMode, err)
	}
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	localPolicy := save("policy.json", channelPolicyJSON(t, pub, now))
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestCatalogChannelProcess$", "--"}, args...)...)
		connection := snapshotDSN
		if args[0] == "-postgres" {
			connection = readerDSN
		}
		if args[0] == "-publish-channel" {
			connection = writerDSN
		}
		cmd.Env = append(os.Environ(), "VETOMESH_CATALOG_CHANNEL_TEST_CHILD=1", "VETOMESH_CATALOG_DSN="+connection)
		return cmd
	}
	wantCommand := func(accept bool, args ...string) {
		t.Helper()
		output, err := command(args...).CombinedOutput()
		if (err == nil) != accept {
			t.Fatalf("catalog command accepted=%t want=%t: %v %s", err == nil, accept, err, output)
		}
	}
	publish := func(path string, accept bool) {
		t.Helper()
		wantCommand(accept, "-publish-channel", path, "-channel-policy", localPolicy)
	}
	releaseRow := `{"scenarioId":"observer","repository":"` + channelRepo + `","digest":"` + channelSHA + `"}` + "\n"
	snapshot := save("index.ndjson", []byte(releaseRow))
	first := signChannel(t, channelClaims("stable", 1, now), secret, pub, true)
	firstPath := save("first.json", first)
	publish(firstPath, false)
	wantCommand(true, "-publish", snapshot)
	publish(firstPath, true)
	publish(firstPath, true)
	publish(save("conflict.json", signChannel(t, channelClaims("stable", 1, now), secret, pub, false)), false)

	startServer := func() (string, func()) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		cmd := command("-postgres", "-listen", addr, "-channel-policy", localPolicy)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop := sync.OnceFunc(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		t.Cleanup(stop)
		client := &http.Client{Timeout: time.Second}
		base := "http://" + addr
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			res, err := client.Get(base + "/v1/releases")
			if err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					return base, stop
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("catalog CLI did not start")
		return "", stop
	}
	base, stop := startServer()
	lookup := func(id string, status int, expected []byte) {
		t.Helper()
		client := &http.Client{Timeout: 2 * time.Second}
		res, err := client.Get(base + "/v1/channel?channelId=" + id)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, signatures.MaxDocumentBytes+1))
		if err != nil || res.Header.Get("Cache-Control") != "no-store" || res.StatusCode != status || (expected != nil && !bytes.Equal(raw, expected)) {
			t.Fatalf("lookup %s: %d body %q, err=%v", id, res.StatusCode, raw, err)
		}
	}
	lookup("stable", 200, first)
	second := save("second.json", signChannel(t, channelClaims("stable", 2, now), secret, pub, false))
	third := signChannel(t, channelClaims("stable", 3, now), secret, pub, true)
	thirdPath := save("third.json", third)
	secondResult := make(chan []byte, 1)
	go func() {
		output, err := command("-publish-channel", second, "-channel-policy", localPolicy).CombinedOutput()
		if err != nil {
			secondResult <- output
			return
		}
		secondResult <- nil
	}()
	publish(thirdPath, true)
	if output := <-secondResult; output != nil && !strings.Contains(string(output), "channel sequence") {
		t.Fatalf("concurrent lower publication failed unexpectedly: %s", output)
	}
	lookup("stable", 200, third)
	publish(second, false)
	extended := save("extended.ndjson", []byte(releaseRow+`{"scenarioId":"other","repository":"`+channelRepo+`","digest":"sha256:`+strings.Repeat("b", 64)+`"}`+"\n"))
	wantCommand(true, "-publish", extended)
	lookup("stable", 200, third)
	publish(thirdPath, true)
	wantCommand(true, "-publish", save("empty.ndjson", nil))
	lookup("stable", 410, nil)
	wantCommand(true, "-publish", snapshot)
	lookup("stable", 410, nil)
	publish(thirdPath, false)
	fourth := signChannel(t, channelClaims("stable", 4, now), secret, pub, false)
	publish(save("fourth.json", fourth), true)
	lookup("stable", 200, fourth)

	w := channelClaims("stable", ^uint64(0), now)
	w.State, w.Digest = signatures.ChannelWithdrawal, ""
	tombstone := signChannel(t, w, secret, pub, false)
	withdrawal := save("withdrawn.json", tombstone)
	publish(withdrawal, true)
	publish(withdrawal, true)
	lookup("stable", 410, tombstone)
	stop()
	base, stop = startServer()
	defer stop()
	lookup("stable", 410, tombstone)
	publish(thirdPath, false)

	expires := time.Now().UTC().Add(4 * time.Second)
	short := channelClaims("short", 2, now)
	short.ExpiresAt = expires.Format(time.RFC3339Nano)
	shortRaw := signChannel(t, short, secret, pub, false)
	shortPath := save("short.json", shortRaw)
	publish(shortPath, true)
	lookup("short", 200, shortRaw)
	time.Sleep(time.Until(expires) + 10*time.Millisecond)
	lookup("short", 410, nil)
	publish(shortPath, false)
	publish(save("fresh-but-stale.json", signChannel(t, channelClaims("short", 1, now), secret, pub, false)), false)
	lookup("short", 410, nil)
}

func channelLogin(t *testing.T, db *sql.DB, dsn, kind string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Hostname() == "" || u.Scheme != "postgres" {
		t.Fatal("test DSN must be a PostgreSQL connection URL")
	}
	role, password := "vm_channel_"+strings.ToLower(rand.Text()), rand.Text()
	name := pq.QuoteIdentifier(role)
	statements := []string{
		`CREATE ROLE ` + name + ` LOGIN PASSWORD ` + pq.QuoteLiteral(password),
		`GRANT USAGE ON SCHEMA vetomesh_catalog TO ` + name,
		`GRANT SELECT ON vetomesh_catalog.current_snapshot TO ` + name,
	}
	switch kind {
	case "channel":
		statements = append(statements,
			`GRANT SELECT ON vetomesh_catalog.releases, vetomesh_catalog.channels TO `+name,
			`GRANT INSERT, UPDATE (sequence, digest, release_present, envelope) ON vetomesh_catalog.channels TO `+name)
	case "snapshot":
		statements = append(statements,
			`ALTER ROLE `+name+` SET synchronous_commit = 'off'`,
			`GRANT UPDATE (identity, source_digest) ON vetomesh_catalog.current_snapshot TO `+name,
			`GRANT INSERT, DELETE ON vetomesh_catalog.manifests, vetomesh_catalog.releases TO `+name)
	case "reader":
		statements = append(statements, `GRANT SELECT ON vetomesh_catalog.releases, vetomesh_catalog.channels TO `+name)
	default:
		t.Fatal("invalid catalog test login kind")
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	u.User = url.UserPassword(role, password)
	return u.String()
}
