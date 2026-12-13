package nodesource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestSourceAppendsWhileNamedCollectorIsStalled(t *testing.T) {
	cfg, verify := sourceFixture(t, 2)
	entered, release := make(chan struct{}), make(chan struct{})
	var unblock, notify sync.Once
	ledger := fixtureCollector(t, &cfg, func(receiver http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			notify.Do(func() { close(entered) })
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			receiver.ServeHTTP(w, r)
		})
	})
	defer unblock.Do(func() { close(release) })
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	first := fixtureLine(cfg, time.Now())
	verify.record(t, cfg, first, 0, cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, first)
	s := openFixture(t, cfg, verify.evidence())
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	reports := make(chan telemetry.WALPosition, 3)
	go func() {
		done <- s.Run(ctx, func(result Result) error {
			reports <- result.Position
			return nil
		})
	}()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("source run ended with %v", err)
		}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("collector never saw the first request")
	}
	second := fixtureLine(cfg, time.Now())
	excluded := strings.Replace(second, "\"target\"", "\"excluded\"", 1)
	verify.record(t, cfg, second, int64(len(first)+len(excluded)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, excluded+second)
	for _, want := range []telemetry.WALPosition{1, 2} {
		select {
		case pos := <-reports:
			if pos != want {
				t.Fatalf("local commit position %v, want %v", pos, want)
			}
		case <-ctx.Done():
			t.Fatal("local append waited for the collector reply")
		}
	}
	if stats, err := s.spool.Stats(); err != nil || stats.Tail != 2 || stats.Acknowledged != 0 {
		t.Fatalf("wrong local or remote boundary during outage: %+v %v", stats, err)
	}
	unblock.Do(func() { close(release) })
	for ctx.Err() == nil {
		stats, err := s.spool.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if stats.Acknowledged == 2 {
			if stats.Retained != 2 || stats.Retired != 0 {
				t.Fatalf("delivery pruned records without administrative authority: %+v", stats)
			}
			break
		}
		wait(ctx, 10*time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("collector did not verify both final receipts")
	}
	for i, line := range []string{first, second} {
		raw := []byte(strings.TrimSuffix(line, "\n"))
		want, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: cfg.Spool.Stream, Sequence: uint64(i + 1), Fact: telemetry.Matched, Native: raw})
		if err != nil {
			t.Fatal(err)
		}
		e, p, err := ledger.Read(want.ID())
		if err != nil || p.Digest != want.Digest() || p.Boundary != telemetry.FinalDestinationCommit ||
			p.BoundaryID != cfg.Spool.DestinationID || !bytes.Equal(e.Source().Native, raw) {
			t.Fatalf("collector missed the exact enrolled event: %+v %v", p, err)
		}
	}
}

func TestDrainAfterSourceDisappearsOnlySendsCommittedPrefix(t *testing.T) {
	cfg, authority := sourceFixture(t, 1)
	ledger := fixtureCollector(t, &cfg, nil)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	first := fixtureLine(cfg, time.Now().Add(-time.Second))
	second := fixtureLine(cfg, time.Now())
	authority.record(t, cfg, first, 0, cfg.PolicyUID)
	authority.record(t, cfg, second, int64(len(first)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, first+second)
	s := openFixture(t, cfg, authority.evidence())
	s.EnableAppendEvidence()
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("source did not commit first event: %+v %v", r, err)
	}
	var pressure *telemetry.WALPressure
	if r, err := s.Step(t.Context()); !errors.As(err, &pressure) || r.AppendEvidence != nil {
		t.Fatalf("second event was not reserved at capacity: %+v %v", r, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	inactive := authority.evidence()
	inactive.VerifyCurrent = func(context.Context) error { return errors.New("fixture Pod and policy disappeared") }
	s = openFixture(t, cfg, inactive)
	if err := s.Run(t.Context(), nil); !errors.Is(err, errEvidence) {
		t.Fatalf("active source did not stop admitting events: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenDrain(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Step(t.Context()); !errors.Is(err, errEvidence) || r.Position != 0 {
		t.Fatalf("drain handle could admit source input: %+v %v", r, err)
	}
	status, err := s.Status()
	if err != nil || !status.Pending || status.Offset != int64(len(first)) ||
		status.Spool.Tail != 1 || status.Spool.Acknowledged != 1 || status.Spool.Retired != 0 {
		t.Fatalf("drain mutated admission or retention state: %+v %v", status, err)
	}
	for i, line := range []string{first, second} {
		want, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: cfg.Spool.Stream, Sequence: uint64(i + 1), Fact: telemetry.Matched, Native: []byte(strings.TrimSuffix(line, "\n"))})
		if err != nil {
			t.Fatal(err)
		}
		_, p, err := ledger.Read(want.ID())
		if i == 0 && (err != nil || p.Digest != want.Digest()) || i == 1 && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("incorrect drain outcome at %d: %+v %v", i+1, p, err)
		}
	}
}

func TestSourceResumesReservedEventAfterAdministrativePrune(t *testing.T) {
	cfg, authority := sourceFixture(t, 1)
	var requests atomic.Int32
	receipts := make(chan []byte, 2)
	ledger, ledgerDir := fixtureCollectorWithDirectory(t, &cfg, func(receiver http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch attempt := requests.Add(1); attempt {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				receiver.ServeHTTP(w, r)
			case 3, 4:
				reply := httptest.NewRecorder()
				receiver.ServeHTTP(reply, r)
				receipts <- reply.Body.Bytes()
				if attempt == 3 && reply.Code == http.StatusOK {
					// The collector committed seq 2. Simulate losing the successful reply.
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", reply.Header().Get("Content-Type"))
				w.WriteHeader(reply.Code)
				_, _ = w.Write(reply.Body.Bytes())
			default:
				t.Error("unexpected collector request after acknowledgment")
				w.WriteHeader(http.StatusInternalServerError)
			}
		})
	})
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lines := []string{fixtureLine(cfg, now.Add(-time.Second)), fixtureLine(cfg, now)}
	var end int64
	var want [2]telemetry.Envelope
	for i, line := range lines {
		authority.record(t, cfg, line, end, cfg.PolicyUID)
		end += int64(len(line))
		e, err := telemetry.BuildEnvelope(telemetry.Observation{
			Stream: cfg.Spool.Stream, Sequence: uint64(i + 1), Fact: telemetry.Matched,
			Native: []byte(strings.TrimSuffix(line, "\n")),
		})
		if err != nil {
			t.Fatal(err)
		}
		want[i] = e
	}
	appendFixture(t, cfg.ExportPath, strings.Join(lines, ""))
	firstEnd := int64(len(lines[0]))
	ctx := t.Context()
	s := openFixture(t, cfg, authority.evidence())
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	closeSource := func() {
		t.Helper()
		err := s.Close()
		s = nil
		if err != nil {
			t.Fatal(err)
		}
	}
	checkState := func(offset int64, tail, ack, retired telemetry.WALPosition, pending bool) {
		t.Helper()
		state, err := s.Status()
		if err != nil || state.Offset != offset || state.ConfirmedPosition != tail || state.Pending != pending ||
			state.Spool.Tail != tail || state.Spool.Acknowledged != ack || state.Spool.Retired != retired ||
			state.Spool.Retained != int(tail-retired) {
			t.Fatalf("unexpected source or spool state: %+v %v", state, err)
		}
	}
	checkEnvelope := func(got, expected telemetry.Envelope) {
		t.Helper()
		g, e := got.Source(), expected.Source()
		if got.ID() != expected.ID() || got.Digest() != expected.Digest() || g.Fact != telemetry.Matched ||
			g.Sequence != e.Sequence || g.Stream != e.Stream || !bytes.Equal(g.Native, e.Native) {
			t.Fatalf("record at sequence %d changed identity, fact, or native bytes", e.Sequence)
		}
	}
	readCommit := func(store *collector.Store, expected telemetry.Envelope) telemetry.CommitProof {
		t.Helper()
		e, p, err := store.Read(expected.ID())
		if err != nil || p.EventID != expected.ID() || p.Digest != expected.Digest() ||
			p.Boundary != telemetry.FinalDestinationCommit || p.BoundaryID != cfg.Spool.DestinationID ||
			p.AckID == "" || p.CommittedAt.IsZero() {
			t.Fatalf("collector missed the exact durable commit for sequence %d: %+v %v", expected.Source().Sequence, p, err)
		}
		checkEnvelope(e, expected)
		return p
	}
	requireAbsent := func(expected telemetry.Envelope) {
		t.Helper()
		if _, _, err := ledger.Read(expected.ID()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("collector contained sequence %d ahead of its committed source position: %v", expected.Source().Sequence, err)
		}
	}
	cursorBytes := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(cfg.CursorDir, cursorFile))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	originalFile := s.state.File
	secondOrigin := origin(originalFile, firstEnd, end, want[1].Source().Native)
	checkReservation := func() {
		t.Helper()
		pending := s.state.Pending
		if s.state.File != originalFile || pending == nil || pending.Next.Offset != end || pending.Witness == nil ||
			pending.Witness.Origin != secondOrigin || pending.Witness.PolicyUID != cfg.PolicyUID ||
			!bytes.Equal(pending.Native, want[1].Source().Native) {
			t.Fatal("source lost the original file incarnation, byte range, or witness for sequence 2")
		}
	}

	if r, err := s.Step(ctx); err != nil || r.Position != 1 {
		t.Fatalf("initial local commit: %+v %v", r, err)
	}
	var pressure *telemetry.WALPressure
	if r, err := s.Step(ctx); !errors.As(err, &pressure) || pressure.Gap.Sequence != 2 || r.Position != 0 {
		t.Fatalf("second record did not hit capacity at its original sequence: %+v %v", r, err)
	}
	checkState(firstEnd, 1, 0, 0, true)
	checkReservation()
	reserved := cursorBytes()
	if err := s.Drain(ctx); err == nil || requests.Load() != 1 {
		t.Fatalf("expected one failed delivery while the collector was unavailable: %v", err)
	}
	checkState(firstEnd, 1, 0, 0, true)
	requireAbsent(want[0])
	requireAbsent(want[1])
	closeSource()

	var err error
	s, err = OpenDrain(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Drain(ctx); err != nil || requests.Load() != 2 {
		t.Fatalf("drain did not deliver only the committed prefix: %v", err)
	}
	checkState(firstEnd, 1, 1, 0, true)
	firstProof := readCommit(ledger, want[0])
	requireAbsent(want[1])
	closeSource()
	if !bytes.Equal(cursorBytes(), reserved) {
		t.Fatal("drain changed the persisted reservation")
	}

	// This is the operation used by vetomesh-node-spool prune, on its own handle.
	admin, err := telemetry.OpenSpool(cfg.SpoolDir, cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := admin.PruneAcknowledged()
	if err := errors.Join(err, admin.Close()); err != nil || pruned != 1 {
		t.Fatalf("administrative prune retired %d records: %v", pruned, err)
	}
	s = openFixture(t, cfg, authority.evidence())
	checkState(firstEnd, 1, 1, 1, true)
	checkReservation()
	if !bytes.Equal(cursorBytes(), reserved) {
		t.Fatal("prune and reopen changed the persisted reservation")
	}
	if _, err := s.spool.Replay(1); !errors.Is(err, telemetry.ErrSpoolRetired) {
		t.Fatalf("retired local sequence 1 could still replay: %v", err)
	}
	if r, err := s.Step(ctx); err != nil || r.Position != 2 {
		t.Fatalf("normal source did not resume the original sequence: %+v %v", r, err)
	}
	checkState(end, 2, 1, 1, false)
	e, err := s.spool.Replay(2)
	if err != nil {
		t.Fatal(err)
	}
	checkEnvelope(e, want[1])

	if err := s.Drain(ctx); err == nil || requests.Load() != 3 {
		t.Fatalf("expected sequence 2 to commit without an acknowledged delivery: %v", err)
	}
	checkState(end, 2, 1, 1, false)
	secondProof := readCommit(ledger, want[1])
	closeSource()

	s = openFixture(t, cfg, authority.evidence())
	if err := s.Drain(ctx); err != nil || requests.Load() != 4 {
		t.Fatalf("source did not retry the unanswered commit exactly once: %v", err)
	}
	checkState(end, 2, 2, 1, false)
	if len(receipts) != 2 || !bytes.Equal(<-receipts, <-receipts) {
		t.Fatal("collector replay changed the original receipt")
	}
	if err := s.Drain(ctx); err != nil || requests.Load() != 4 {
		t.Fatalf("acknowledged drain changed the delivery history: %v", err)
	}
	closeSource()
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := collector.Open(ledgerDir, cfg.Spool.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if readCommit(reopened, want[0]) != firstProof || readCommit(reopened, want[1]) != secondProof {
		t.Fatal("prune or replay changed the original collector commits")
	}
	records, err := filepath.Glob(filepath.Join(ledgerDir, "*.event"))
	if err != nil || len(records) != len(want) {
		t.Fatalf("reopened collector contains %d records, want %d: %v", len(records), len(want), err)
	}
}

func TestSourceRejectsMismatchedCursorAndSpoolBackupsBeforeDelivery(t *testing.T) {
	cfg, authority := sourceFixture(t, 3)
	var requests atomic.Int32
	ledger := fixtureCollector(t, &cfg, func(receiver http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			receiver.ServeHTTP(w, r)
		})
	})
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	reserved := fixtureLine(cfg, time.Now().Add(-time.Second))
	state := s.state
	state.Pending = &intent{Next: position{Offset: int64(len(reserved))}, Native: []byte(strings.TrimSuffix(reserved, "\n"))}
	if err := errors.Join(s.save(state), s.Close()); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(t.TempDir(), "backup-spool")
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.InitializeSpool(backupDir, cfg.Spool); err != nil {
		t.Fatal(err)
	}
	backup, err := telemetry.OpenSpool(backupDir, cfg.Spool)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: cfg.Spool.Stream, Sequence: 1, Fact: telemetry.Matched,
		Native: []byte(strings.TrimSuffix(fixtureLine(cfg, time.Now()), "\n"))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Append(foreign); err != nil {
		t.Fatal(err)
	}
	if err := backup.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cfg.SpoolDir, cfg.SpoolDir+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backupDir, cfg.SpoolDir); err != nil {
		t.Fatal(err)
	}
	if drain, err := OpenDrain(cfg); !errors.Is(err, errCursor) {
		if err == nil {
			err = errors.Join(drain.Drain(t.Context()), drain.Close())
		}
		t.Errorf("drain opened mismatched backups: %v", err)
	}
	if run, err := Open(cfg, authority.evidence()); !errors.Is(err, errCursor) {
		if err == nil {
			err = errors.Join(run.Run(t.Context(), nil), run.Close())
		}
		t.Errorf("run opened mismatched backups: %v", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("mismatched backup sent %d collector requests", n)
	}
	if _, _, err := ledger.Read(foreign.ID()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched backup created a receipt: %v", err)
	}
}

func fixtureCollector(t *testing.T, cfg *Config, wrap func(http.Handler) http.Handler) *collector.Store {
	t.Helper()
	ledger, _ := fixtureCollectorWithDirectory(t, cfg, wrap)
	return ledger
}

func fixtureCollectorWithDirectory(t *testing.T, cfg *Config, wrap func(http.Handler) http.Handler) (*collector.Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "collector")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(dir, cfg.Spool.DestinationID); err != nil {
		t.Fatal(err)
	}
	ledger, err := collector.Open(dir, cfg.Spool.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	sink, err := telemetry.NewCollector(ledger, cfg.Spool.Boundary, cfg.Spool.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := fixtureCredentials(t)
	fingerprint := sha256.Sum256(leaf.Raw)
	receiver, err := collector.NewReceiver(sink, []collector.Enrollment{{LeafSHA256: hex.EncodeToString(fingerprint[:]), Stream: cfg.Spool.Stream}})
	if err != nil {
		t.Fatal(err)
	}
	handler := http.Handler(receiver)
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg.Destination.Origin = server.URL
	cfg.Destination.CAFile = writePEM(t, "server.pem", "CERTIFICATE", server.Certificate().Raw)
	cfg.Destination.CertFile = writePEM(t, "client.pem", "CERTIFICATE", leaf.Raw)
	cfg.Destination.KeyFile = writePEM(t, "client.key", "PRIVATE KEY", key)
	return ledger, dir
}

func fixtureCredentials(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, private
}

func writePEM(t *testing.T, name, kind string, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
