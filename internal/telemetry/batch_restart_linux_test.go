package telemetry_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCompactBatchReplayAfterBothEndpointsRestart(t *testing.T) {
	cfg := testSpoolConfig()
	cfg.Boundary = telemetry.FinalDestinationCommit
	spoolDir, sinkDir := privateSpoolDir(t), privateSpoolDir(t)
	limits := collector.CompactLimits{MaxRecords: 3, MaxBytes: 1 << 20}
	if err := telemetry.InitializeSpool(spoolDir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := collector.InitializeCompact(sinkDir, cfg.DestinationID, limits); err != nil {
		t.Fatal(err)
	}
	openSpool := func() *telemetry.Spool {
		t.Helper()
		spool, err := telemetry.OpenSpool(spoolDir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = spool.Close() })
		return spool
	}
	openStores := func() (*telemetry.Spool, *collector.CompactStore) {
		t.Helper()
		spool := openSpool()
		store, err := collector.OpenCompact(sinkDir, cfg.DestinationID, limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return spool, store
	}
	spool, store := openStores()
	events := []telemetry.Envelope{
		envelope(t, cfg.Stream, 1, []byte("prior receipt")),
		envelope(t, cfg.Stream, 2, []byte{0, 3, 0xff}),
		envelope(t, cfg.Stream, 3, []byte("pending source bytes\n")),
	}
	if _, err := spool.AppendBatch(events); err != nil {
		t.Fatal(err)
	}

	leaf, cert, key := spoolClientTLS(t, 6)
	identity := testCollectorIdentity{leaf, cert, key}
	type exchange struct {
		request, response []byte
	}
	exchanges := make(chan exchange, 3)
	var requests atomic.Int32
	var dropReply atomic.Bool
	record := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/batch") {
				t.Errorf("unexpected authenticated request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var request bytes.Buffer
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(r.Body, &request), r.Body}
			reply := httptest.NewRecorder()
			next.ServeHTTP(reply, r)
			if reply.Code != http.StatusOK {
				t.Errorf("collector returned HTTP %d", reply.Code)
				w.WriteHeader(reply.Code)
				return
			}
			select {
			case exchanges <- exchange{request.Bytes(), reply.Body.Bytes()}:
			default:
				t.Error("unexpected extra batch reply")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if dropReply.Swap(false) {
				// The production handler has committed and serialized every receipt.
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Errorf("disconnect before forwarding the reply: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if err := conn.Close(); err != nil {
					t.Errorf("close before forwarding the reply: %v", err)
				}
				return
			}
			w.Header().Set("Content-Type", reply.Header().Get("Content-Type"))
			_, _ = w.Write(reply.Body.Bytes())
		})
	}
	observed := func(count int32) exchange {
		t.Helper()
		if got := requests.Load(); got != count {
			t.Fatalf("receiver saw %d requests, want %d", got, count)
		}
		select {
		case got := <-exchanges:
			return got
		default:
			t.Fatal("collector did not produce the expected batch reply")
			return exchange{}
		}
	}
	client, closeReceiver := enrolledCollectorTestClient(t, store, cfg, true, identity, record)
	t.Cleanup(closeReceiver)
	prefix, err := spool.Deliver(t.Context(), client, 1)
	if err != nil || prefix.Attempted != 1 || prefix.Verified != 1 || prefix.Checkpoint != 1 ||
		prefix.Receipt == nil || prefix.Receipt.EventID != events[0].ID() {
		t.Fatalf("prefix did not establish the prior receipt: %+v, %v", prefix, err)
	}
	prefixExchange := observed(1)

	dropReply.Store(true)
	lost, err := spool.Deliver(t.Context(), client, 2)
	if err == nil || lost.Attempted != 2 || lost.Verified != 0 || lost.Checkpoint != 1 ||
		lost.Receipt == nil || *lost.Receipt != *prefix.Receipt {
		t.Fatalf("lost reply changed the prior checkpoint or receipt: %+v, %v", lost, err)
	}
	unanswered := observed(2)
	if stats, err := spool.Stats(); err != nil || stats.DeliveryFailures != 2 || stats.SequenceGaps != 0 {
		t.Fatalf("lost reply changed sender loss accounting: %+v, %v", stats, err)
	}
	closeReceiver()
	if err := errors.Join(spool.Close(), store.Close()); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(sinkDir, "collector.compact")
	before, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	spool, store = openStores()
	stats, err := spool.Stats()
	if err != nil || stats.Tail != 3 || stats.Retained != 3 || stats.Acknowledged != 1 || stats.SequenceGaps != 0 {
		t.Fatalf("restart changed sender positions: %+v, %v", stats, err)
	}
	var prefixReceipts, batchReceipts []telemetry.DeliveryReceipt
	if err := json.Unmarshal(prefixExchange.response, &prefixReceipts); err != nil || len(prefixReceipts) != 1 {
		t.Fatalf("invalid prefix reply: %q, %v", prefixExchange.response, err)
	}
	if err := json.Unmarshal(unanswered.response, &batchReceipts); err != nil || len(batchReceipts) != 2 {
		t.Fatalf("collector did not produce two receipts before disconnecting: %q, %v", unanswered.response, err)
	}
	originalReceipts := append(prefixReceipts, batchReceipts...)
	for i, expected := range events {
		walEvent, err := spool.Replay(telemetry.WALPosition(i + 1))
		native := expected.Source().Native
		if err != nil || walEvent.ID() != expected.ID() || walEvent.Digest() != expected.Digest() ||
			!bytes.Equal(walEvent.Source().Native, native) {
			t.Fatalf("sender changed event at position %d: %v", i+1, err)
		}
		stored, proof, err := store.Read(expected.ID())
		if err != nil || stored.ID() != expected.ID() || stored.Digest() != expected.Digest() ||
			!bytes.Equal(stored.Source().Native, native) {
			t.Fatalf("receiver did not recover original event %q: %v", expected.ID(), err)
		}
		digest := expected.Digest()
		if proof.EventID != expected.ID() || proof.Digest != digest || proof.Boundary != cfg.Boundary ||
			proof.BoundaryID != cfg.DestinationID || proof.AckID == "" || proof.CommittedAt.IsZero() {
			t.Fatalf("position %d has an invalid durable proof: %+v", i+1, proof)
		}
		nativeDigest := sha256.Sum256(native)
		want := telemetry.DeliveryReceipt{
			EventID: expected.ID(), Fact: telemetry.ReceivedDurably,
			Digest: hex.EncodeToString(digest[:]), NativeSHA256: hex.EncodeToString(nativeDigest[:]),
			Boundary: cfg.Boundary, BoundaryID: cfg.DestinationID, AckID: proof.AckID, CommittedAt: proof.CommittedAt,
		}
		if got := originalReceipts[i]; got != want {
			t.Fatalf("position %d changed the durable receipt: got %+v, want %+v", i+1, got, want)
		}
	}
	if proof, err := store.Commit(t.Context(), envelope(t, cfg.Stream, 4, []byte("fresh at capacity"))); !errors.Is(err, collector.ErrCompactCapacity) ||
		proof != (telemetry.CommitProof{}) {
		t.Fatalf("reopened destination did not reject growth at capacity: %+v, %v", proof, err)
	}

	client, closeReceiver = enrolledCollectorTestClient(t, store, cfg, true, identity, record)
	t.Cleanup(closeReceiver)
	retried, err := spool.Deliver(t.Context(), client, 2)
	if err != nil || retried.Attempted != 2 || retried.Verified != 2 || retried.Checkpoint != 3 ||
		retried.Receipt == nil || *retried.Receipt != batchReceipts[1] {
		t.Fatalf("restart retry did not checkpoint both original receipts: %+v, %v", retried, err)
	}
	replay := observed(3)
	if !bytes.Equal(replay.request, unanswered.request) || !bytes.Equal(replay.response, unanswered.response) {
		t.Fatal("restart retry changed the original batch or ordered receipts")
	}
	after, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("retry changed compact log bytes: before=%d, after=%d", len(before), len(after))
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	spool = openSpool()
	drained, err := spool.Deliver(t.Context(), client, 2)
	if err != nil || drained.Attempted != 0 || drained.Verified != 0 || drained.Checkpoint != 3 ||
		drained.Receipt == nil || *drained.Receipt != batchReceipts[1] || requests.Load() != 3 {
		t.Fatalf("completed checkpoint or receipt did not survive reopen: %+v, %v", drained, err)
	}
}
