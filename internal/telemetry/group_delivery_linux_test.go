package telemetry_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestGroupDeliveryRequiresEveryOrderedReceipt(t *testing.T) {
	cfg := testSpoolConfig()
	cfg.Boundary = telemetry.FinalDestinationCommit
	spoolDir, sinkDir := privateSpoolDir(t), privateSpoolDir(t)
	if err := telemetry.InitializeSpool(spoolDir, cfg); err != nil {
		t.Fatal(err)
	}
	spool, err := telemetry.OpenSpool(spoolDir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	limits := collector.CompactLimits{MaxRecords: 2, MaxBytes: 1 << 20}
	if err := collector.InitializeCompact(sinkDir, cfg.DestinationID, limits); err != nil {
		t.Fatal(err)
	}
	store, err := collector.OpenCompact(sinkDir, cfg.DestinationID, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	events := []telemetry.Envelope{
		envelope(t, cfg.Stream, 1, []byte{0, 3, 0xff}),
		envelope(t, cfg.Stream, 2, []byte("second event")),
	}
	if _, err := spool.AppendBatch(events); err != nil {
		t.Fatal(err)
	}
	var response atomic.Int32
	client, closeClient := benchmarkCollectorClient(t, store, cfg, true, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			original := httptest.NewRecorder()
			next.ServeHTTP(original, r)
			if original.Code != http.StatusOK {
				t.Errorf("collector returned %d", original.Code)
				w.WriteHeader(original.Code)
				return
			}
			var receipts []telemetry.DeliveryReceipt
			if err := json.Unmarshal(original.Body.Bytes(), &receipts); err != nil || len(receipts) != 2 {
				t.Errorf("invalid collector receipt group: %v", err)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			switch response.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			case 2:
				receipts = receipts[:1]
			case 3:
				receipts[1], receipts[0] = receipts[0], receipts[1]
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(receipts)
		})
	})
	defer closeClient()
	for i := 0; i < 3; i++ {
		result, err := spool.Deliver(t.Context(), client, 2)
		if err == nil || result.Verified != 0 || result.Checkpoint != 0 || result.Attempted != 2 {
			t.Fatalf("advanced on an incomplete or altered group: %+v %v", result, err)
		}
	}
	_, original, err := store.Read(events[1].ID())
	if err != nil {
		t.Fatal(err)
	}
	result, err := spool.Deliver(t.Context(), client, 2)
	if err != nil || result.Checkpoint != 2 || result.Verified != 2 || result.Receipt == nil ||
		result.Receipt.AckID != original.AckID || !result.Receipt.CommittedAt.Equal(original.CommittedAt) {
		t.Fatalf("retry did not recover the complete group and original receipt: %+v %v", result, err)
	}
}
