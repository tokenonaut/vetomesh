package inventory_test

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func incident() model.Snapshot {
	// The original policy and entity can have disappeared by delivery time.
	s := roster()
	s.Alerts = []model.Alert{
		{EventID: "evt", IncidentID: "inc", OriginSnapshotID: "old", HostID: "old-host", BootID: "old-boot", EntityID: "old-process",
			PolicyID: "p", Version: "v2", Scenario: "scenario", Digest: hash, Generation: "3", Effect: "OBSERVE", Measure: "OBSERVE", Correlation: "EXACT",
			ObservedAt: at, ReceivedAt: at, Severity: "HIGH", Title: "audit", Status: "OPEN", Evidence: []string{"MATCHED", "RECEIVED_DURABLY"},
			ReceiptAt: at, Boundary: "LOCAL_WAL_FSYNC", Actions: []model.Action{{At: at, Actor: "analyst", Measure: "REVIEW", Result: "started"}}},
		{EventID: "evt-2", IncidentID: "inc", Correlation: "UNKNOWN", ObservedAt: at, ReceivedAt: at, Severity: "LOW", Title: "unknown", Status: "OPEN",
			Evidence: []string{"MATCHED"}, Gaps: []string{"no correlation"}},
	}
	return s
}

func TestIndependentEventFacts(t *testing.T) {
	check(t, incident, map[string]func(*model.Snapshot){
		"duplicate event":      func(s *model.Snapshot) { s.Alerts[1].EventID = "evt" },
		"invalid origin":       func(s *model.Snapshot) { s.Alerts[0].OriginSnapshotID = " " },
		"no version":           func(s *model.Snapshot) { s.Alerts[0].Version = "" },
		"invalid generation":   func(s *model.Snapshot) { s.Alerts[0].Generation = "-1" },
		"no gap":               func(s *model.Snapshot) { s.Alerts[1].Gaps = nil },
		"duplicate evidence":   func(s *model.Snapshot) { s.Alerts[1].Evidence = []string{"MATCHED", "MATCHED"} },
		"unknown fact":         func(s *model.Snapshot) { s.Alerts[0].Evidence[0] = "EXPLOITED" },
		"observe with denial":  func(s *model.Snapshot) { s.Alerts[0].Evidence[0] = "OPERATION_DENIED" },
		"observe with refusal": func(s *model.Snapshot) { s.Alerts[0].Evidence[0] = "DENY_RETURNED" },
		"broken correlation": func(s *model.Snapshot) {
			a := &s.Alerts[1]
			a.Effect, a.Measure, a.Evidence[0] = "DENY_OPERATION", "DENY_OPERATION", "OPERATION_DENIED"
		},
		"different measure":           func(s *model.Snapshot) { s.Alerts[0].Measure = "DENY_OPERATION" },
		"missing receipt":             func(s *model.Snapshot) { s.Alerts[0].ReceiptAt = "" },
		"missing durability boundary": func(s *model.Snapshot) { s.Alerts[0].Boundary = "" },
		"unreported receipt":          func(s *model.Snapshot) { s.Alerts[0].Evidence = []string{"MATCHED"} },
		"reversed times":              func(s *model.Snapshot) { s.Alerts[0].ReceivedAt = "2026-12-01T09:00:00Z" },
		"receipt predates event":      func(s *model.Snapshot) { s.Alerts[0].ReceiptAt = "2026-12-01T09:00:00Z" },
		"future action":               func(s *model.Snapshot) { s.Alerts[0].Actions[0].At = "2026-12-01T12:00:00Z" },
		"missing actor":               func(s *model.Snapshot) { s.Alerts[0].Actions[0].Actor = "" },
	})
}

func TestIndependentReports(t *testing.T) {
	for _, fact := range []string{"MATCHED", "DENY_RETURNED", "OPERATION_DENIED", "RECEIVED_DURABLY"} {
		s := incident()
		a := &s.Alerts[0]
		a.Effect, a.Measure = "DENY_OPERATION", "DENY_OPERATION"
		a.Evidence = []string{fact}
		if fact != "RECEIVED_DURABLY" {
			a.Boundary, a.ReceiptAt = "", ""
		}
		if err := inventory.Validate(s); err != nil {
			t.Errorf("%s alone was rejected: %v", fact, err)
		}
	}
}

func TestDeliveryGapAlonePreservesExactEvent(t *testing.T) {
	s := incident()
	a := &s.Alerts[0]
	a.Evidence = nil
	a.ReceiptAt, a.Boundary = "", ""
	a.DeliveryGaps = []string{"source interval unavailable"}
	if err := inventory.Validate(s); err != nil {
		t.Fatal(err)
	}
	a.Correlation = "PARTIAL"
	if inventory.Validate(s) == nil {
		t.Fatal("delivery gap cannot supply attribution")
	}
	a.Correlation = "EXACT"
	a.DeliveryGaps = []string{" "}
	if inventory.Validate(s) == nil {
		t.Fatal("blank delivery gap")
	}
}
