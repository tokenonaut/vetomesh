package inventory

import (
	"fmt"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func alerts(s model.Snapshot) error {
	events := make(set[string])
	for i, a := range s.Alerts {
		if !ids(a.EventID, a.IncidentID) || !events.add(a.EventID) || !text(a.Title, a.Status, a.Severity) || !text(a.Gaps...) || !text(a.DeliveryGaps...) {
			return fmt.Errorf("alerts[%d]: invalid or duplicate event", i)
		}
		if !correlation(a) {
			return fmt.Errorf("alerts[%d]: invalid correlation or policy reference", i)
		}
		at, ok := observed(a.ObservedAt, s.AsOf)
		received, valid := observed(a.ReceivedAt, s.AsOf)
		if !ok || !valid || received.Before(at) {
			return fmt.Errorf("alerts[%d]: invalid event timeline", i)
		}
		if !facts(a, received, s.AsOf) {
			return fmt.Errorf("alerts[%d]: inconsistent evidence", i)
		}
		for j, action := range a.Actions {
			when, ok := observed(action.At, s.AsOf)
			if !ok || when.Before(at) || !text(action.Actor, action.Measure, action.Result) {
				return fmt.Errorf("alerts[%d].actions[%d]: invalid action or timestamp", i, j)
			}
		}
	}
	return nil
}

func correlation(a model.Alert) bool {
	for _, id := range []string{a.OriginSnapshotID, a.HostID, a.BootID, a.EntityID, a.PolicyID, a.Version, a.Scenario} {
		if id != "" && !ids(id) {
			return false
		}
	}
	if a.Digest != "" && !digest.MatchString(a.Digest) || a.Generation != "" && !decimal(a.Generation) ||
		a.Effect != "" && !effect(a.Effect) || !oneOf(a.Measure, "", "NONE", "UNKNOWN") && !effect(a.Measure) {
		return false
	}
	if effect(a.Measure) && a.Effect != "" && a.Measure != a.Effect {
		return false
	}
	switch a.Correlation {
	case "EXACT":
		return ids(a.HostID, a.BootID, a.PolicyID, a.Version, a.Scenario) && a.Generation != "" && a.Digest != "" && a.Effect != "" && a.Measure != ""
	case "PARTIAL", "UNKNOWN":
		return len(a.Gaps) > 0
	default:
		return false
	}
}

// These are independent source assertions. A durable receipt has its own
// boundary and supplies no evidence about the result of an operation.
func facts(a model.Alert, received, cutoff time.Time) bool {
	seen := make(set[string])
	for _, fact := range a.Evidence {
		if !seen.add(fact) {
			return false
		}
		switch fact {
		case "MATCHED", "RECEIVED_DURABLY":
		case "DENY_RETURNED", "OPERATION_DENIED":
			if !oneOf(a.Measure, "DENY_OPERATION", "DENY_PREREQUISITE") || fact == "OPERATION_DENIED" && a.Correlation != "EXACT" {
				return false
			}
		default:
			return false
		}
	}
	if seen["RECEIVED_DURABLY"] {
		receipt, ok := observed(a.ReceiptAt, cutoff)
		return ok && !receipt.Before(received) && text(a.Boundary)
	}
	return a.ReceiptAt == "" && a.Boundary == "" &&
		(len(a.Evidence) > 0 || len(a.Gaps) > 0 || len(a.DeliveryGaps) > 0)
}
