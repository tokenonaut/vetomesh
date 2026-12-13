package main

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

const consoleSnapshotLimit = ledger.MaxImportBytes

// Validate the producer input before opening either Kubernetes reader. Only
// a current issued view may supply the independent membership comparison.
func prepareConsoleRoster(raw []byte, tenant, source string, now time.Time) (rosterPreparation, error) {
	body, err := ledger.Prepare(raw, nil, tenant, source, now)
	if err != nil {
		return nil, errors.New("invalid console inventory for the assigned tenant and source")
	}
	var cut model.Snapshot
	if json.Unmarshal(body, &cut) != nil || cut.Completeness != "COMPLETE" || !now.Before(cut.ExpiresAt) {
		return nil, errors.New("a current complete console inventory is required")
	}
	return func(view observation.ExpectedRosterView, joinedUntil time.Time) ([]byte, time.Time, error) {
		in, err := view.Read()
		if err != nil {
			return nil, time.Time{}, err
		}
		if err := matchConsoleRoster(cut, in); err != nil {
			return nil, time.Time{}, err
		}
		// Never extend a producer's window or restart the age of a report.
		deadline := cut.ExpiresAt
		for _, limit := range []time.Time{cut.AsOf.Add(in.MaxAge), in.ValidUntil, joinedUntil} {
			if limit.Before(deadline) {
				deadline = limit
			}
		}
		if cut.AsOf.After(in.EvaluatedAt) || !in.EvaluatedAt.Before(deadline) {
			return nil, time.Time{}, roster.ErrStale
		}
		result := cut
		result.ExpiresAt = deadline.UTC()
		encoded, err := json.Marshal(result)
		if err != nil || len(encoded) > consoleSnapshotLimit {
			return nil, time.Time{}, errors.New("cannot encode bounded console inventory")
		}
		return encoded, deadline, nil
	}, nil
}
