package telemetry_test

import (
	"context"
	"errors"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

type mapStore map[string]telemetry.CommitProof

func (mapStore) Commit(context.Context, telemetry.Envelope) (telemetry.CommitProof, error) {
	return telemetry.CommitProof{}, errors.New("inert store")
}

func TestCollectorRejectsNilStoreImplementations(t *testing.T) {
	var pointer *memoryContract
	var mapping mapStore
	for _, test := range []struct {
		name  string
		store telemetry.Store
	}{
		{"nil interface", nil},
		{"typed nil pointer", pointer},
		{"typed nil map", mapping},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := telemetry.NewCollector(test.store, telemetry.LocalWALFsync, "test-commit")
			if got != nil || !errors.Is(err, telemetry.ErrInvalidCollector) {
				t.Fatalf("want invalid collector without a value, got %v, %v", got, err)
			}
		})
	}
	if got, err := telemetry.NewCollector(mapStore{}, telemetry.LocalWALFsync, "test-commit"); got == nil || err != nil {
		t.Fatalf("initialized map implementation rejected: %v, %v", got, err)
	}
}
