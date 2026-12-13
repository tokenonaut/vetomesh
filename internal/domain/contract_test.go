package domain_test

import (
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func TestDocumentOwnsUntrustedBytes(t *testing.T) {
	raw := []byte(`{"localValidation":"PASSED"}`)
	doc := domain.NewDocumentJSON(raw)
	raw[0] = '['
	copy := doc.JSON()
	copy[0] = '['
	if got := string(doc.JSON()); got != `{"localValidation":"PASSED"}` {
		t.Fatalf("document changed through caller-owned bytes: %s", got)
	}
}
