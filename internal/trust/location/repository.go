// Package location validates registry names using the existing BundleReference ABI.
package location

import (
	"strings"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

// Repository identifies an HTTPS origin and repository path covered by both signatures.
type Repository struct{ Origin, Path string }

func Parse(value string) (Repository, error) {
	host, path, ok := strings.Cut(value, "/")
	if !ok || len(value) > 255 || value != strings.ToLower(value) || strings.ContainsAny(host, "?#%@:\\") ||
		scenario.ValidateDefinition("HttpsUri", "https://"+host) != nil {
		return Repository{}, invalid()
	}
	parts := strings.Split(path, "/")
	if len(parts) > 16 {
		return Repository{}, invalid()
	}
	for _, part := range parts {
		if scenario.ValidateDefinition("Identifier", part) != nil {
			return Repository{}, invalid()
		}
	}
	return Repository{Origin: "https://" + host, Path: path}, nil
}

func invalid() error {
	return &domain.Error{Code: domain.CodeInvalidArgument, Message: "expected a canonical HTTPS registry host and repository path without scheme, port, tag or digest"}
}
