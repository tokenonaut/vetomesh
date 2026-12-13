//go:build !linux

package oci

import (
	"os"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

// Offline file verification currently requires Linux directory descriptors and procfs.
func openLayoutDir(string) (*os.File, error) {
	return nil, &domain.Error{Code: domain.CodeUnsupported, Message: "offline OCI verification requires Linux"}
}
func openDirectoryAt(*os.File, string) (*os.File, error) { return openLayoutDir("") }
func readRegular(*os.File, string, int64, int64) ([]byte, error) {
	_, err := openLayoutDir("")
	return nil, err
}
