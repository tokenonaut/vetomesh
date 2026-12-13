//go:build !linux

package observation

import "github.com/tokenonaut/vetomesh/internal/capabilities"

func readLocalNodeHost() (capabilities.HostFacts, string, error) {
	return capabilities.HostFacts{}, "", ErrNodeInstallation
}

func readNodeConfig() ([]byte, error) { return nil, ErrNodeInstallation }
