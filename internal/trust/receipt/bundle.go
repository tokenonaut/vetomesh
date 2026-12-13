// Package receipt exposes read-only trust results to other VetoMesh packages.
package receipt

import "github.com/tokenonaut/vetomesh/internal/trust/internal/seal"

type VerifiedBundle = seal.Bundle
type Signer = seal.Signer
type Evidence = seal.Evidence
