package main

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func assembleLinux(roster, path, tenant, source string, input io.Reader, out io.Writer) error {
	manifest, err := oci.ReadSidecar(roster, ledger.MaxLinuxRosterBytes)
	if err != nil {
		return errors.New("cannot read approved Linux roster")
	}
	bundle, err := readProducerInput(input, path, ledger.MaxLinuxReportsBytes)
	if err != nil {
		return err
	}
	body, err := ledger.AssembleLinux(manifest, bundle, tenant, source, time.Now().UTC())
	if err != nil {
		return err
	}
	// Validation and signature checks may have consumed the remaining window.
	var cut struct {
		AsOf      time.Time `json:"asOf"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := json.Unmarshal(body, &cut); err != nil {
		return errors.New("invalid Linux inventory output")
	}
	if now := time.Now(); now.Before(cut.AsOf) || !now.Before(cut.ExpiresAt) {
		return errors.New("Linux inventory outside its validity window")
	}
	return writePrepared(out, body)
}
