package main

import (
	"errors"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func preparePackages(path, planPath, listPath, tenant, source string, input io.Reader, out io.Writer) error {
	plan, err := oci.ReadSidecar(planPath, ledger.MaxPackagePlanBytes)
	if err != nil {
		return errors.New("cannot read approved package plan")
	}
	list, err := oci.ReadLocalArtifact(listPath, inventory.MaxPackageListBytes)
	if err != nil {
		return errors.New("cannot read approved package list")
	}
	raw, err := readProducerInput(input, path, ledger.MaxImportBytes)
	if err != nil {
		return err
	}
	body, err := ledger.PreparePackages(raw, plan, list, tenant, source, time.Now().UTC())
	if err != nil {
		return err
	}
	return writePrepared(out, body)
}
