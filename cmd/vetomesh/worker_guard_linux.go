package main

import (
	"errors"
	"io"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	kjson "sigs.k8s.io/json"
)

func writeWorkerArtifact(operation string, in io.Reader, out io.Writer) error {
	// Like installed node configuration, enrollment can include original OCI documents.
	const maxSize = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(in, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return errors.New("worker enrollment could not be read within its size limit")
	}
	var enrollment tetragon.Enrollment
	issues, err := kjson.UnmarshalStrict(raw, &enrollment)
	if err != nil || len(issues) != 0 || enrollment.Worker == nil {
		return errors.New("expected one explicit worker enrollment")
	}
	var payload []byte
	switch operation {
	case "worker-guard-manifests":
		payload, err = enrollment.ScopeGuardManifests()
	case "worker-guard-statement":
		payload, err = enrollment.ScopeGuardStatement()
	case "worker-compile-policy":
		payload, err = enrollment.CompilePolicy()
	default:
		return errors.New("unknown worker artifact operation")
	}
	if err != nil {
		return err
	}
	n, err := out.Write(payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}
