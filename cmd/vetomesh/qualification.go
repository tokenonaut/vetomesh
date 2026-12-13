package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/qualification"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func runQualification(args []string, out io.Writer) int {
	report, err := qualificationArgs(args)
	if err != nil {
		report = struct {
			Message              string `json:"message"`
			ActivationAuthorized bool   `json:"activationAuthorized"`
		}{Message: err.Error()}
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return 2
	}
	if err != nil {
		return 1
	}
	return 0
}

func qualificationArgs(args []string) (any, error) {
	const usage = "usage: vetomesh qualification {attest-case|run-case|sign-index|verify-index|replay-delivery} --layout DIR --scope FILE --pins FILE"
	if len(args) == 0 {
		return nil, errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	layout := flags.String("layout", "", "local image layout containing the pinned manifest")
	scopePath := flags.String("scope", "", "independently pinned qualification scope")
	pinsPath := flags.String("pins", "", "independent QA and phase-source public keys")
	var casePath, reportPath, dir, indexPath, seedPath, benchDir, operationsDir string
	var phase, appendDigest string
	switch args[0] {
	case "attest-case":
		flags.StringVar(&casePath, "claims", "", "previously executed case assertions")
		flags.StringVar(&reportPath, "report", "", "original case report")
		flags.StringVar(&seedPath, "seed", "", "enrolled phase signer's private 32-byte seed")
		flags.StringVar(&benchDir, "benchmark-dir", "", "original benchmark files for G5-BENCHMARK")
		flags.StringVar(&operationsDir, "operations-dir", "", "original operations files for G5-OPERATIONS")
	case "run-case":
		flags.StringVar(&casePath, "case", "", "signed case evidence statement")
		flags.StringVar(&reportPath, "report", "", "original case report")
		flags.StringVar(&benchDir, "benchmark-dir", "", "original benchmark files for G5-BENCHMARK")
		flags.StringVar(&operationsDir, "operations-dir", "", "original operations files for G5-OPERATIONS")
	case "sign-index":
		flags.StringVar(&dir, "evidence-dir", "", "directory of named case statements and reports")
		flags.StringVar(&seedPath, "seed", "", "independent QA signer's private 32-byte seed")
	case "verify-index":
		flags.StringVar(&dir, "evidence-dir", "", "directory of named case statements and reports")
		flags.StringVar(&indexPath, "index", "", "signed release evidence index")
	case "replay-delivery":
		flags.StringVar(&operationsDir, "operations-dir", "", "directory with original plan, append trace, and signed sink readback")
		flags.StringVar(&phase, "phase", "", "independently enrolled evidence phase")
		flags.StringVar(&appendDigest, "append-digest", "", "independently retained SHA-256 of appends.ndjson")
	default:
		return nil, errors.New(usage)
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *layout == "" || *scopePath == "" || *pinsPath == "" {
		return nil, errors.New(usage)
	}
	if args[0] == "replay-delivery" && (operationsDir == "" || phase == "" || appendDigest == "") {
		return nil, errors.New("replay-delivery requires --operations-dir, --phase and --append-digest")
	}
	scope, err := readQualificationJSON[qualification.Scope](*scopePath)
	if err != nil {
		return nil, fmt.Errorf("qualification scope: %w", err)
	}
	pins, err := readQualificationJSON[qualification.Policy](*pinsPath)
	if err != nil {
		return nil, fmt.Errorf("qualification enrollment: %w", err)
	}
	profile, err := qualification.Open(*layout, scope, pins, time.Now)
	if err != nil {
		return nil, err
	}
	switch args[0] {
	case "attest-case", "run-case":
		return qualificationCase(args[0], profile, casePath, reportPath, seedPath, benchDir, operationsDir)
	case "replay-delivery":
		evidence, err := qualification.ReadDelivery(operationsDir)
		if err != nil {
			return nil, err
		}
		return qualification.ReplayDelivery(profile, qualification.Phase(phase), appendDigest, evidence)
	default:
		return qualificationIndex(args[0], profile, dir, indexPath, seedPath)
	}
}

func qualificationCase(command string, profile qualification.QualificationProfile, casePath, reportPath, seedPath, benchDir, operationsDir string) (any, error) {
	report, err := oci.ReadSidecar(reportPath, qualification.MaxReportBytes)
	if err != nil {
		return nil, err
	}
	input := qualification.TestCase{Report: report}
	if benchDir != "" {
		input.Benchmark, err = qualification.ReadBenchmark(benchDir, "")
		if err != nil {
			return nil, err
		}
	}
	if operationsDir != "" {
		input.Operations, err = qualification.ReadOperations(operationsDir, "")
		if err != nil {
			return nil, err
		}
	}
	if command == "attest-case" {
		claims, err := readQualificationJSON[qualification.Claims](casePath)
		if err != nil {
			return nil, err
		}
		key, err := qualificationKey(seedPath)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		signed, err := qualification.AttestCase(profile, claims, input, key)
		return json.RawMessage(signed), err
	}
	input.Statement, err = oci.ReadSidecar(casePath, qualification.MaxCaseBytes)
	if err != nil {
		return nil, err
	}
	record, err := qualification.RunCase(input, profile)
	if err != nil {
		return nil, err
	}
	return struct {
		qualification.CaseResult
		ActivationAuthorized bool `json:"activationAuthorized"`
	}{CaseResult: record.Result()}, nil
}

func qualificationIndex(command string, profile qualification.QualificationProfile, dir, indexPath, seedPath string) (any, error) {
	cases, err := qualification.ReadCases(dir)
	if err != nil {
		return nil, err
	}
	if command == "sign-index" {
		key, err := qualificationKey(seedPath)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		signed, err := qualification.SignIndex(profile, cases, key)
		return json.RawMessage(signed), err
	}
	signed, err := oci.ReadSidecar(indexPath, qualification.MaxIndexBytes)
	if err != nil {
		return nil, err
	}
	index, err := qualification.VerifyIndex(profile, cases, signed)
	if err != nil {
		return nil, err
	}
	return struct {
		Verified bool `json:"verified"`
		qualification.Index
	}{Verified: true, Index: index}, nil
}

func readQualificationJSON[T any](path string) (T, error) {
	var zero T
	raw, err := oci.ReadSidecar(path, qualification.MaxCaseBytes)
	if err != nil {
		return zero, err
	}
	return qualification.Decode[T](raw)
}

func qualificationKey(path string) (ed25519.PrivateKey, error) {
	seed, err := oci.ReadSidecar(path, ed25519.SeedSize)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("could not read an exact 32-byte qualification signing seed")
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}
