// vetomesh validates scenarios, verifies releases, measures host facts and exports native events.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

func run(args []string, out io.Writer) int {
	if len(args) > 0 && args[0] == "node-runtime" {
		return runNodeRuntime(args[1:], out)
	}
	if len(args) > 0 && args[0] == "node-plan" {
		return runNodePlan(args[1:], out)
	}
	if len(args) > 0 && args[0] == "export" {
		return runExport(args[1:], out, os.Stderr)
	}
	if len(args) > 0 && args[0] == "host-facts" {
		return runHostFacts(args[1:], out)
	}
	if len(args) > 0 && args[0] == "running-component" {
		return runRunningComponent(args[1:], out)
	}
	if len(args) > 0 && args[0] == "running-component-evidence" {
		return runComponentEvidence(args[1:], out)
	}
	if len(args) > 0 && args[0] == "component-mount-witness" {
		return runComponentMountWitness(args[1:], out)
	}
	if len(args) > 0 && args[0] == "verify" {
		return runVerify(args[1:], out)
	}
	if len(args) > 0 && args[0] == "qualification" {
		return runQualification(args[1:], out)
	}
	if len(args) != 2 || args[0] != "validate" {
		return writeResult(out, failure("", "usage: vetomesh validate FILE"), 2)
	}
	file, err := os.Open(args[1])
	if err != nil {
		return writeResult(out, failure("", "input file could not be opened"), 2)
	}
	defer file.Close()
	format := scenario.YAML
	if strings.EqualFold(filepath.Ext(args[1]), ".json") {
		format = scenario.JSON
	}
	doc, err := scenario.Read(file, format)
	if err != nil {
		var parsed *scenario.ParseError
		if errors.As(err, &parsed) {
			return writeResult(out, failure(parsed.Path, parsed.Message), 1)
		}
		return writeResult(out, failure("", "input document could not be parsed"), 1)
	}
	result := scenario.ValidateContract(doc)
	exit := 0
	if !result.Valid {
		exit = 1
	}
	for _, violation := range result.Violations {
		if violation.Code == domain.CodeUnavailable {
			exit = 2
		}
	}
	return writeResult(out, result, exit)
}

func failure(path, message string) domain.ValidationResult {
	return domain.ValidationResult{ActivationAuthorized: false, Violations: []domain.ContractViolation{{Code: domain.CodeInvalidArgument, Path: path, Message: message}}}
}

func writeResult(out io.Writer, result domain.ValidationResult, exit int) int {
	report := struct {
		Scope string `json:"scope"`
		domain.ValidationResult
	}{Scope: "CONTRACT_ONLY", ValidationResult: result}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "validation result could not be written")
		return 2
	}
	return exit
}
