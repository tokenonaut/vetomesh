package scenario

import (
	"errors"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

const MaxViolations = 128

// ValidateContract checks the canonical schema and static bundle relationships.
// Signatures, measured compatibility, current permissions, leases, ownership,
// and recovery state require independent gates. ActivationAuthorized stays false.
func ValidateContract(doc domain.Document) domain.ValidationResult {
	value, err := readJSON(doc.JSON())
	if err != nil {
		var parsed *ParseError
		if errors.As(err, &parsed) {
			return result([]domain.ContractViolation{{Code: domain.CodeInvalidArgument, Path: parsed.Path, Message: parsed.Message}})
		}
		return result([]domain.ContractViolation{{Code: domain.CodeInvalidArgument, Message: "invalid JSON document"}})
	}
	root, ok := value.(map[string]any)
	if !ok {
		return result([]domain.ContractViolation{{Code: domain.CodeInvalidArgument, Message: "document must be an object"}})
	}
	if violations := unsupportedVersions(root); len(violations) > 0 {
		return result(violations)
	}
	compiled, err := loadSchemas()
	if err != nil {
		return result([]domain.ContractViolation{{Code: domain.CodeUnavailable, Message: "embedded schema could not be initialized"}})
	}
	if err := compiled.root.Validate(root); err != nil {
		var schemaError *jsonschema.ValidationError
		if errors.As(err, &schemaError) {
			return result(schemaViolations(schemaError))
		}
		return result([]domain.ContractViolation{{Code: domain.CodeInvalidArgument, Message: "schema validation failed"}})
	}
	return result(staticSemantics(root["spec"].(map[string]any)))
}

func unsupportedVersions(root map[string]any) []domain.ContractViolation {
	var violations []domain.ContractViolation
	check := func(value any, expected, path string) {
		if version, ok := value.(string); ok && version != expected {
			violations = append(violations, domain.ContractViolation{Code: domain.CodeUnsupportedVersion, Path: path, Message: "mandatory version is not supported"})
		}
	}
	check(root["apiVersion"], "vetomesh.security.example/v1alpha1", "/apiVersion")
	if spec, ok := root["spec"].(map[string]any); ok {
		check(spec["specVersion"], "0.1.0", "/spec/specVersion")
		check(spec["pluginAbiVersion"], "v1alpha1", "/spec/pluginAbiVersion")
		if ir, ok := spec["logicalIR"].(map[string]any); ok {
			check(ir["version"], "v1alpha1", "/spec/logicalIR/version")
		}
	}
	return violations
}

func schemaViolations(err *jsonschema.ValidationError) []domain.ContractViolation {
	var violations []domain.ContractViolation
	var visit func(*jsonschema.ValidationError)
	visit = func(current *jsonschema.ValidationError) {
		if len(current.Causes) != 0 {
			for _, cause := range current.Causes {
				visit(cause)
			}
			return
		}
		path := ""
		for _, component := range current.InstanceLocation {
			path = pointer(path, component)
		}
		add := func(path, message string) {
			violations = append(violations, domain.ContractViolation{Code: domain.CodeInvalidArgument, Path: path, Message: message})
		}
		switch failure := current.ErrorKind.(type) {
		case *kind.Required:
			for _, missing := range failure.Missing {
				add(pointer(path, missing), "required property is missing")
			}
		case *kind.AdditionalProperties:
			for _, unknown := range failure.Properties {
				add(pointer(path, unknown), "unknown property is forbidden")
			}
		default:
			add(path, "schema constraint failed: "+strings.Join(current.ErrorKind.KeywordPath(), "/"))
		}
	}
	visit(err)
	return violations
}

func result(violations []domain.ContractViolation) domain.ValidationResult {
	// Sorting and deduplication make diagnostics independent of Go map iteration.
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		if violations[i].Code != violations[j].Code {
			return violations[i].Code < violations[j].Code
		}
		return violations[i].Message < violations[j].Message
	})
	unique := make([]domain.ContractViolation, 0, len(violations))
	for _, violation := range violations {
		if len(unique) == 0 || unique[len(unique)-1] != violation {
			unique = append(unique, violation)
		}
	}
	if len(unique) > MaxViolations {
		unique = unique[:MaxViolations]
		unique[MaxViolations-1] = domain.ContractViolation{Code: domain.CodeInvalidArgument, Message: "additional violations omitted"}
	}
	return domain.ValidationResult{Valid: len(unique) == 0, ActivationAuthorized: false, Violations: unique}
}
