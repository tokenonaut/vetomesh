package scenario

import (
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

// The schema check runs first, so these assertions operate on a closed, typed
// JSON structure. Reference namespaces are explicit; hook IDs are bundle-wide
// because coverage references do not contain a variant qualifier.
func staticSemantics(spec map[string]any) []domain.ContractViolation {
	var violations []domain.ContractViolation
	add := func(path, message string) {
		violations = append(violations, domain.ContractViolation{Code: domain.CodeInvalidArgument, Path: path, Message: message})
	}
	index := func(items []any, path string, ids map[string]map[string]any) {
		for i, item := range items {
			object := item.(map[string]any)
			id := object["id"].(string)
			if _, exists := ids[id]; exists {
				add(pointer(pointer(path, strconv.Itoa(i)), "id"), "duplicate identifier in reference namespace")
			} else {
				ids[id] = object
			}
		}
	}
	indices := map[string]map[string]map[string]any{}
	for _, name := range []string{"sourceEvidence", "artifacts", "variants", "compatibility", "evidenceMatrix"} {
		indices[name] = map[string]map[string]any{}
		index(spec[name].([]any), "/spec/"+name, indices[name])
	}
	coverage := spec["coverage"].(map[string]any)
	indices["routes"] = map[string]map[string]any{}
	index(coverage["routes"].([]any), "/spec/coverage/routes", indices["routes"])
	indices["hooks"] = map[string]map[string]any{}
	for i, variant := range spec["variants"].([]any) {
		index(variant.(map[string]any)["hooks"].([]any), "/spec/variants/"+strconv.Itoa(i)+"/hooks", indices["hooks"])
	}
	references := map[string]string{
		"evidenceIds": "sourceEvidence", "boundaryEvidenceIds": "sourceEvidence",
		"routeIds": "routes", "excludedRouteIds": "routes", "hookIds": "hooks",
		"testReportArtifactIds": "artifacts",
	}
	checkReference := func(id, namespace, path string) map[string]any {
		object, exists := indices[namespace][id]
		if !exists {
			add(path, "reference does not resolve in "+namespace)
		}
		return object
	}
	var walk func(any, string)
	walk = func(value any, path string) {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				child := pointer(path, key)
				if namespace, ok := references[key]; ok {
					for i, reference := range item.([]any) {
						location := pointer(child, strconv.Itoa(i))
						object := checkReference(reference.(string), namespace, location)
						if key == "testReportArtifactIds" && object != nil && object["role"] != "TEST_REPORT" {
							add(location, "test report reference requires TEST_REPORT artifact role")
						}
					}
				} else if key == "variantId" {
					checkReference(item.(string), "variants", child)
				} else if key == "nativePayloadArtifactId" && item != nil {
					object := checkReference(item.(string), "artifacts", child)
					if object != nil {
						switch object["role"] {
						case "NATIVE_POLICY", "BPF_ELF", "WASM", "APPLICATION_BYTECODE", "NATIVE_LIBRARY", "LIVEPATCH_MODULE":
						default:
							add(child, "native payload reference requires an executable or native policy artifact role")
						}
					}
				}
				walk(item, child)
			}
		case []any:
			for i, item := range value {
				walk(item, pointer(path, strconv.Itoa(i)))
			}
		}
	}
	walk(spec, "/spec")
	for i, item := range spec["compatibility"].([]any) {
		if item.(map[string]any)["adaptationScope"] != spec["adaptationScope"] {
			add("/spec/compatibility/"+strconv.Itoa(i)+"/adaptationScope", "compatibility scope must equal the scenario scope")
		}
	}
	window := spec["validityForNewActivation"].(map[string]any)
	notBefore, _ := time.Parse(time.RFC3339Nano, window["notBefore"].(string))
	notAfter, _ := time.Parse(time.RFC3339Nano, window["notAfter"].(string))
	if !notBefore.Before(notAfter) {
		add("/spec/validityForNewActivation/notAfter", "notAfter must be later than notBefore")
	}
	return violations
}
