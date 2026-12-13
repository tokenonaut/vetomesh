package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tokenonaut/vetomesh/docs/spec/contracts"
)

const schemaURL = "https://vetomesh.security.example/spec/0.1.0/contracts/scenario.schema.json"

type schemas struct {
	root        *jsonschema.Schema
	definitions map[string]*jsonschema.Schema
	cveID       *jsonschema.Schema
}

var loadSchemas = sync.OnceValues(compileSchemas)

func compileSchemas() (*schemas, error) {
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(contracts.JSON()))
	if err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(offlineLoader{})
	compiler.UseRegexpEngine(compileRegexp)
	compiler.RegisterFormat(&jsonschema.Format{Name: "date-time", Validate: validateTimestamp})
	compiler.RegisterFormat(&jsonschema.Format{Name: "uri", Validate: validateURI})
	compiler.AssertFormat()
	if err := compiler.AddResource(schemaURL, value); err != nil {
		return nil, err
	}
	root, err := compiler.Compile(schemaURL)
	if err != nil {
		return nil, err
	}
	definitions := map[string]*jsonschema.Schema{}
	names := make([]string, 0)
	for name := range value.(map[string]any)["$defs"].(map[string]any) {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		definition, err := compiler.Compile(schemaURL + "#/$defs/" + name)
		if err != nil {
			return nil, err
		}
		definitions[name] = definition
	}
	for _, name := range []string{"UtcTimestamp", "HttpsUri"} {
		if definitions[name].Format == nil {
			return nil, fmt.Errorf("required format checker is missing for %s", name)
		}
	}
	cveID, err := compiler.Compile(schemaURL + "#/$defs/Applicability/properties/cveIds/items")
	if err != nil {
		return nil, err
	}
	return &schemas{root: root, definitions: definitions, cveID: cveID}, nil
}

type offlineLoader struct{}

func (offlineLoader) Load(string) (any, error) {
	return nil, errors.New("external schema loading is forbidden")
}

// Only patterns in the embedded schema reach this compiler. RE2 handles its
// supported patterns; the canonical URI lookahead needs bounded backtracking.
func compileRegexp(pattern string) (jsonschema.Regexp, error) {
	if re, err := regexp.Compile(pattern); err == nil {
		return re, nil
	}
	re, err := regexp2.Compile(pattern, regexp2.ECMAScript)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = 50 * time.Millisecond
	return boundedRegexp{re}, nil
}

type boundedRegexp struct{ *regexp2.Regexp }

func (re boundedRegexp) MatchString(s string) bool {
	if len(s) > 32768 {
		return false
	}
	matched, err := re.Regexp.MatchString(s)
	return err == nil && matched
}

func validateTimestamp(value any) error {
	s, ok := value.(string)
	if !ok {
		return nil
	}
	if !strings.HasSuffix(s, "Z") {
		return errors.New("timestamp must use UTC Z")
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err
}

func validateURI(value any) error {
	s, ok := value.(string)
	if !ok {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Host != u.Hostname() || u.Opaque != "" {
		return errors.New("URI requires HTTPS DNS host without credentials or port")
	}
	// url.Parse checks path and fragment escapes, but leaves RawQuery unchecked.
	_, err = url.QueryUnescape(u.RawQuery)
	return err
}

// ValidateDefinition validates a JSON-compatible fragment against a named
// definition from the same embedded schema. It does not validate relationships
// with a surrounding bundle, fetch a schema, or grant authorization.
func ValidateDefinition(name string, value any) error {
	compiled, err := loadSchemas()
	if err != nil {
		return err
	}
	definition, ok := compiled.definitions[name]
	if !ok {
		return errors.New("unknown schema definition")
	}
	size := 0
	if err := checkDefinitionValue(value, 0, &nodeBudget{}, &size); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return errors.New("definition value is outside the JSON data model")
	}
	bounded, err := readJSON(raw)
	if err != nil {
		return err
	}
	return definition.Validate(bounded)
}

// ValidateCVEID checks one identifier against the canonical scalar schema. It
// does not apply the ScenarioBundle applicability array's limits to SDK lists.
func ValidateCVEID(value string) error {
	compiled, err := loadSchemas()
	if err != nil {
		return err
	}
	size := 0
	if err := checkDefinitionValue(value, 0, &nodeBudget{}, &size); err != nil {
		return err
	}
	return compiled.cveID.Validate(value)
}

// Reject lossy conversions and cycles before encoding caller-supplied values.
// The byte estimate bounds allocation; readJSON checks the exact encoded size.
func checkDefinitionValue(value any, depth int, nodes *nodeBudget, size *int) error {
	if err := nodes.add(nil); err != nil {
		return err
	}
	*size += 2
	switch v := value.(type) {
	case nil, bool:
		*size += 5
	case string:
		if !utf8.ValidString(v) {
			return errors.New("definition contains invalid UTF-8")
		}
		*size += len(v)
	case json.Number:
		if err := checkNumber(string(v)); err != nil {
			return err
		}
		*size += len(v)
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		*size += 32
	case map[string]any:
		if depth >= MaxDepth || len(v) > MaxCollectionItems {
			return errors.New("definition exceeds structure limits")
		}
		for key, item := range v {
			if err := checkDefinitionValue(key, depth+1, nodes, size); err != nil {
				return err
			}
			if err := checkDefinitionValue(item, depth+1, nodes, size); err != nil {
				return err
			}
		}
	case []any:
		if depth >= MaxDepth || len(v) > MaxCollectionItems {
			return errors.New("definition exceeds structure limits")
		}
		for _, item := range v {
			if err := checkDefinitionValue(item, depth+1, nodes, size); err != nil {
				return err
			}
		}
	default:
		return errors.New("definition value is outside the JSON data model")
	}
	if *size > MaxInputBytes {
		return errors.New("definition exceeds byte limit")
	}
	return nil
}
