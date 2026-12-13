// Package scenario reads untrusted ScenarioBundle declarations. It never grants
// activation authority or fetches artifacts, evidence, or schemas from a URI.
package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"go.yaml.in/yaml/v3"
)

// Limits apply before schema validation, including calls with a constructed
// domain.Document. Counts include object keys and values.
const (
	MaxInputBytes      = 1 << 20
	MaxDepth           = 64
	MaxCollectionItems = 4096
	MaxNodes           = 32768
	MaxSafeInteger     = 9007199254740991
	maxNumberBytes     = 128
)

type Format string

const (
	JSON Format = "json"
	YAML Format = "yaml"
)

// ParseError reports a deterministic failure without echoing document contents.
type ParseError struct {
	Path    string
	Message string
}

func (e *ParseError) Error() string {
	if e.Path == "" {
		return e.Message
	}
	return e.Path + ": " + e.Message
}

func invalid(path, message string) error { return &ParseError{Path: path, Message: message} }

var pointerEscapes = strings.NewReplacer("~", "~0", "/", "~1")

func pointer(path, token string) string {
	return path + "/" + pointerEscapes.Replace(token)
}

type pathSegment struct {
	key   string
	index int // Negative for object keys, including the empty key.
}

// The readers reuse one backing array for all siblings. Each recursive call
// has its own slice length and can overwrite only the slots below its path.
type parsePath []pathSegment

func (path parsePath) invalid(message string) error {
	var pointer strings.Builder
	for _, segment := range path {
		pointer.WriteByte('/')
		if segment.index < 0 {
			pointerEscapes.WriteString(&pointer, segment.key)
		} else {
			pointer.WriteString(strconv.Itoa(segment.index))
		}
	}
	return invalid(pointer.String(), message)
}

// Read decodes exactly one bounded object. Schema and static semantics are
// checked separately by ValidateContract. The returned document is untrusted.
func Read(r io.Reader, format Format) (domain.Document, error) {
	if r == nil {
		return domain.Document{}, invalid("", "input reader is required")
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		return domain.Document{}, invalid("", "input could not be read")
	}
	if err := checkInput(raw); err != nil {
		return domain.Document{}, err
	}
	var value any
	switch format {
	case JSON:
		value, err = readJSON(raw)
	case YAML:
		value, err = readYAML(raw)
	default:
		err = invalid("", "format must be json or yaml")
	}
	if err != nil {
		return domain.Document{}, err
	}
	if _, ok := value.(map[string]any); !ok {
		return domain.Document{}, invalid("", "document must be an object")
	}
	normalized, err := json.Marshal(value)
	if err != nil {
		return domain.Document{}, invalid("", "document is outside the JSON data model")
	}
	if len(normalized) > MaxInputBytes {
		return domain.Document{}, invalid("", "normalized document exceeds 1 MiB")
	}
	return domain.NewDocumentJSON(normalized), nil
}

func checkInput(raw []byte) error {
	return checkInputBytes(raw, MaxInputBytes)
}

func checkInputBytes(raw []byte, maximum int) error {
	if len(raw) > maximum {
		if maximum == MaxInputBytes {
			return invalid("", "input exceeds 1 MiB")
		}
		return invalid("", "input exceeds byte limit")
	}
	if !utf8.Valid(raw) {
		return invalid("", "input is not valid UTF-8")
	}
	return nil
}

type nodeBudget struct {
	count        int
	exactNumbers bool
	limits       JSONLimits
}

func (b *nodeBudget) add(path parsePath) error {
	b.count++
	if b.count > max(b.limits.Nodes, MaxNodes) {
		return path.invalid("document exceeds node limit")
	}
	return nil
}

// ReadExactJSONObject retains bounded JSON number literals. The caller must
// decode into a closed schema with explicit numeric bounds. Scenario documents
// still use the interoperable numeric range enforced by Read.
func ReadExactJSONObject(raw []byte) (map[string]any, error) {
	data, err := ReadExactJSON(raw, JSONLimits{})
	if err != nil {
		return nil, err
	}
	object, ok := data.(map[string]any)
	if !ok {
		return nil, invalid("", "document must be an object")
	}
	return object, nil
}

// JSONLimits permits a data-specific budget above the normal scenario limits.
// Depth and number-literal limits remain fixed.
type JSONLimits struct {
	Bytes, CollectionItems, Nodes int
}

// ReadExactJSON reads duplicate-free JSON with exact numeric literals. Callers
// must check the expected shape and decode each consumed value into its type.
func ReadExactJSON(raw []byte, limits JSONLimits) (any, error) {
	return readJSONNumbers(raw, true, limits)
}

func readJSON(raw []byte) (any, error) { return readJSONNumbers(raw, false, JSONLimits{}) }

func readJSONNumbers(raw []byte, exactNumbers bool, limits JSONLimits) (any, error) {
	if err := checkInputBytes(raw, max(limits.Bytes, MaxInputBytes)); err != nil {
		return nil, err
	}
	if err := checkJSONSurrogates(raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := jsonValue(decoder, make(parsePath, 0, MaxDepth), &nodeBudget{exactNumbers: exactNumbers, limits: limits})
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid("", "expected exactly one JSON document")
	}
	return value, nil
}

func jsonValue(d *json.Decoder, path parsePath, budget *nodeBudget) (any, error) {
	if err := budget.add(path); err != nil {
		return nil, err
	}
	token, err := d.Token()
	if err != nil {
		return nil, path.invalid("invalid JSON syntax")
	}
	switch value := token.(type) {
	case json.Delim:
		if len(path) >= MaxDepth {
			return nil, path.invalid("document exceeds 64 nesting levels")
		}
		switch value {
		case '{':
			object := map[string]any{}
			for d.More() {
				if len(object) >= max(budget.limits.CollectionItems, MaxCollectionItems) {
					return nil, path.invalid("object exceeds member limit")
				}
				keyToken, err := d.Token()
				if err != nil {
					return nil, path.invalid("invalid JSON object key")
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, path.invalid("object keys must be strings")
				}
				child := append(path, pathSegment{key: key, index: -1})
				if _, exists := object[key]; exists {
					return nil, child.invalid("duplicate object key")
				}
				if err := budget.add(child); err != nil {
					return nil, err
				}
				item, err := jsonValue(d, child, budget)
				if err != nil {
					return nil, err
				}
				object[key] = item
			}
			if close, err := d.Token(); err != nil || close != json.Delim('}') {
				return nil, path.invalid("invalid JSON object")
			}
			return object, nil
		case '[':
			array := []any{}
			for d.More() {
				if len(array) >= max(budget.limits.CollectionItems, MaxCollectionItems) {
					return nil, path.invalid("array exceeds item limit")
				}
				item, err := jsonValue(d, append(path, pathSegment{index: len(array)}), budget)
				if err != nil {
					return nil, err
				}
				array = append(array, item)
			}
			if close, err := d.Token(); err != nil || close != json.Delim(']') {
				return nil, path.invalid("invalid JSON array")
			}
			return array, nil
		default:
			return nil, path.invalid("unexpected JSON delimiter")
		}
	case json.Number:
		if budget.exactNumbers {
			if len(value) > maxNumberBytes {
				return nil, path.invalid("number exceeds representation limit")
			}
			return value, nil
		}
		if err := checkNumber(string(value)); err != nil {
			return nil, path.invalid(err.Error())
		}
		return value, nil
	case string, bool, nil:
		return value, nil
	default:
		return nil, path.invalid("value is outside the JSON data model")
	}
}

var jsonNumber = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
var legacyYAMLNumber = regexp.MustCompile(`(?i)^[+-]?(?:[0-9][0-9_:]*|0[xX][0-9a-f]+|0[bB][01]+|\.[0-9]+|\.(?:inf|nan))$`)

func checkNumber(value string) error {
	if len(value) > maxNumberBytes || !jsonNumber.MatchString(value) {
		return errors.New("number must use bounded JSON notation")
	}
	if i := strings.IndexAny(value, "eE"); i >= 0 {
		exponent, err := strconv.Atoi(value[i+1:])
		if err != nil || exponent < -1024 || exponent > 1024 {
			return errors.New("number exponent exceeds representation limit")
		}
	}
	// Exact arithmetic prevents a rounded float from admitting 2^53 or fractions
	// immediately above the maximum permitted number.
	number, ok := new(big.Rat).SetString(value)
	if !ok || new(big.Rat).Abs(number).Cmp(big.NewRat(MaxSafeInteger, 1)) > 0 {
		return errors.New("number exceeds interoperable range")
	}
	return nil
}

// encoding/json replaces unpaired escaped surrogates. Reject them before that
// lossy conversion can merge distinct security strings or object keys.
func checkJSONSurrogates(raw []byte) error {
	quoted := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			quoted = !quoted
			continue
		}
		if !quoted || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) || raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return invalid("", "invalid JSON Unicode escape")
		}
		code, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return invalid("", "invalid JSON Unicode escape")
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return invalid("", "unpaired JSON Unicode surrogate")
		}
		if code >= 0xd800 && code <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return invalid("", "unpaired JSON Unicode surrogate")
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return invalid("", "unpaired JSON Unicode surrogate")
			}
			i += 6
		}
	}
	return nil
}

func readYAML(raw []byte) (any, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	// The node decoder allocates its syntax tree before we can walk it. A
	// conservative punctuation budget bounds that allocation without expanding
	// aliases. Punctuation inside strings also counts toward this budget.
	indicators := 0
	for _, char := range raw {
		if strings.ContainsRune("\n\r[]{}:,?-&*!", rune(char)) {
			indicators++
			if indicators > MaxNodes/2 {
				return nil, invalid("", "YAML exceeds syntax complexity limit")
			}
		}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var node yaml.Node
	if err := decoder.Decode(&node); err != nil || len(node.Content) != 1 {
		return nil, invalid("", "invalid YAML document")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, invalid("", "expected exactly one YAML document")
	}
	origins := [][]rune{{}}
	previousCR := false
	for _, char := range string(raw) {
		if char == '\n' && previousCR {
			previousCR = false
			continue
		}
		previousCR = char == '\r'
		switch char {
		case '\n', '\r', '\u0085', '\u2028', '\u2029':
			origins = append(origins, []rune{})
		default:
			origins[len(origins)-1] = append(origins[len(origins)-1], char)
		}
	}
	return yamlValue(node.Content[0], make(parsePath, 0, MaxDepth), &nodeBudget{}, origins)
}

func yamlValue(node *yaml.Node, path parsePath, budget *nodeBudget, origins [][]rune) (any, error) {
	if err := budget.add(path); err != nil {
		return nil, err
	}
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return nil, path.invalid("YAML anchors and aliases are forbidden")
	}
	if node.Style&yaml.TaggedStyle != 0 {
		return nil, path.invalid("explicit YAML tags are forbidden")
	}
	// yaml.Node intentionally drops the non-specific ! tag. The original source
	// location preserves it, including for quoted values and collection nodes.
	if node.Line > 0 && node.Line <= len(origins) && node.Column > 0 && node.Column <= len(origins[node.Line-1]) && origins[node.Line-1][node.Column-1] == '!' {
		return nil, path.invalid("explicit YAML tags are forbidden")
	}
	if node.Kind == yaml.MappingNode || node.Kind == yaml.SequenceNode {
		if len(path) >= MaxDepth {
			return nil, path.invalid("document exceeds 64 nesting levels")
		}
	}
	switch node.Kind {
	case yaml.MappingNode:
		if len(node.Content)/2 > MaxCollectionItems {
			return nil, path.invalid("object exceeds member limit")
		}
		object := map[string]any{}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" {
				return nil, path.invalid("YAML keys must be strings; merge keys are forbidden")
			}
			child := append(path, pathSegment{key: key.Value, index: -1})
			if _, err := yamlValue(key, child, budget, origins); err != nil {
				return nil, err
			}
			if _, exists := object[key.Value]; exists {
				return nil, child.invalid("duplicate object key")
			}
			value, err := yamlValue(node.Content[i+1], child, budget, origins)
			if err != nil {
				return nil, err
			}
			object[key.Value] = value
		}
		return object, nil
	case yaml.SequenceNode:
		if len(node.Content) > MaxCollectionItems {
			return nil, path.invalid("array exceeds item limit")
		}
		array := make([]any, 0, len(node.Content))
		for i, child := range node.Content {
			value, err := yamlValue(child, append(path, pathSegment{index: i}), budget, origins)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		return array, nil
	case yaml.ScalarNode:
		// Resolve JSON numeric notation independently: yaml's resolver classifies
		// overflowing floats as strings, which must not change security semantics.
		if node.Style == 0 && jsonNumber.MatchString(node.Value) {
			if err := checkNumber(node.Value); err != nil {
				return nil, path.invalid(err.Error())
			}
			return json.Number(node.Value), nil
		}
		if node.Style == 0 && legacyYAMLNumber.MatchString(node.Value) && !jsonNumber.MatchString(node.Value) {
			return nil, path.invalid("ambiguous YAML number must be quoted")
		}
		switch node.Tag {
		case "!!str":
			return node.Value, nil
		case "!!null":
			if node.Value != "null" {
				return nil, path.invalid("use explicit lowercase null or quote the string")
			}
			return nil, nil
		case "!!bool":
			if node.Value != "true" && node.Value != "false" {
				return nil, path.invalid("use lowercase true/false or quote the string")
			}
			return node.Value == "true", nil
		case "!!int", "!!float":
			if err := checkNumber(node.Value); err != nil {
				return nil, path.invalid(err.Error())
			}
			return json.Number(node.Value), nil
		default:
			return nil, path.invalid("YAML scalar must belong to the JSON data model; quote timestamps")
		}
	default:
		return nil, path.invalid(fmt.Sprintf("unsupported YAML node kind %d", node.Kind))
	}
}
