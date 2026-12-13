package scenario_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/scenario"
)

func TestReadReportsEscapedPointer(t *testing.T) {
	const input = `{"earlier":{"nested":true},"a/~":[{},{"":{"~1":false,"~1":true}}]}`
	for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
		t.Run(string(format), func(t *testing.T) {
			_, err := scenario.Read(strings.NewReader(input), format)
			var failure *scenario.ParseError
			if !errors.As(err, &failure) || failure.Path != "/a~1~0/1//~01" || failure.Message != "duplicate object key" {
				t.Fatalf("unexpected parse error: %v", err)
			}
		})
	}
}

func TestReadEscapedKeysHaveComparableAllocations(t *testing.T) {
	const escaped = `{"a/b~":[{"c/d~":true,"e/f~":false},{"g/h~":true,"i/j~":false}]}`
	plain := strings.NewReplacer("/", "_", "~", "_").Replace(escaped)
	for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
		t.Run(string(format), func(t *testing.T) {
			allocs := func(input string) float64 {
				return testing.AllocsPerRun(30, func() {
					if _, err := scenario.Read(strings.NewReader(input), format); err != nil {
						t.Fatal(err)
					}
				})
			}
			ordinaryKeys, escapedKeys := allocs(plain), allocs(escaped)
			// A successful read has no diagnostic pointer to escape.
			if escapedKeys > ordinaryKeys+3 {
				t.Fatalf("allocations per read: ordinary keys %.0f, escaped keys %.0f", ordinaryKeys, escapedKeys)
			}
		})
	}
}

func TestReadRejectsDuplicateKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format scenario.Format
		input  string
	}{
		{"JSON", scenario.JSON, `{"enabled":false,"enabled":true}`},
		{"escaped JSON", scenario.JSON, `{"enabled":false,"enabl\u0065d":true}`},
		{"nested JSON", scenario.JSON, `{"spec":{"mode":"DISABLED","mode":"ENFORCE"}}`},
		{"YAML", scenario.YAML, "enabled: false\nenabled: true\n"},
		{"nested YAML", scenario.YAML, "spec:\n  mode: DISABLED\n  mode: ENFORCE\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scenario.Read(strings.NewReader(tc.input), tc.format); err == nil {
				t.Fatal("ambiguous document was accepted")
			}
		})
	}
}

func TestReadRejectsMalformedAndAmbiguousInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format scenario.Format
		input  string
	}{
		{"empty JSON", scenario.JSON, ""},
		{"second JSON", scenario.JSON, "{} {}"},
		{"JSON array root", scenario.JSON, "[]"},
		{"JSON scalar root", scenario.JSON, "null"},
		{"JSON trailing comma", scenario.JSON, `{"x":1,}`},
		{"JSON comment", scenario.JSON, "{} // comment"},
		{"JSON NaN", scenario.JSON, `{"x":NaN}`},
		{"JSON infinity", scenario.JSON, `{"x":Infinity}`},
		{"JSON leading zero", scenario.JSON, `{"x":01}`},
		{"JSON oversized integer", scenario.JSON, `{"x":9007199254740992}`},
		{"JSON rounded fraction", scenario.JSON, `{"x":9007199254740991.1}`},
		{"JSON negative oversized integer", scenario.JSON, `{"x":-9007199254740992}`},
		{"JSON oversized exponent", scenario.JSON, `{"x":1e1000000000}`},
		{"JSON tiny exponent", scenario.JSON, `{"x":1e-1000000000}`},
		{"JSON high surrogate", scenario.JSON, `{"x":"\ud800"}`},
		{"JSON low surrogate", scenario.JSON, `{"x":"\udc00"}`},
		{"JSON broken surrogate pair", scenario.JSON, `{"x":"\ud800\u0041"}`},
		{"empty YAML", scenario.YAML, ""},
		{"YAML scalar root", scenario.YAML, "hello"},
		{"YAML anchor", scenario.YAML, "x: &anchor [1]\n"},
		{"YAML alias", scenario.YAML, "x: &anchor [1]\ny: *anchor\n"},
		{"YAML merge", scenario.YAML, "x:\n  <<: {y: 1}\n"},
		{"YAML quoted merge", scenario.YAML, "x:\n  '<<': {y: 1}\n"},
		{"YAML local tag", scenario.YAML, "x: !unsafe hello\n"},
		{"YAML standard tag", scenario.YAML, "x: !!str hello\n"},
		{"YAML non-specific tag", scenario.YAML, "x: ! hello\n"},
		{"YAML tagged collection", scenario.YAML, "x: ! [hello]\n"},
		{"YAML tagged quoted string", scenario.YAML, "x: ! 'hello'\n"},
		{"YAML tagged CR line", scenario.YAML, "x: hello\ry: ! world\r"},
		{"YAML tagged Unicode line", scenario.YAML, "x: hello\u0085y: ! world\u0085"},
		{"YAML tagged BOM", scenario.YAML, "\ufeff! {x: hello}\n"},
		{"YAML two documents", scenario.YAML, "x: 1\n---\nx: 2\n"},
		{"YAML empty second document", scenario.YAML, "x: 1\n---\n"},
		{"YAML numeric key", scenario.YAML, "1: value\n"},
		{"YAML boolean key", scenario.YAML, "true: value\n"},
		{"YAML object key", scenario.YAML, "? [key]\n: value\n"},
		{"YAML upper boolean", scenario.YAML, "x: True\n"},
		{"YAML upper null", scenario.YAML, "x: NULL\n"},
		{"YAML implicit null", scenario.YAML, "x:\n"},
		{"YAML tilde null", scenario.YAML, "x: ~\n"},
		{"YAML octal", scenario.YAML, "x: 0123\n"},
		{"YAML hex", scenario.YAML, "x: 0x10\n"},
		{"YAML binary", scenario.YAML, "x: 0b10\n"},
		{"YAML positive prefix", scenario.YAML, "x: +1\n"},
		{"YAML underscore", scenario.YAML, "x: 1_000\n"},
		{"YAML sexagesimal", scenario.YAML, "x: 1:23\n"},
		{"YAML NaN", scenario.YAML, "x: .nan\n"},
		{"YAML infinity", scenario.YAML, "x: .inf\n"},
		{"YAML implicit timestamp", scenario.YAML, "x: 2026-12-03T00:00:00Z\n"},
		{"YAML oversized number", scenario.YAML, "x: 9007199254740992\n"},
		{"YAML exponent overflow", scenario.YAML, "x: 1e309\n"},
		{"YAML tiny exponent", scenario.YAML, "x: 1e-1000000000\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scenario.Read(strings.NewReader(tc.input), tc.format); err == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
	for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
		if _, err := scenario.Read(bytes.NewReader([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}), format); err == nil {
			t.Fatal("invalid UTF-8 accepted")
		}
	}
}

func TestReadPreservesInteroperableNumbersAndExplicitStrings(t *testing.T) {
	for _, tc := range []struct {
		format scenario.Format
		input  string
	}{
		{scenario.JSON, `{"x":9007199254740991,"y":-9007199254740991,"emoji":"\ud83d\ude00","literal":"[{}]"}`},
		{scenario.YAML, "x: 9007199254740991\ny: -9007199254740991\nquoted: '0123'\ntruth: true\nword: yes\ntime: '2026-12-03T00:00:00Z'\n"},
	} {
		if _, err := scenario.Read(strings.NewReader(tc.input), tc.format); err != nil {
			t.Fatalf("valid presentation rejected: %v", err)
		}
	}
}

func TestReadBoundsDepthCollectionsAndBytes(t *testing.T) {
	for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
		t.Run(string(format), func(t *testing.T) {
			deep := `{"x":` + strings.Repeat("[", scenario.MaxDepth) + "0" + strings.Repeat("]", scenario.MaxDepth) + "}"
			if _, err := scenario.Read(strings.NewReader(deep), format); err == nil {
				t.Fatal("deep input accepted")
			}
			wide := `{"x":[` + strings.Repeat("0,", scenario.MaxCollectionItems) + "0]}"
			if _, err := scenario.Read(strings.NewReader(wide), format); err == nil {
				t.Fatal("oversized collection accepted")
			}
			atLimit := `{"x":[` + strings.Repeat("0,", scenario.MaxCollectionItems-1) + "0]}"
			if _, err := scenario.Read(strings.NewReader(atLimit), format); err != nil {
				t.Fatalf("collection at limit rejected: %v", err)
			}
			reader := &countingReader{}
			if _, err := scenario.Read(reader, format); err == nil {
				t.Fatal("oversized input accepted")
			}
			if reader.count != scenario.MaxInputBytes+1 {
				t.Fatalf("unbounded read: %d bytes", reader.count)
			}
		})
	}
	var nested strings.Builder
	for i := 0; i < scenario.MaxDepth+1; i++ {
		fmt.Fprintf(&nested, "%sx:\n", strings.Repeat(" ", i))
	}
	fmt.Fprintf(&nested, "%s0\n", strings.Repeat(" ", scenario.MaxDepth+1))
	if _, err := scenario.Read(strings.NewReader(nested.String()), scenario.YAML); err == nil {
		t.Fatal("deep block YAML accepted")
	}
	var huge strings.Builder
	huge.WriteString("{")
	for i := 0; i < 10; i++ {
		if i > 0 {
			huge.WriteByte(',')
		}
		fmt.Fprintf(&huge, `"x%d":[%s0]`, i, strings.Repeat("0,", scenario.MaxCollectionItems-1))
	}
	huge.WriteString("}")
	if _, err := scenario.Read(strings.NewReader(huge.String()), scenario.JSON); err == nil {
		t.Fatal("node budget not enforced")
	}
}

type countingReader struct{ count int }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	r.count += len(p)
	return len(p), nil
}

func TestReadReportsReaderFailure(t *testing.T) {
	if _, err := scenario.Read(io.MultiReader(strings.NewReader("{}"), errorReader{}), scenario.JSON); err == nil {
		t.Fatal("read failure accepted")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, fmt.Errorf("synthetic read failure") }

func TestNegativeParserFixtures(t *testing.T) {
	for _, tc := range []struct {
		file   string
		format scenario.Format
	}{
		{"duplicate-key.json", scenario.JSON},
		{"anchor.yaml", scenario.YAML},
		{"explicit-tag.yaml", scenario.YAML},
		{"multiple-documents.yaml", scenario.YAML},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile("../../tests/fixtures/scenario/" + tc.file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := scenario.Read(bytes.NewReader(raw), tc.format); err == nil {
				t.Fatal("negative fixture accepted")
			}
		})
	}
}

func FuzzReadNeverAuthorizes(f *testing.F) {
	for _, seed := range []string{`{"x":1}`, `{"x":1,"x":2}`, `{"x":"\ud800"}`, "x: ! value\n", "x: &sample [1]\ny: *sample\n", "x: 1e309\n", "x: true\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
			doc, err := scenario.Read(bytes.NewReader(raw), format)
			if err == nil && scenario.ValidateContract(doc).ActivationAuthorized {
				t.Fatal("parser or contract validator granted authority")
			}
		}
	})
}
