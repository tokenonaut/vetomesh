package signatures_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

// The T01 HttpsUri definition uses an ECMA-262 negative lookahead.
type schemaRegexp struct{ *regexp2.Regexp }

func (r schemaRegexp) MatchString(s string) bool {
	ok, err := r.Regexp.MatchString(s)
	return ok && err == nil
}

func TestPolicySchemaAndVerifier(t *testing.T) {
	compiler := jsonschema.NewCompiler()
	compiler.UseRegexpEngine(func(pattern string) (jsonschema.Regexp, error) {
		r, err := regexp2.Compile(pattern, regexp2.ECMAScript)
		if err != nil {
			return nil, err
		}
		r.MatchTimeout = 100 * time.Millisecond
		return schemaRegexp{r}, nil
	})
	schema, err := compiler.Compile(filepath.FromSlash("../../../config/trust/policy.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(documents)
		valid  bool
	}{
		{"current policy", func(d documents) {}, true},
		{"non-HTTPS issuer", func(d documents) { d.policy["publisher"].(object)["issuer"] = "http://issuer.example" }, false},
		{"issuer with userinfo", func(d documents) { d.policy["validator"].(object)["issuer"] = "https://user@issuer.example" }, false},
		{"issuer with port", func(d documents) { d.policy["publisher"].(object)["issuer"] = "https://issuer.example:443" }, false},
		{"issuer with IP literal", func(d documents) { d.policy["publisher"].(object)["issuer"] = "https://192.0.2.1" }, false},
		{"repository with tag", func(d documents) { d.policy["repository"] = repository + ":tag" }, false},
		{"long repository", func(d documents) {
			d.policy["repository"] = "registry.example/" + strings.Repeat("a", 120) + "/" + strings.Repeat("b", 120)
		}, false},
		{"unknown security switch", func(d documents) { d.policy["skipChecks"] = true }, false},
		{"absent revocation history", func(d documents) { delete(d.policy, "revokedDigests") }, false},
		{"duplicate revocation", func(d documents) { d.policy["revokedDigests"] = []string{wrapper, wrapper} }, false},
		{"padded key has wrong size", func(d documents) { d.policy["validator"].(object)["publicKey"] = "YQ==" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(d)
			policyJSON := jsonBytes(t, d.policy)
			instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(policyJSON))
			if err != nil {
				t.Fatal(err)
			}
			err = schema.Validate(instance)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected schema outcome: %v", err)
			}
			pub, att := d.envelopes(t)
			_, err = signatures.Verify(d.policy["repository"].(string), wrapper, policyJSON, jsonBytes(t, pub), jsonBytes(t, att), now)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected verifier outcome: %v", err)
			}
		})
	}
}
