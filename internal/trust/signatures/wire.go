// Package signatures authenticates an OCI repository and wrapper digest under
// an administrator-supplied offline trust snapshot. See README.md for the wire profile.
package signatures

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	payloadType   = "application/vnd.in-toto+json"
	predicateType = "https://vetomesh.security.example/attestations/validation/v1alpha1"
	// MaxDocumentBytes bounds each policy and signature document before parsing.
	MaxDocumentBytes = 64 << 10
)

type credential struct {
	PolicyRef string `json:"policyRef"`
	Identity  string `json:"identity"`
	Issuer    string `json:"issuer"`
	PublicKey string `json:"publicKey"`
}

type policy struct {
	Version              string     `json:"version"`
	Repository           string     `json:"repository"`
	PredicateType        string     `json:"predicateType"`
	NotBefore            string     `json:"notBefore"`
	NotAfter             string     `json:"notAfter"`
	RevocationCheckedAt  string     `json:"revocationCheckedAt"`
	RevocationNextUpdate string     `json:"revocationNextUpdate"`
	RevokedDigests       []string   `json:"revokedDigests"`
	Publisher            credential `json:"publisher"`
	Validator            credential `json:"validator"`
}

type publication struct {
	KeyID     string `json:"keyid"`
	Payload   string `json:"payload"`
	Signature string `json:"sig"`
}

type simpleSigning struct {
	Critical struct {
		Type  string `json:"type"`
		Image struct {
			Digest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Identity struct {
			Repository string `json:"docker-reference"`
		} `json:"identity"`
	} `json:"critical"`
	Optional struct {
		Identity string `json:"identity"`
		Issuer   string `json:"issuer"`
	} `json:"optional"`
}

type dsseSignature struct {
	KeyID     string `json:"keyid"`
	Signature string `json:"sig"`
}

type envelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

type subject struct {
	Name   string `json:"name"`
	Digest struct {
		SHA256 string `json:"sha256"`
	} `json:"digest"`
}

type predicate struct {
	Identity         string `json:"identity"`
	Issuer           string `json:"issuer"`
	LocalValidation  string `json:"localValidation"`
	Affectedness     string `json:"affectedness"`
	EvidenceMaturity string `json:"evidenceMaturity"`
	EvidenceDigest   string `json:"evidenceDigest"`
	NotBefore        string `json:"notBefore"`
	NotAfter         string `json:"notAfter"`
}

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     predicate `json:"predicate"`
}

func reject(code domain.ErrorCode, path, reason string) error {
	return &domain.Error{Code: code, Message: reason, Violations: []domain.Violation{{Code: code, FieldPath: path, Reason: reason}}}
}

// decode uses the repository's bounded, duplicate-rejecting JSON reader. Exact
// wire keys are checked separately because encoding/json accepts case aliases.
func decode[T any](raw []byte, path string) (T, error) {
	var value T
	if len(raw) == 0 {
		return value, reject(domain.CodeValidationRequired, path, "required document is absent")
	}
	if len(raw) > MaxDocumentBytes {
		return value, reject(domain.CodeBudgetExceeded, path, "document exceeds 64 KiB")
	}
	document, err := scenario.Read(bytes.NewReader(raw), scenario.JSON)
	if err != nil {
		var parse *scenario.ParseError
		if errors.As(err, &parse) {
			return value, reject(domain.CodeInvalidArgument, path+parse.Path, parse.Message)
		}
		return value, reject(domain.CodeInvalidArgument, path, "invalid JSON document")
	}
	normalized := document.JSON()
	var data any
	if err := json.Unmarshal(normalized, &data); err != nil {
		return value, reject(domain.CodeInvalidArgument, path, "invalid JSON document")
	}
	if err := checkShape(data, reflect.TypeFor[T](), path); err != nil {
		return value, err
	}
	if err := json.Unmarshal(normalized, &value); err != nil {
		return value, reject(domain.CodeInvalidArgument, path, "invalid wire representation")
	}
	return value, nil
}

// Every field in this closed profile is required. Its only leaf type is string.
func checkShape(data any, shape reflect.Type, path string) error {
	switch shape.Kind() {
	case reflect.Struct:
		object, ok := data.(map[string]any)
		if !ok {
			return reject(domain.CodeInvalidArgument, path, "expected an object")
		}
		for field := range shape.Fields() {
			name := field.Tag.Get("json")
			child, ok := object[name]
			if !ok {
				return reject(domain.CodeInvalidArgument, path+"/"+name, "required field is absent")
			}
			if err := checkShape(child, field.Type, path+"/"+name); err != nil {
				return err
			}
		}
		if len(object) != shape.NumField() {
			return reject(domain.CodeInvalidArgument, path, "unknown or noncanonical field")
		}
	case reflect.Slice:
		items, ok := data.([]any)
		if !ok {
			return reject(domain.CodeInvalidArgument, path, "expected an array")
		}
		for i, item := range items {
			if err := checkShape(item, shape.Elem(), path+"/"+strconv.Itoa(i)); err != nil {
				return err
			}
		}
	case reflect.String:
		if _, ok := data.(string); !ok {
			return reject(domain.CodeInvalidArgument, path, "expected a string")
		}
	default:
		panic("unsupported signature wire field")
	}
	return nil
}

// Decode only canonical RFC 4648 standard base64. Strict() alone accepts CR/LF.
func decodeBase64(text, path string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(data) == 0 || base64.StdEncoding.EncodeToString(data) != text {
		return nil, reject(domain.CodeInvalidArgument, path, "expected nonempty canonical standard base64")
	}
	return data, nil
}
