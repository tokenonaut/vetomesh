package qualification

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

const (
	caseMediaType  = "application/vnd.vetomesh.qualification-case.v1alpha1+json"
	indexMediaType = "application/vnd.vetomesh.qualification-index.v1alpha1+json"
	MaxCaseBytes   = 16 << 10
	MaxReportBytes = 1 << 20
	MaxIndexBytes  = 1 << 20
)

type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type credential struct {
	id  string
	key ed25519.PublicKey
}

var sha256Pattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func validDigest(value string) bool { return sha256Pattern.MatchString(value) }
func digest(data []byte) string     { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

// objectDigest is used only for closed, JSON-serializable internal structures.
func objectDigest(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return digest(raw)
}

func parseCredential(value string) (credential, error) {
	raw, err := canonicalBase64(value)
	if err != nil || !signatures.ValidEd25519Key(raw) {
		return credential{}, errors.New("expected a canonical base64 Ed25519 public key")
	}
	return credential{id: digest(raw), key: ed25519.PublicKey(raw)}, nil
}

func canonicalBase64(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return nil, errors.New("noncanonical base64")
	}
	return raw, nil
}

// Decode parses one duplicate-free JSON object with the supplied field names.
func Decode[T any](raw []byte) (T, error) {
	var out T
	doc, err := scenario.Read(bytes.NewReader(raw), scenario.JSON)
	if err != nil {
		return out, err
	}
	var supplied any
	if err := json.Unmarshal(doc.JSON(), &supplied); err != nil {
		return out, err
	}
	return decodeTyped[T](doc.JSON(), supplied)
}

// decodeExact is only for closed measurement schemas with typed numeric fields.
func decodeExact[T any](raw []byte) (T, error) {
	supplied, err := scenario.ReadExactJSONObject(raw)
	if err != nil {
		var out T
		return out, err
	}
	return decodeTyped[T](raw, supplied)
}

func decodeTyped[T any](raw []byte, supplied any) (T, error) {
	var out T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, errors.New("unknown or malformed field in qualification JSON")
	}
	var canonical any
	encoded, err := json.Marshal(out)
	if err != nil || json.Unmarshal(encoded, &canonical) != nil || !exactKeys(supplied, canonical) {
		return out, errors.New("noncanonical field or null scalar in qualification JSON")
	}
	return out, nil
}

func exactKeys(input, canonical any) bool {
	switch data := input.(type) {
	case nil:
		return canonical == nil
	case map[string]any:
		fields, ok := canonical.(map[string]any)
		if !ok || len(fields) != len(data) {
			return false
		}
		for key, child := range data {
			expected, ok := fields[key]
			if !ok || !exactKeys(child, expected) {
				return false
			}
		}
	case []any:
		items, ok := canonical.([]any)
		if !ok || len(items) != len(data) {
			return false
		}
		for i, child := range data {
			if !exactKeys(child, items[i]) {
				return false
			}
		}
	}
	return true
}

// DSSE v1 PAE and SHA-256 key IDs follow the local release trust conventions.
// The evidence media types are distinct from the T02 validation predicate.
func pae(mediaType string, payload []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(mediaType), mediaType, len(payload)), payload...)
}

func sign(mediaType string, value any, key ed25519.PrivateKey, enrolled credential, limit int, current func() error) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) ||
		!bytes.Equal(key.Public().(ed25519.PublicKey), enrolled.key) {
		return nil, errors.New("private key does not match the applicable enrolled authority")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if err := current(); err != nil {
		return nil, err
	}
	sealed, err := json.Marshal(envelope{mediaType, base64.StdEncoding.EncodeToString(payload), []signature{{
		KeyID: enrolled.id, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae(mediaType, payload))),
	}}})
	if err != nil || len(sealed) > limit {
		return nil, errors.New("qualification envelope exceeds its byte limit")
	}
	if err := current(); err != nil {
		return nil, err
	}
	return sealed, nil
}

func openEnvelope(raw []byte, mediaType string, limit int) (envelope, []byte, error) {
	if len(raw) == 0 || len(raw) > limit {
		return envelope{}, nil, errors.New("qualification envelope is missing or oversized")
	}
	e, err := Decode[envelope](raw)
	if err != nil || e.PayloadType != mediaType || len(e.Signatures) != 1 {
		return envelope{}, nil, errors.New("unexpected qualification envelope type or signature count")
	}
	payload, err := canonicalBase64(e.Payload)
	if err != nil {
		return envelope{}, nil, err
	}
	return e, payload, nil
}

func authenticate(e envelope, payload []byte, enrolled credential) error {
	s := e.Signatures[0]
	sig, err := canonicalBase64(s.Sig)
	if err != nil || len(enrolled.key) != ed25519.PublicKeySize || s.KeyID != enrolled.id ||
		!ed25519.Verify(enrolled.key, pae(e.PayloadType, payload), sig) {
		return errors.New("qualification signature does not match the applicable enrolled authority")
	}
	return nil
}
