package domain

import "bytes"

// Document holds untrusted manifest bytes. Neither parsing nor contract validation
// creates an authorization, a validation attestation, or a verified bundle.
type Document struct {
	json []byte
}

// NewDocumentJSON copies an untrusted JSON document. Call ValidateContract in
// internal/scenario before relying on its structure or static relationships.
func NewDocumentJSON(raw []byte) Document {
	return Document{json: bytes.Clone(raw)}
}

// JSON returns a copy so callers cannot change an existing document.
func (d Document) JSON() []byte { return bytes.Clone(d.json) }

// ContractViolation reports a structural or static semantic failure. Path is an
// RFC 6901 JSON Pointer; the empty string identifies the complete document.
type ContractViolation struct {
	Code    ErrorCode `json:"code"`
	Path    string    `json:"path"`
	Message string    `json:"message"`
}

// ValidationResult deliberately separates contract validity from authorization.
// This result cannot substitute for an externally verified validation attestation.
type ValidationResult struct {
	Valid                bool                `json:"valid"`
	ActivationAuthorized bool                `json:"activationAuthorized"`
	Violations           []ContractViolation `json:"violations"`
}
