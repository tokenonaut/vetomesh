package replacement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Admission binds the complete input of an independently authenticated
// census to one source observation and a single fleet recording window.
type Admission struct {
	TenantID, DeploymentUID, TransitionUID, ScopeDigest        string
	Phase                                                      Kind
	Generation, ControllerEpoch, RecoveryEpoch                 int64
	SampleDigest, TerminalDigest, OriginalDigest, CensusDigest string
	NotBeforeUS, ExpiresUS                                     int64
}

func NewAdmission(scope Scope, sample, exit Verified, c Census, censusRaw []byte, original string) (Admission, error) {
	pin, err := scope.Digest()
	if err != nil || !c.Matches(scope, sample) || sample.evidence.ScopeDigest != pin {
		return Admission{}, ErrScope
	}
	raw, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, censusRaw) {
		return Admission{}, ErrCensus
	}
	if sample.evidence.Kind == Original && (exit.raw != nil || original != "") || sample.evidence.Kind == Successor &&
		(exit.evidence.Kind != Terminal || exit.evidence.OriginalDigest != original || exit.evidence.ScopeDigest != pin) {
		return Admission{}, ErrScope
	}
	skew := time.Duration(scope.ClockSkewMillis) * time.Millisecond
	notBefore := sample.evidence.AcquiredAt.Add(skew)
	// The operator completes the census before it asks PostgreSQL to record.
	// A database clock behind the operator can therefore report an earlier
	// wall time without reversing that causal order.
	if censusEarliest := c.ObservedAt.Add(-skew); censusEarliest.After(notBefore) {
		notBefore = censusEarliest
	}
	expires := sample.evidence.Result.ExpiresAt.Add(-skew)
	if censusCutoff := c.ExpiresAt.Add(-skew); censusCutoff.Before(expires) {
		expires = censusCutoff
	}
	a := Admission{TenantID: scope.TenantID, DeploymentUID: scope.DeploymentUID, TransitionUID: scope.TransitionID, ScopeDigest: pin,
		Phase: sample.evidence.Kind, Generation: scope.Generation, ControllerEpoch: scope.ControllerEpoch, RecoveryEpoch: scope.RecoveryEpoch,
		SampleDigest: sample.Digest(), CensusDigest: Digest(raw), OriginalDigest: original,
		NotBeforeUS: notBefore.Add(time.Microsecond - time.Nanosecond).UnixMicro(), ExpiresUS: expires.UnixMicro()}
	if exit.raw != nil {
		a.TerminalDigest = exit.Digest()
	}
	if a.NotBeforeUS >= a.ExpiresUS {
		return Admission{}, ErrStale
	}
	return a, nil
}

type Publication struct {
	Admission             Admission
	RecordedUS, DurableUS int64
}

const censusSigningDomain = "vetomesh-replacement-census-publication-v1\x00"

func SealPublication(p Publication, scope Scope, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key.Public().(ed25519.PublicKey), scope.CensusKey) ||
		!p.current() {
		return nil, ErrAuthentication
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedEvidence{raw, ed25519.Sign(key, append([]byte(censusSigningDomain), raw...))})
}

func OpenPublication(raw []byte, scope Scope, expected Admission, recorded time.Time) (Publication, error) {
	var envelope signedEvidence
	var p Publication
	if len(raw) == 0 || len(raw) > MaxFrame || !strict(raw, &envelope) ||
		len(scope.CensusKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(scope.CensusKey, append([]byte(censusSigningDomain), envelope.Payload...), envelope.Signature) ||
		!strict(envelope.Payload, &p) || p.Admission != expected || p.RecordedUS != recorded.UnixMicro() || !p.current() {
		return Publication{}, ErrAuthentication
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, envelope.Payload) {
		return Publication{}, ErrAuthentication
	}
	wire, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, wire) {
		return Publication{}, ErrAuthentication
	}
	return p, nil
}

func (p Publication) current() bool {
	return p.RecordedUS >= p.Admission.NotBeforeUS && p.DurableUS >= p.RecordedUS && p.DurableUS < p.Admission.ExpiresUS
}

// StorageMAC is scoped to the protected writer. Public history verifies the
// independent census signature in addition to the signed measurements.
func StorageMAC(secret []byte, domain string, raw []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("vetomesh-replacement-storage-v1:" + domain + "\x00"))
	h.Write(raw)
	return h.Sum(nil)
}
