package signatures

import (
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
)

const (
	channelPayloadType = "application/vnd.vetomesh.release-channel.v1alpha1+json"
	ChannelRelease     = "release"
	ChannelWithdrawal  = "withdrawn"
	maxChannelLifetime = 7 * 24 * time.Hour
)

type ChannelClaims struct {
	Version         string `json:"version"`
	ChannelID       string `json:"channelId"`
	ScenarioID      string `json:"scenarioId"`
	Repository      string `json:"repository"`
	Digest          string `json:"digest"`
	ReleasePolicyID string `json:"releasePolicyId"`
	Sequence        string `json:"sequence"`
	PublishedAt     string `json:"publishedAt"`
	ExpiresAt       string `json:"expiresAt"`
	Identity        string `json:"identity"`
	Issuer          string `json:"issuer"`
	State           string `json:"state"`
}

type channelPin struct {
	ChannelID       string `json:"channelId"`
	ScenarioID      string `json:"scenarioId"`
	Repository      string `json:"repository"`
	ReleasePolicyID string `json:"releasePolicyId"`
	NotBefore       string `json:"notBefore"`
	NotAfter        string `json:"notAfter"`
	Signer          struct {
		Identity  string `json:"identity"`
		Issuer    string `json:"issuer"`
		PublicKey string `json:"publicKey"`
	} `json:"signer"`
}

type channelPolicyFile struct {
	Version  string       `json:"version"`
	Channels []channelPin `json:"channels"`
}

type pinnedChannel struct {
	channelPin
	signer              pinnedSigner
	notBefore, notAfter time.Time
}

// ChannelPolicy contains administrator-pinned scopes and publisher credentials.
type ChannelPolicy struct {
	channels map[string]pinnedChannel
}

func ParseChannelPolicy(raw []byte) (*ChannelPolicy, error) {
	p, err := decode[channelPolicyFile](raw, "/channelPolicy")
	if err != nil {
		return nil, err
	}
	if p.Version != "v1alpha1" || len(p.Channels) == 0 || len(p.Channels) > 256 {
		return nil, reject(domain.CodeInvalidArgument, "/channelPolicy", "expected v1alpha1 and 1 to 256 channel pins")
	}
	out := &ChannelPolicy{channels: make(map[string]pinnedChannel, len(p.Channels))}
	for _, scope := range p.Channels {
		if !validChannelIDs(scope.ChannelID, scope.ScenarioID, scope.ReleasePolicyID, scope.Signer.Identity) {
			return nil, reject(domain.CodeInvalidArgument, "/channelPolicy/channels", "invalid channel scope or signer identity")
		}
		if _, ok := out.channels[scope.ChannelID]; ok {
			return nil, reject(domain.CodeInvalidArgument, "/channelPolicy/channels", "duplicate channel ID")
		}
		if _, err := location.Parse(scope.Repository); err != nil {
			return nil, err
		}
		first, err := timestamp(scope.NotBefore, "/channelPolicy/channels/notBefore")
		if err != nil {
			return nil, err
		}
		last, err := timestamp(scope.NotAfter, "/channelPolicy/channels/notAfter")
		if err != nil {
			return nil, err
		}
		if !first.Before(last) {
			return nil, reject(domain.CodeInvalidArgument, "/channelPolicy/channels/notAfter", "pin expiration must follow its start")
		}
		signer, err := pin(credential{PolicyRef: scope.ReleasePolicyID, Identity: scope.Signer.Identity, Issuer: scope.Signer.Issuer, PublicKey: scope.Signer.PublicKey}, "/channelPolicy/channels/signer")
		if err != nil {
			return nil, err
		}
		out.channels[scope.ChannelID] = pinnedChannel{channelPin: scope, signer: signer, notBefore: first, notAfter: last}
	}
	return out, nil
}

type VerifiedChannel struct {
	ChannelClaims
	Published, Expires time.Time
}

// Verify authenticates the exact DSSE payload under the externally configured
// channel pin. A consumer must independently confirm its expected scope and
// persistent high-water mark before using the claims.
func (p *ChannelPolicy) Verify(raw []byte, now time.Time) (VerifiedChannel, error) {
	var empty VerifiedChannel
	e, err := decode[envelope](raw, "/channel")
	if err != nil {
		return empty, err
	}
	if e.PayloadType != channelPayloadType || len(e.Signatures) != 1 {
		return empty, reject(domain.CodeInvalidArgument, "/channel", "expected one signature for the v1alpha1 channel payload type")
	}
	payload, err := decodeBase64(e.Payload, "/channel/payload")
	if err != nil {
		return empty, err
	}
	claims, err := decode[ChannelClaims](payload, "/channel/payload")
	if err != nil {
		return empty, err
	}
	anchor, ok := p.channels[claims.ChannelID]
	if !ok || claims.ScenarioID != anchor.ScenarioID || claims.Repository != anchor.Repository || claims.ReleasePolicyID != anchor.ReleasePolicyID {
		return empty, reject(domain.CodePermissionDenied, "/channel/payload", "channel scope differs from the external pin")
	}
	sig := e.Signatures[0]
	if err := anchor.signer.verify(dssePAE(channelPayloadType, payload), sig.KeyID, sig.Signature, "/channel/signature"); err != nil {
		return empty, err
	}
	if err := anchor.signer.checkIdentity(claims.Identity, claims.Issuer, "/channel/payload"); err != nil {
		return empty, err
	}
	if claims.Version != "v1alpha1" {
		return empty, reject(domain.CodeUnsupportedVersion, "/channel/payload/version", "unsupported channel version")
	}
	seq, err := strconv.ParseUint(claims.Sequence, 10, 64)
	if err != nil || seq == 0 || claims.Sequence != strconv.FormatUint(seq, 10) {
		return empty, reject(domain.CodeInvalidArgument, "/channel/payload/sequence", "expected a positive canonical uint64")
	}
	if !validChannelRelease(claims.State, claims.Digest) {
		return empty, reject(domain.CodeInvalidArgument, "/channel/payload/digest", "a release requires an immutable SHA-256 digest and a withdrawal requires an empty digest")
	}
	published, err := timestamp(claims.PublishedAt, "/channel/payload/publishedAt")
	if err != nil {
		return empty, err
	}
	expires, err := timestamp(claims.ExpiresAt, "/channel/payload/expiresAt")
	if err != nil {
		return empty, err
	}
	if !published.Before(expires) || expires.Sub(published) > maxChannelLifetime ||
		published.Before(anchor.notBefore) || expires.After(anchor.notAfter) {
		return empty, reject(domain.CodeInvalidArgument, "/channel/payload/expiresAt", "channel validity must fit within the signer pin and seven days")
	}
	if now.IsZero() || now.Before(published) {
		return empty, reject(domain.CodePreconditionFailed, "/channel/payload/publishedAt", "channel publication time has not arrived")
	}
	if !now.Before(expires) {
		return empty, reject(domain.CodeExpired, "/channel/payload/expiresAt", "channel envelope expired")
	}
	return VerifiedChannel{ChannelClaims: claims, Published: published, Expires: expires}, nil
}

func validChannelRelease(state, value string) bool {
	return state == ChannelRelease && sha256Pattern.MatchString(value) || state == ChannelWithdrawal && value == ""
}

func validChannelIDs(values ...string) bool {
	for _, value := range values {
		if scenario.ValidateDefinition("Identifier", value) != nil {
			return false
		}
	}
	return true
}
