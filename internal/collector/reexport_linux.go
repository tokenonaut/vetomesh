package collector

import (
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	kjson "sigs.k8s.io/json"
)

const (
	nativeJSON     = "native-envelope-json-v1"
	nativeProtobuf = "native-envelope-protobuf-v1"
	opaque         = "opaque-v1"
)

type reexportSource struct {
	Stream telemetry.Stream `json:"stream"`
	Format string           `json:"format"`
}

type reexportProfile struct {
	ID              string `json:"id"`
	TenantID        string `json:"tenantID"`
	Mapping         string `json:"mapping"`
	AllowNativeRead bool   `json:"allowNativeRead"`
}

// ReexportPolicy pins a store, source formats, and the tenant allowed for each profile.
type ReexportPolicy struct {
	storeID  string
	formats  map[telemetry.Stream]string
	profiles map[string]reexportProfile
}

func LoadReexportPolicy(path string) (*ReexportPolicy, error) {
	const maxPolicy = 4 << 20
	data, err := ReadAdminFile(path, maxPolicy)
	if err != nil {
		return nil, err
	}
	return parseReexportPolicy(data)
}

// ReadAdminFile reads a bounded regular file from an administrator-controlled directory.
func ReadAdminFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner := st.Sys().(*syscall.Stat_t).Uid
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || (owner != 0 && owner != uint32(os.Geteuid())) || st.Size() > limit {
		return nil, errors.New("unsafe or oversized administrative file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("could not read bounded administrative file")
	}
	return data, nil
}

func parseReexportPolicy(data []byte) (*ReexportPolicy, error) {
	var config struct {
		StoreID  string            `json:"storeID"`
		Sources  []reexportSource  `json:"sources"`
		Profiles []reexportProfile `json:"profiles"`
	}
	problems, err := kjson.UnmarshalStrict(data, &config)
	if err != nil || len(problems) != 0 || !part.MatchString(config.StoreID) ||
		len(config.Sources) == 0 || len(config.Sources) > 4096 || len(config.Profiles) == 0 || len(config.Profiles) > 4096 {
		return nil, errors.New("invalid reexport policy")
	}
	p := &ReexportPolicy{storeID: config.StoreID, formats: make(map[telemetry.Stream]string), profiles: make(map[string]reexportProfile)}
	for _, source := range config.Sources {
		if _, err := streamPath(source.Stream); err != nil {
			return nil, err
		}
		if _, exists := p.formats[source.Stream]; exists ||
			(source.Format != nativeJSON && source.Format != nativeProtobuf && source.Format != opaque) {
			return nil, errors.New("duplicate stream or invalid enrolled format")
		}
		p.formats[source.Stream] = source.Format
	}
	for _, profile := range config.Profiles {
		if _, exists := p.profiles[profile.ID]; exists || !part.MatchString(profile.ID) || !part.MatchString(profile.TenantID) ||
			(profile.Mapping != exporters.ECSProfile && profile.Mapping != exporters.OCSFProfile) {
			return nil, errors.New("duplicate or invalid reexport profile")
		}
		p.profiles[profile.ID] = profile
	}
	return p, nil
}

// ReexportRequest selects one retained event and its administrator-provisioned scope.
type ReexportRequest struct {
	Directory, StoreID, EventID, ProfileID, Format string
	Compact                                        bool
}

// ExportVector restricts the network destination to its enrolled ECS profile and tenant.
func (p *ReexportPolicy) ExportVector(r ReexportRequest, storeID, tenantID, profileID string) ([]byte, error) {
	profile, found := p.profiles[r.ProfileID]
	if !found || r.StoreID != storeID || r.ProfileID != profileID || profile.TenantID != tenantID || profile.Mapping != exporters.ECSProfile {
		return nil, errors.New("Vector destination does not match the enrolled ECS profile")
	}
	return p.Export(r)
}

func (p *ReexportPolicy) Export(r ReexportRequest) ([]byte, error) {
	e, proof, encoding, err := p.read(r)
	if err != nil {
		return nil, err
	}
	return exporters.MapCollectorNormalized(p.profiles[r.ProfileID].Mapping, r.ProfileID, r.Format, encoding, e, proof)
}

func (p *ReexportPolicy) Native(r ReexportRequest, digest string) ([]byte, error) {
	if !p.profiles[r.ProfileID].AllowNativeRead {
		return nil, errors.New("profile does not authorize native byte recovery")
	}
	e, _, encoding, err := p.read(r)
	if err != nil {
		return nil, err
	}
	return exporters.CollectorNative(e, encoding, digest)
}

func (p *ReexportPolicy) read(r ReexportRequest) (telemetry.Envelope, telemetry.CommitProof, string, error) {
	denied := errors.New("record is unavailable or outside the reexport scope")
	profile, found := p.profiles[r.ProfileID]
	if r.StoreID != p.storeID || !found {
		return telemetry.Envelope{}, telemetry.CommitProof{}, "", denied
	}
	read := readCommitted
	if r.Compact {
		read = readCompactCommitted
	}
	e, proof, err := read(r.Directory, p.storeID, r.EventID)
	if err != nil {
		return telemetry.Envelope{}, telemetry.CommitProof{}, "", denied
	}
	stream := e.Source().Stream
	format, enrolled := p.formats[stream]
	if stream.TenantID != profile.TenantID || !enrolled || format != r.Format {
		return telemetry.Envelope{}, telemetry.CommitProof{}, "", denied
	}
	switch format {
	case nativeJSON:
		return e, proof, "json", nil
	case nativeProtobuf:
		return e, proof, "protobuf", nil
	default:
		return telemetry.Envelope{}, telemetry.CommitProof{}, "", errors.New("opaque source format is unsupported for normalized reexport")
	}
}
