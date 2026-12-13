package ledger

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

const (
	MaxLinuxRosterBytes  = 1 << 20
	MaxLinuxReportsBytes = 8 << 20
)

type linuxRoster struct {
	APIVersion   string                  `json:"apiVersion"`
	TenantID     string                  `json:"tenantId"`
	SourceID     string                  `json:"sourceId"`
	SnapshotID   string                  `json:"snapshotId"`
	Revision     int64                   `json:"revision"`
	AsOf         string                  `json:"asOf"`
	ExpiresAt    string                  `json:"expiresAt"`
	Hosts        []linuxPin              `json:"hosts"`
	OfflineHosts []model.Host            `json:"offlineHosts"`
	Systems      []inventory.LinuxSystem `json:"systems"`
}

type linuxPin struct {
	HostID     string `json:"hostId"`
	BootID     string `json:"bootId"`
	SourceID   string `json:"sourceId"`
	SourceKey  string `json:"sourceKey"`
	SnapshotID string `json:"snapshotId"`
	Revision   int64  `json:"revision"`
	BodyDigest string `json:"bodyDigest"`
}

type linuxReport struct {
	HostID    string `json:"hostId"`
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

// AssembleLinux verifies individual host reports against an independently trusted
// roster and returns a single unsigned cut for review before fleet signing.
func AssembleLinux(manifest, bundle []byte, tenant, source string, now time.Time) ([]byte, error) {
	var roster linuxRoster
	if len(manifest) > MaxLinuxRosterBytes || checkIdentity(tenant, source) != nil ||
		!jsontext.Value(manifest).IsValid() || strict(manifest, &roster) != nil ||
		roster.APIVersion != "vetomesh.console.linux-roster.v1" || roster.TenantID != tenant || roster.SourceID != source ||
		roster.Hosts == nil || roster.OfflineHosts == nil || roster.Systems == nil {
		return nil, errors.New("invalid Linux roster or fleet identity")
	}
	start, end, err := inventory.ParseWindow(roster.AsOf, roster.ExpiresAt)
	if err != nil || now.Before(start) || !now.Before(end) {
		return nil, errors.New("invalid or inactive Linux roster window")
	}
	cut := model.Snapshot{
		APIVersion: "v1alpha1", TenantID: tenant, SourceID: source, SnapshotID: roster.SnapshotID,
		Revision: roster.Revision, AsOf: start, ExpiresAt: end, Completeness: "COMPLETE",
	}
	reports, err := linuxReports(bundle, len(roster.Hosts))
	if err != nil {
		return nil, err
	}
	keys := make(map[string]bool)
	leaves := make([]model.Snapshot, 0, len(roster.Hosts))
	for _, pin := range roster.Hosts {
		report, ok := reports[pin.HostID]
		if !ok {
			return nil, errors.New("missing Linux host report or duplicate roster entry")
		}
		delete(reports, pin.HostID)
		key, err := hex.DecodeString(pin.SourceKey)
		if err != nil || !signatures.ValidEd25519Key(key) || keys[string(key)] || checkIdentity(tenant, pin.SourceID) != nil {
			return nil, errors.New("invalid or duplicate Linux source or key")
		}
		keys[string(key)] = true
		leaf, err := pin.verify(report, key, tenant, now)
		if err != nil {
			return nil, err
		}
		leaves = append(leaves, leaf)
	}
	// JoinLinux validates each leaf in isolation before merging its inventory.
	fleet, err := inventory.JoinLinux(cut, roster.OfflineHosts, roster.Systems, leaves)
	if err != nil {
		return nil, errors.New("invalid Linux fleet inventory or membership")
	}
	raw, err := json.Marshal(fleet)
	if err != nil || len(raw) > MaxImportBytes {
		return nil, errors.New("cannot encode Linux fleet within the import limit")
	}
	return raw, nil
}

func linuxReports(bundle []byte, count int) (map[string]linuxReport, error) {
	var batch struct {
		APIVersion string        `json:"apiVersion"`
		Reports    []linuxReport `json:"reports"`
	}
	if len(bundle) > MaxLinuxReportsBytes || !jsontext.Value(bundle).IsValid() || strict(bundle, &batch) != nil ||
		batch.APIVersion != "vetomesh.console.linux-reports.v1" || batch.Reports == nil || len(batch.Reports) != count {
		return nil, errors.New("invalid or incomplete Linux report bundle")
	}
	reports := make(map[string]linuxReport, len(batch.Reports))
	for _, report := range batch.Reports {
		if _, ok := reports[report.HostID]; ok {
			return nil, errors.New("duplicate Linux host report")
		}
		reports[report.HostID] = report
	}
	return reports, nil
}

func (pin linuxPin) verify(report linuxReport, key ed25519.PublicKey, tenant string, now time.Time) (model.Snapshot, error) {
	// Strict checks padding bits but tolerates line breaks, so check the length too.
	body, err := base64.StdEncoding.Strict().DecodeString(report.Body)
	if err != nil || len(body) > MaxImportBytes || base64.StdEncoding.EncodedLen(len(body)) != len(report.Body) || digest(body) != pin.BodyDigest {
		return model.Snapshot{}, errors.New("invalid Linux report body or digest")
	}
	sig, err := hex.DecodeString(report.Signature)
	if err != nil || !(signedReport{Body: body, Signature: sig}).valid(key) {
		return model.Snapshot{}, ErrSignature
	}
	if !jsontext.Value(body).IsValid() {
		return model.Snapshot{}, errors.New("invalid Linux report JSON")
	}
	leaf, err := decodeSnapshot(body)
	if err != nil || leaf.TenantID != tenant || leaf.SourceID != pin.SourceID || leaf.SnapshotID != pin.SnapshotID ||
		leaf.Revision != pin.Revision || len(leaf.Hosts) != 1 || leaf.Hosts[0].ID != pin.HostID ||
		leaf.Hosts[0].BootID != pin.BootID || !now.Before(leaf.ExpiresAt) {
		return model.Snapshot{}, errors.New("invalid, expired or unapproved Linux report")
	}
	return leaf, nil
}
