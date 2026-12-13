package ledger

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
)

const MaxPackagePlanBytes = 64 << 10

type packagePlan struct {
	APIVersion     string `json:"apiVersion"`
	TenantID       string `json:"tenantId"`
	SourceID       string `json:"sourceId"`
	SnapshotID     string `json:"snapshotId"`
	Revision       int64  `json:"revision"`
	SnapshotDigest string `json:"snapshotDigest"`
	ListDigest     string `json:"listDigest"`
	HostID         string `json:"hostId"`
	BootID         string `json:"bootId"`
	Root           string `json:"root"`
	Distribution   string `json:"distribution"`
	Ecosystem      string `json:"ecosystem"`
	Count          *int   `json:"count"`
}

// PreparePackages binds a package list to one approved snapshot before signing.
// The producer must obtain the plan independently. Digests do not authenticate it.
func PreparePackages(raw, plan, list []byte, tenant, source string, now time.Time) ([]byte, error) {
	var p packagePlan
	if len(raw) > MaxImportBytes || len(plan) > MaxPackagePlanBytes || len(list) > inventory.MaxPackageListBytes {
		return nil, errors.New("package preparation input exceeds size limit")
	}
	if checkIdentity(tenant, source) != nil || !jsontext.Value(plan).IsValid() || strict(plan, &p) != nil ||
		p.APIVersion != "vetomesh.console.packages.v1" || p.TenantID != tenant || p.SourceID != source || p.Count == nil ||
		p.SnapshotDigest != digest(raw) || p.ListDigest != digest(list) {
		return nil, errors.New("invalid package plan or input digest")
	}
	if !jsontext.Value(raw).IsValid() {
		return nil, errors.New("invalid snapshot JSON")
	}
	s, err := decodeSnapshot(raw)
	if err != nil || s.TenantID != tenant || s.SourceID != source || s.SnapshotID != p.SnapshotID ||
		s.Revision != p.Revision || now.Before(s.AsOf) {
		return nil, errors.New("snapshot outside package plan or time boundary")
	}
	cut, err := inventory.AddPackages(s, p.HostID, p.BootID, p.Root, p.Distribution, p.Ecosystem, *p.Count, list)
	if err != nil {
		return nil, errors.New("invalid installed packages or snapshot")
	}
	body, err := json.Marshal(cut)
	if err != nil || len(body) > MaxImportBytes {
		return nil, errors.New("cannot encode package inventory within the import limit")
	}
	return body, nil
}
