package ledger

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

func snapshotDigest(snapshot model.Snapshot) (string, error) {
	body, err := json.Marshal(snapshot)
	if err != nil {
		return "", err
	}
	return digest(body), nil
}

// Import accepts one snapshot from the pinned source. A replay cannot advance
// freshness or replace the contents of an earlier revision.
func (s *Store) Import(raw []byte, now time.Time) error {
	return s.ImportWithImage(raw, nil, now)
}

// ImportWithImage combines approved metadata in one commit. Validate both
// cuts so the image cannot fill a dangling runtime reference or change usage.
func (s *Store) ImportWithImage(raw []byte, image []model.Software, now time.Time) error {
	if s.key != nil {
		return ErrSignature
	}
	return s.importSnapshot(raw, image, nil, now)
}

func (s *Store) importSnapshot(raw []byte, image []model.Software, signed *signedReport, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(raw) > MaxImportBytes {
		return errors.New("console snapshot too large")
	}
	d, err := s.read()
	if err != nil {
		return err
	}
	before := len(d.Snapshots)
	if err = d.accept(raw, image, now); err != nil {
		if signed != nil {
			return errors.Join(ErrRejected, err)
		}
		return err
	}
	if len(d.Snapshots) == before {
		return nil
	}
	if signed != nil {
		d.Signed = append(d.Signed, *signed)
	}
	return s.write(d)
}

func decodeSnapshot(raw []byte) (model.Snapshot, error) {
	var report struct {
		model.Snapshot
		AsOf      string `json:"asOf"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := strict(raw, &report); err != nil {
		return model.Snapshot{}, err
	}
	var err error
	report.Snapshot.AsOf, report.Snapshot.ExpiresAt, err = inventory.ParseWindow(report.AsOf, report.ExpiresAt)
	return report.Snapshot, err
}

// Prepare returns the bytes for an external producer to sign. It validates one
// snapshot without checking its history or authenticating the source.
func Prepare(raw []byte, image []model.Software, tenant, source string, now time.Time) ([]byte, error) {
	if err := checkIdentity(tenant, source); err != nil {
		return nil, err
	}
	if len(raw) > MaxImportBytes {
		return nil, errors.New("console snapshot too large")
	}
	// Reject unpaired surrogate escapes before decoding can replace an identity.
	if !jsontext.Value(raw).IsValid() {
		return nil, errors.New("invalid snapshot JSON")
	}
	_, body, err := prepareSnapshot(raw, image, tenant, source, now)
	if len(body) > MaxImportBytes {
		return nil, errors.New("prepared snapshot exceeds the import limit")
	}
	return body, err
}

func prepareSnapshot(raw []byte, image []model.Software, tenant, source string, now time.Time) (model.Snapshot, []byte, error) {
	snapshot, err := decodeSnapshot(raw)
	if err != nil {
		return model.Snapshot{}, nil, err
	}
	if snapshot.TenantID != tenant || snapshot.SourceID != source || now.Before(snapshot.AsOf) {
		return model.Snapshot{}, nil, errors.New("snapshot outside source or time boundary")
	}
	if err := inventory.Validate(snapshot); err != nil {
		return model.Snapshot{}, nil, err
	}
	if len(image) > 0 {
		for _, component := range image {
			if component.Kind != "IMAGE" {
				return model.Snapshot{}, nil, errors.New("expected image metadata")
			}
		}
		snapshot.Software = append(snapshot.Software, image...)
		if err := inventory.Validate(snapshot); err != nil {
			return model.Snapshot{}, nil, err
		}
	}
	body, err := json.Marshal(snapshot)
	return snapshot, body, err
}

func (d *document) accept(raw []byte, image []model.Software, now time.Time) error {
	snapshot, body, err := prepareSnapshot(raw, image, d.Tenant, d.Source, now)
	if err != nil {
		return err
	}
	// Without a join the original bytes already passed the import limit.
	if len(image) > 0 && len(body) > MaxImportBytes {
		return errors.New("combined inventory exceeds the import limit")
	}
	sum := digest(body)
	for i, old := range d.Snapshots {
		if old.SnapshotID == snapshot.SnapshotID {
			previous, err := snapshotDigest(old)
			if err != nil || sum != previous || d.Format == signedFormat && !bytes.Equal(raw, d.Signed[i].Body) {
				return errors.New("snapshot ID already bound")
			}
			return nil
		}
	}
	if n := len(d.Snapshots); n != 0 && !follows(d.Snapshots[n-1], snapshot) {
		return errors.New("snapshot revision or time went backwards")
	}
	d.Snapshots = append(d.Snapshots, snapshot)
	_, err = events(d.Snapshots)
	return err
}

func (s *Store) State(snapshotID string, now time.Time) (model.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read()
	if err != nil {
		return model.State{}, err
	}
	state, err := d.state(snapshotID, now)
	if err != nil {
		return model.State{}, err
	}
	state.SourceKeyID = s.SourceKeyID()
	return state, nil
}

func (d document) state(id string, now time.Time) (model.State, error) {
	alerts, err := events(d.Snapshots)
	if err != nil {
		return model.State{}, err
	}
	out := model.State{Freshness: "EMPTY", Proposals: d.Proposals, Alerts: alerts}
	out.Membership = model.Intervals(d.Snapshots)
	current, selected := -1, -1
	for i, x := range d.Snapshots {
		sum, err := snapshotDigest(x)
		if err != nil {
			return model.State{}, err
		}
		out.History = append(out.History, model.Summary{
			SnapshotID: x.SnapshotID, Revision: x.Revision, AsOf: x.AsOf, ExpiresAt: x.ExpiresAt,
			Completeness: x.Completeness, Gaps: x.Gaps, SnapshotDigest: sum,
		})
		if x.Completeness == "COMPLETE" {
			current = i
		}
		if x.SnapshotID == id {
			selected = i
		}
	}
	if id == "" {
		selected = current
	} else if selected == -1 {
		return model.State{}, errors.New("unknown snapshot ID")
	}
	if selected == -1 {
		if len(d.Snapshots) > 0 {
			out.Freshness = "PARTIAL"
		}
		return out, nil
	}
	x := &d.Snapshots[selected]
	out.Snapshot = x
	out.RecoveryGap = recoveryGap(d.Snapshots[:selected+1])
	// Older assignments keep the effect of their own desired version.
	// A later catalog entry cannot supply a missing historical version.
	out.PolicyVersions = make(map[string]map[string]model.Policy)
	for _, report := range d.Snapshots[:selected+1] {
		if report.Completeness != "COMPLETE" {
			continue
		}
		for _, policy := range report.Policies {
			if out.PolicyVersions[policy.ID] == nil {
				out.PolicyVersions[policy.ID] = make(map[string]model.Policy)
			}
			out.PolicyVersions[policy.ID][policy.Version] = policy
		}
	}
	out.SnapshotDigest = out.History[selected].SnapshotDigest
	out.Freshness = freshness(x, now, selected == current, current < len(d.Snapshots)-1)
	return out, nil
}

func freshness(x *model.Snapshot, now time.Time, current, partial bool) string {
	switch {
	case x.Completeness == "PARTIAL":
		return "PARTIAL"
	case !current:
		return "HISTORICAL"
	case partial:
		return "PARTIAL"
	case now.Before(x.AsOf) || !now.Before(x.ExpiresAt):
		return "STALE"
	default:
		return "FRESH"
	}
}

// Keep diagnostics visible. A contradictory epoch requires a higher one to
// resolve it. A missing or older report cannot erase a previous revocation.
type recoveryIndex struct {
	highest                  uint64
	known, conflict, invalid bool
	revoked                  []string
}

func (r *recoveryIndex) observe(x model.Recovery) bool {
	if r.invalid || x.Epoch == "" {
		return r.invalid || r.known
	}
	epoch, err := strconv.ParseUint(x.Epoch, 10, 64)
	if err != nil {
		r.invalid = true
		return true
	}
	if epoch < r.highest {
		return true
	}
	digests := slices.Sorted(slices.Values(x.RevokedDigests))
	if !r.known || epoch > r.highest {
		r.known, r.highest, r.revoked, r.conflict = true, epoch, digests, false
	} else if !slices.Equal(digests, r.revoked) {
		r.conflict = true
	}
	return r.conflict
}

func recoveryGap(history []model.Snapshot) bool {
	var r recoveryIndex
	var gap bool
	for _, s := range history {
		gap = r.observe(s.Recovery)
	}
	return gap
}

// Save accepts only a server-generated draft for the current snapshot.
// The HTTP caller checks permissions. Check expiry again under the write lock.
func (s *Store) Save(p model.Preview) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read()
	if err != nil {
		return err
	}
	state, err := d.state("", time.Now().UTC())
	if err != nil {
		return err
	}
	if !validDraft(state, p) || !time.Now().Before(state.Snapshot.ExpiresAt) {
		return errors.New("invalid or stale proposal")
	}
	for _, previous := range d.Proposals {
		if previous.Request == p.Request {
			return nil
		}
	}
	d.Proposals = append(d.Proposals, p)
	return s.write(d)
}

func validDraft(state model.State, p model.Preview) bool {
	state.CanProposeHost, state.CanProposeSystem = true, true
	return p.Allowed && !p.ActivationAuthorized && !p.CreatedAt.After(time.Now()) &&
		reflect.DeepEqual(plan.Calculate(state, p.Request, p.CreatedAt), p)
}
