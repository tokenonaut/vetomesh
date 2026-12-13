package bindingauthority

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// AuditApproval authorizes only an initial status projection for one exact
// Deployment revision. Its separate decision cannot authorize a Binding.
type AuditApproval struct {
	Scope
	DecisionID       string        `json:"decisionID"`
	Namespace        string        `json:"namespace"`
	Name             string        `json:"name"`
	OwnerMode        api.OwnerMode `json:"ownerMode"`
	ResourceVersion  string        `json:"resourceVersion"`
	Generation       int64         `json:"generation"`
	ControllerEpoch  int64         `json:"controllerEpoch"`
	RecoveryEpoch    int64         `json:"recoveryEpoch"`
	IntentDigest     string        `json:"intentDigest"`
	ReleaseDigest    string        `json:"releaseDigest"`
	CohortDigest     string        `json:"cohortDigest"`
	EnrollmentDigest string        `json:"enrollmentDigest"`
	ExpiresAt        time.Time     `json:"expiresAt"`
}

func (a AuditApproval) valid() bool {
	return a.Scope.valid() && uuid(a.DecisionID) && a.OwnerMode.Validate() == nil && version(a.ResourceVersion) &&
		len(validation.IsDNS1123Label(a.Namespace)) == 0 && len(validation.IsDNS1123Subdomain(a.Name)) == 0 &&
		a.Generation > 0 && a.ControllerEpoch > 0 && a.RecoveryEpoch >= 0 && digest(a.IntentDigest) && digest(a.ReleaseDigest) &&
		digest(a.CohortDigest) && digest(a.EnrollmentDigest) && !a.ExpiresAt.IsZero() && a.ExpiresAt.Nanosecond()%1000 == 0
}

func (s *Store) AuthorizeAudit(ctx context.Context, a AuditApproval) (AuditApproval, error) {
	if !a.valid() {
		return AuditApproval{}, errors.New("invalid Audit approval")
	}
	a.ExpiresAt = a.ExpiresAt.UTC()
	input, err := json.Marshal(a)
	if err != nil {
		return AuditApproval{}, err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return AuditApproval{}, err
	}
	defer tx.Rollback()
	var data []byte
	if err := tx.QueryRowContext(ctx, `SELECT vetomesh_binding.authorize_audit($1,$2,$3,$4,$5::jsonb)`, a.TenantID, a.ClusterUID, a.DeploymentUID, a.DecisionID, string(input)).Scan(&data); err != nil {
		return AuditApproval{}, dbError(ctx, err)
	}
	var recorded AuditApproval
	if json.Unmarshal(data, &recorded) != nil || recorded != a {
		return AuditApproval{}, ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return AuditApproval{}, ErrCommitUncertain
	}
	return recorded, nil
}

func (s *Store) CurrentAudit(ctx context.Context, scope Scope, decision string) (AuditApproval, error) {
	if !scope.valid() || !uuid(decision) {
		return AuditApproval{}, errors.New("invalid Audit approval scope or decision")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return AuditApproval{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT vetomesh_binding.current_audit($1,$2,$3,$4)`, scope.TenantID, scope.ClusterUID, scope.DeploymentUID, decision).Scan(&raw); err != nil {
		return AuditApproval{}, dbError(ctx, err)
	}
	var a AuditApproval
	if json.Unmarshal(raw, &a) != nil || !a.valid() || a.Scope != scope || a.DecisionID != decision {
		return AuditApproval{}, ErrUnavailable
	}
	return a, nil
}
