package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"k8s.io/apimachinery/pkg/types"
)

func publishObserveAudit(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("publish-observe-audit", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected OBSERVE fleet enrollment")
	decision := flags.String("decision-id", "", "independently authorized Audit decision UUID")
	statusPath := flags.String("status-token", "", "separate named Deployment status writer token file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = io.WriteString(out, "usage: vetomesh-operator publish-observe-audit --config FILE --decision-id UUID --status-token FILE\n")
			return err
		}
		return errors.New("invalid Audit status arguments")
	}
	if flags.NArg() != 0 || *path == "" || *decision == "" || *statusPath == "" {
		return errors.New("Audit status requires an enrollment, decision and separate status credential")
	}
	raw, err := observation.ReadAgentPresenceInput(*path)
	var e observeEnrollment
	if err != nil || readJSON(bytes.NewReader(raw), &e) != nil || e.Version != "v1alpha1" || e.TrustRevision == 0 ||
		*statusPath == e.DeploymentTokenPath || *statusPath == e.PodTokenPath || *statusPath == e.NodeTokenPath {
		return errors.New("invalid Audit status enrollment or credential scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cohort, err := e.readCohort()
	if err != nil {
		return err
	}
	bundle, err := e.verifyRelease()
	if err != nil {
		return err
	}
	profile, _, err := observeCombination(bundle, cohort.CompatibilityID)
	if err != nil {
		return err
	}
	if err := checkAuditCohort(e, cohort, profile); err != nil {
		return err
	}
	ca, err := e.KubeCA.read()
	if err != nil {
		return err
	}
	reader, err := operator.NewKubernetesIntentWithCA(e.KubeOrigin, e.Namespace, e.DeploymentName, e.DeploymentTokenPath, ca)
	if err != nil {
		return err
	}
	writer, err := operator.NewKubernetesIntentWithCA(e.KubeOrigin, e.Namespace, e.DeploymentName, *statusPath, ca)
	if err != nil {
		return err
	}
	readCredentials := func() ([][]byte, error) {
		pods, nodes, deployment, err := e.readTokens()
		status, statusErr := operator.ReadKubernetesCredential(*statusPath, 16<<10)
		if err != nil || statusErr != nil {
			return nil, errors.New("Audit status credentials unavailable")
		}
		for _, reader := range [][]byte{deployment, pods, nodes} {
			if bytes.Equal(bytes.TrimSpace(status), bytes.TrimSpace(reader)) {
				return nil, errors.New("Audit status writer must have a separate credential")
			}
		}
		return [][]byte{deployment, pods, nodes, status}, nil
	}
	credentials, err := readCredentials()
	if err != nil {
		return err
	}
	db, err := openAuthorityDB()
	if err != nil {
		return err
	}
	defer db.Close()
	store := bindingauthority.NewStore(db)
	scope := bindingauthority.Scope{TenantID: e.TenantID, ClusterUID: types.UID(e.ClusterUID), DeploymentUID: types.UID(e.DeploymentUID)}
	approved, err := store.CurrentAudit(ctx, scope, *decision)
	if err != nil {
		return err
	}
	if approved.Name != e.DeploymentName || approved.Namespace != e.Namespace || approved.Generation != e.Generation ||
		approved.IntentDigest != e.IntentDigest || approved.ReleaseDigest != e.Release.Digest || approved.CohortDigest != e.Cohort.Digest ||
		approved.EnrollmentDigest != observeDigest(raw) || approved.ControllerEpoch != e.ControllerEpoch || approved.RecoveryEpoch != e.RecoveryEpoch {
		return errors.New("Audit grant differs from exact OBSERVE enrollment")
	}
	start := time.Now()
	grantDeadline := start.Add(approved.ExpiresAt.Sub(start.Round(0)))
	checkCurrent := func() error {
		if !observation.AgentPresenceInputCurrent(*path, raw) {
			return errors.New("Audit status enrollment changed")
		}
		for _, pin := range []observePin{e.Cohort, e.TrustPolicy, e.Publisher, e.Attestation, e.KubeCA} {
			if _, err := pin.read(); err != nil {
				return err
			}
		}
		current, err := readCredentials()
		if err != nil {
			return err
		}
		for i, original := range credentials {
			if !bytes.Equal(original, current[i]) {
				return errors.New("Audit status credentials changed")
			}
		}
		latest, err := store.CurrentAudit(ctx, scope, *decision)
		if err != nil {
			return err
		}
		now := time.Now()
		if latest != approved || ctx.Err() != nil || !now.Before(grantDeadline) || !now.Before(approved.ExpiresAt) ||
			!now.Before(cohort.ValidUntil) || !now.Before(bundle.ValidUntil()) || !now.Before(bundle.ElapsedDeadline()) {
			return errors.New("Audit authority or source validity changed")
		}
		return nil
	}
	d, hasStatus, err := reader.ReadAuditTarget(ctx)
	if err != nil {
		return err
	}
	if _, err := e.confirmDeploymentIntent(d, bundle); err != nil || d.Spec.OwnerMode != approved.OwnerMode {
		return errors.New("Audit target differs from authorized Deployment intent")
	}
	report := func(state string, row *api.MitigationDeployment) error {
		return json.NewEncoder(out).Encode(struct {
			State                string    `json:"state"`
			UID                  types.UID `json:"uid"`
			Generation           int64     `json:"generation"`
			ResourceVersion      string    `json:"resourceVersion"`
			AuthorityConsistency string    `json:"authorityConsistency"`
			ActivationAuthorized bool      `json:"activationAuthorized"`
		}{state, row.UID, row.Generation, row.ResourceVersion, "PRE_WRITE_RECHECK", false})
	}
	if _, err := e.confirmDeployment(d, bundle); err == nil {
		if err := checkCurrent(); err != nil {
			return err
		}
		return report("ALREADY_AUDIT", d)
	}
	if d.ResourceVersion != approved.ResourceVersion || d.Status.Phase != nil || d.Status.ObservedGeneration != 0 {
		return errors.New("Audit status predecessor changed")
	}
	if err := checkCurrent(); err != nil {
		return err
	}
	writeErr := writer.PatchInitialAudit(ctx, d, hasStatus)
	current, _, err := reader.ReadAuditTarget(ctx)
	if err != nil {
		return errors.Join(errors.New("Audit status outcome is not confirmed"), writeErr, err)
	}
	if _, err := e.confirmDeployment(current, bundle); err != nil || current.Spec.OwnerMode != approved.OwnerMode {
		return errors.Join(errors.New("Audit status outcome is not confirmed"), writeErr)
	}
	if err := checkCurrent(); err != nil {
		return err
	}
	state := "AUDIT_RECORDED"
	if writeErr != nil {
		state = "ALREADY_AUDIT"
	}
	return report(state, current)
}

func checkAuditCohort(e observeEnrollment, cohort observeCohort, profile fleet.Combination) error {
	if _, err := indexObserveTargets(e.ClusterUID, cohort.Targets); err != nil {
		return err
	}
	snapshot := inventory.SnapshotInput{SourceDigest: e.Cohort.Digest, IntentRevision: e.IntentDigest, Complete: true,
		Window: fleetWindow(cohort.ObservedAt, cohort.ValidUntil)}
	assignments := make([]fleet.Assignment, 0, len(cohort.Targets))
	for _, target := range cohort.Targets {
		key := inventory.WorkloadKey(e.ClusterUID, target.NodeUID, target.BootID, target.PodUID, target.ContainerID)
		snapshot.Targets = append(snapshot.Targets, inventory.Target{Key: key})
		assignments = append(assignments, fleet.Assignment{Target: key, Combination: profile})
	}
	digest, err := fleet.TargetDigest(snapshot, assignments)
	if err != nil || digest != e.TargetDigest {
		return errors.New("Audit cohort differs from the enrolled target digest")
	}
	return nil
}
