package tetragon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

var errConverging = errors.New("Kubernetes and Tetragon have not converged")

// Observation mutates only the enrolled namespace's fixed CRD. The local sensor is read-only.
type Observation struct {
	enrollment    Enrollment
	checkIdentity func(context.Context) error
	getPolicy     func(context.Context) (*policy, error)
	readSensor    func(context.Context, *policy) error
	request       func(context.Context, string, string, any, any, func() error) (int, error)
	withdrawal    bool
}

func NewObservation(e Enrollment) (*Observation, error) {
	return newObservation(e, false, nil)
}

// NewWorkerObservation requires the broker's authenticated same-connection sensor reader.
func NewWorkerObservation(e Enrollment, read WorkerPolicyReader) (*Observation, error) {
	if e.Worker == nil {
		return nil, errors.New("worker observation requires worker enrollment")
	}
	return newObservation(e, false, read)
}

// NewObservationForWithdrawal inspects the exact original sensor and policy
// even after the workload or admission guards have drifted. It cannot create.
func NewObservationForWithdrawal(e Enrollment, read WorkerPolicyReader) (*Observation, error) {
	if e.Worker == nil {
		return nil, errScopeGuards
	}
	return newObservation(e, true, read)
}

func newObservation(e Enrollment, withdrawal bool, read WorkerPolicyReader) (*Observation, error) {
	if e.Worker != nil {
		if read == nil {
			return nil, errors.New("worker observation requires an authenticated sensor reader")
		}
		profile := *e.Worker
		profile.APICA = bytes.Clone(profile.APICA)
		profile.WorkloadImageAlias = cloneImageAlias(profile.WorkloadImageAlias)
		profile.SensorImageAlias = cloneImageAlias(profile.SensorImageAlias)
		e.Worker = &profile
		if e.WorkerGuards != nil {
			guards := *e.WorkerGuards
			guards.PublicKey, guards.Signature = bytes.Clone(guards.PublicKey), bytes.Clone(guards.Signature)
			e.WorkerGuards = &guards
		}
		if e.WorkerSensor != nil {
			sensor := *e.WorkerSensor
			e.WorkerSensor = &sensor
		}
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	g, err := newGuest(e)
	if err != nil {
		return nil, err
	}
	g.withdrawal = withdrawal
	readSensor := g.readSensor
	if e.Worker != nil {
		readSensor = func(ctx context.Context, p *policy) error {
			policies, err := read(ctx)
			if err != nil {
				return err
			}
			return verifyPolicyState(policies, e.PolicyName(), e.policyNamespace(), p)
		}
	}
	return &Observation{enrollment: e, checkIdentity: g.checkIdentity, getPolicy: g.getPolicy, readSensor: readSensor, request: g.request, withdrawal: withdrawal}, nil
}

func (o *Observation) SnapshotDigest() domain.Digest {
	return o.enrollment.SnapshotDigest()
}

func (o *Observation) owned(p *policy) bool {
	want := manifest(o.enrollment)
	return p != nil && p.APIVersion == apiVersion && p.Kind == kind && p.Metadata.Name == want.Metadata.Name && p.Metadata.Namespace == want.Metadata.Namespace &&
		uuid.MatchString(p.Metadata.UID) && p.Metadata.Generation == 1 && p.Metadata.ResourceVersion != "" &&
		p.Metadata.DeletionTimestamp == nil && p.Metadata.Annotations[ownerAnnotation] == o.enrollment.Owner && reflect.DeepEqual(p.Spec, want.Spec)
}

// Inspect returns the CRD UID only when its resource version brackets a matching enabled
// sensor on the enrolled node. An empty UID is reserved for corroborated absence.
func (o *Observation) Inspect(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		p, err := o.inspect(ctx)
		if !errors.Is(err, errConverging) {
			if err != nil || p == nil {
				return "", err
			}
			return p.Metadata.UID, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: %w", errConverging, ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (o *Observation) inspect(ctx context.Context) (*policy, error) {
	if err := o.checkIdentity(ctx); err != nil {
		return nil, err
	}
	first, err := o.getPolicy(ctx)
	if err != nil {
		return nil, err
	}
	if first != nil && !o.owned(first) {
		return nil, errors.New("unexpected observation owner, generation or spec")
	}
	if err := o.readSensor(ctx, first); err != nil {
		return nil, err
	}
	next, err := o.getPolicy(ctx)
	if err != nil {
		return nil, err
	}
	if (first == nil) != (next == nil) || (next != nil && (!o.owned(next) || first.Metadata.UID != next.Metadata.UID || first.Metadata.ResourceVersion != next.Metadata.ResourceVersion)) {
		return nil, errors.New("observation changed during backend read")
	}
	if err := o.checkIdentity(ctx); err != nil {
		return nil, err
	}
	return next, nil
}

// Create returns the UID from the API create response, independently of sensor readiness.
func (o *Observation) Create(ctx context.Context, permit func() error) (string, error) {
	if o.withdrawal {
		return "", errors.New("independent withdrawal cannot create an observation")
	}
	uid, err := o.Inspect(ctx)
	if err != nil {
		return "", err
	}
	if uid != "" {
		return "", errors.New("observation already exists")
	}
	var created policy
	status, err := o.request(ctx, "POST", o.enrollment.policyCollection(), manifest(o.enrollment), &created, permit)
	if err != nil {
		return "", err
	}
	if status != 201 || !o.owned(&created) {
		return "", errors.New("observation create did not confirm the requested resource")
	}
	return created.Metadata.UID, nil
}

// Remove deletes only the UID recorded by a successful Create. The API enforces the
// preconditions even if another writer replaces the object after the independent read.
func (o *Observation) Remove(ctx context.Context, expectedUID string, permit func() error) error {
	if !uuid.MatchString(expectedUID) {
		return errors.New("missing or invalid observation UID")
	}
	p, err := o.inspect(ctx)
	if err != nil {
		return err
	}
	if p == nil || p.Metadata.UID != expectedUID {
		return errors.New("observation UID differs from the creation receipt")
	}
	body := map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{"uid": expectedUID, "resourceVersion": p.Metadata.ResourceVersion}}
	status, err := o.request(ctx, "DELETE", o.enrollment.policyCollection()+"/"+o.enrollment.PolicyName(), body, nil, permit)
	if err != nil {
		return err
	}
	if status != 200 && status != 202 {
		return errors.New("observation delete not acknowledged")
	}
	return nil
}
