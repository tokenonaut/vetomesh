package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

type grantCheck func(context.Context, bindingauthority.Approval) error
type projectorAuthorityOpener func() (grantCheck, func(), error)

func writeBinding(ctx context.Context, out io.Writer, writer *operator.KubernetesIntent, opts previewOptions, enrollmentPath, authoritiesPath, statePath string, openAuthority projectorAuthorityOpener) error {
	if opts.ref.Layout == "" {
		return errors.New("write-binding requires a verified local OCI layout")
	}
	if opts.publisher == "" || opts.attestation == "" {
		return errors.New("write-binding requires explicit local publisher and attestation files")
	}
	check, closeAuthority, err := openAuthority()
	if err != nil {
		return err
	}
	defer closeAuthority()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	inputs, err := readBindingInputs(enrollmentPath, authoritiesPath)
	if err != nil {
		return err
	}
	d, err := writer.ReadDeployment(ctx)
	if err != nil {
		return err
	}
	if d.Spec.Scenario.PinnedDigest == nil || d.Spec.Scenario.SignedChannel != nil {
		return errors.New("write-binding requires a pinned OCI release")
	}
	snapshot, err := opts.localSnapshot()
	if err != nil {
		return err
	}
	selected, err := opts.resolve(ctx, d)
	if err != nil {
		return err
	}
	bundle, err := opts.verify(ctx, selected, snapshot)
	if err != nil {
		return err
	}
	result, err := writer.WriteBinding(ctx, d, inputs.enrollment, inputs.authorities, statePath, opts.scenarioID, bundle, operator.BindingChecks{
		ConfirmGrant: check,
		ConfirmLocal: func(context.Context) error {
			reload, err := opts.localSnapshot()
			if err != nil || !sameTrust(snapshot, reload) {
				return errors.New("binding writer release trust inputs changed")
			}
			return inputs.confirm()
		},
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

type bindingInputs struct {
	enrollment                        operator.Enrollment
	authorities                       operator.BindingAuthorities
	enrollmentPath, authoritiesPath   string
	enrollmentBytes, authoritiesBytes []byte
}

func readBindingInputs(enrollmentPath, authoritiesPath string) (bindingInputs, error) {
	inputs := bindingInputs{enrollmentPath: enrollmentPath, authoritiesPath: authoritiesPath}
	enrolled, err := oci.ReadSidecar(enrollmentPath, scenario.MaxInputBytes)
	if err != nil || readJSON(bytes.NewReader(enrolled), &inputs.enrollment) != nil || inputs.enrollment.Validate() != nil {
		return bindingInputs{}, errors.New("invalid binding writer enrollment")
	}
	authorities, err := oci.ReadSidecar(authoritiesPath, scenario.MaxInputBytes)
	if err != nil || readJSON(bytes.NewReader(authorities), &inputs.authorities) != nil || inputs.authorities.Validate() != nil {
		return bindingInputs{}, errors.New("invalid binding writer authority pins")
	}
	inputs.enrollmentBytes, inputs.authoritiesBytes = enrolled, authorities
	return inputs, nil
}

func (i bindingInputs) confirm() error {
	enrolled, enrollErr := oci.ReadSidecar(i.enrollmentPath, scenario.MaxInputBytes)
	authorities, authorityErr := oci.ReadSidecar(i.authoritiesPath, scenario.MaxInputBytes)
	if enrollErr != nil || authorityErr != nil || !bytes.Equal(enrolled, i.enrollmentBytes) || !bytes.Equal(authorities, i.authoritiesBytes) {
		return errors.New("binding writer enrollment or authority pins changed")
	}
	return nil
}
