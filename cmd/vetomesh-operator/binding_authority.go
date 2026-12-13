package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"k8s.io/apimachinery/pkg/types"
)

func openAuthorityDB() (*sql.DB, error) {
	dsn := os.Getenv("VETOMESH_BINDING_AUTHORITY_DSN")
	if dsn == "" {
		return nil, errors.New("set VETOMESH_BINDING_AUTHORITY_DSN to an enrolled binding authority login")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errors.New("invalid binding authority database configuration")
	}
	return db, nil
}

func openProjectorAuthority() (grantCheck, func(), error) {
	db, err := openAuthorityDB()
	if err != nil {
		return nil, nil, err
	}
	return bindingauthority.NewStore(db).CheckApproval, func() { db.Close() }, nil
}

func bindingAuthorityCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vetomesh-operator binding-authority {enroll|authorize|authorize-audit|inspect|revoke|failover} --help")
	}
	action := args[0]
	flags := flag.NewFlagSet("binding-authority "+action, flag.ContinueOnError)
	var tenant, cluster, deployment, decision, input string
	if action == "inspect" {
		flags.StringVar(&tenant, "tenant", "", "enrolled tenant")
		flags.StringVar(&cluster, "cluster-uid", "", "enrolled cluster UID")
		flags.StringVar(&deployment, "deployment-uid", "", "enrolled deployment UID")
		flags.StringVar(&decision, "decision-id", "", "immutable authority decision UUID")
	} else {
		flags.StringVar(&input, "request", "", "administrator-provided JSON request")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || (action != "inspect" && input == "") {
		return errors.New("binding-authority requires an exact scope or a request file")
	}
	db, err := openAuthorityDB()
	if err != nil {
		return err
	}
	defer db.Close()
	store := bindingauthority.NewStore(db)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if action == "inspect" {
		value, err := store.Inspect(ctx, bindingauthority.Scope{TenantID: tenant, ClusterUID: types.UID(cluster), DeploymentUID: types.UID(deployment)}, decision)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(value)
	}
	raw, err := oci.ReadSidecar(input, 24576)
	if err != nil {
		return err
	}
	read := func(value any) error { return readJSON(bytes.NewReader(raw), value) }
	var value any
	switch action {
	case "authorize-audit":
		var req bindingauthority.AuditApproval
		if err := read(&req); err != nil {
			return err
		}
		value, err = store.AuthorizeAudit(ctx, req)
	case "authorize":
		var req bindingauthority.Request
		var wire struct{ Approval json.RawMessage }
		if err := read(&req); err != nil {
			return err
		}
		if json.Unmarshal(raw, &wire) != nil || !bindingauthority.CompleteSpec(wire.Approval) {
			return errors.New("binding authority requires the complete approved spec")
		}
		value, err = store.Authorize(ctx, req)
	case "enroll":
		var req bindingauthority.Enrollment
		if err := read(&req); err != nil {
			return err
		}
		err = store.Enroll(ctx, req)
		value = req.Scope
	case "revoke":
		var req bindingauthority.Recovery
		if err := read(&req); err != nil {
			return err
		}
		value, err = store.Revoke(ctx, req)
	case "failover":
		var req bindingauthority.Failover
		if err := read(&req); err != nil {
			return err
		}
		value, err = store.Failover(ctx, req)
	default:
		return errors.New("unknown binding-authority command")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(value)
}
