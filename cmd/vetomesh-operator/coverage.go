package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
)

func administrativeCoverage(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("coverage", flag.ContinueOnError)
	var q fleet.CoverageQuery
	var effect string
	flags.StringVar(&q.DeploymentUID, "deployment-uid", "", "deployment UUID in the enrolled tenant")
	flags.StringVar(&q.Tenant, "tenant", "", "expected tenant of the fleet reader login")
	flags.StringVar(&effect, "effect", "", "exact requested effect")
	flags.Int64Var(&q.After, "after", 0, "exclusive starting journal revision")
	flags.Int64Var(&q.Through, "through", 0, "inclusive ending journal revision")
	flags.BoolVar(&q.Current, "current", false, "report whether the latest record verifies current coverage")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	q.Effect = domain.Effect(effect)
	if flags.NArg() != 0 || q.DeploymentUID == "" || q.Tenant == "" || q.Effect.Validate() != nil {
		return errors.New("coverage requires --deployment-uid, --tenant and an exact --effect")
	}
	dsn := os.Getenv("VETOMESH_FLEET_DSN")
	if dsn == "" {
		return errors.New("set VETOMESH_FLEET_DSN for the enrolled reader login")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("invalid fleet database connection configuration")
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	store, err := fleet.Open(ctx, db)
	if err != nil {
		return err
	}
	report, err := store.Coverage(ctx, q)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
