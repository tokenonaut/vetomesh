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

	"github.com/tokenonaut/vetomesh/internal/fleet"
)

func rolloutHistory(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("rollout-history", flag.ContinueOnError)
	uid := flags.String("deployment-uid", "", "deployment UUID in the enrolled tenant")
	after := flags.Int64("after", 0, "exclusive starting journal revision")
	limit := flags.Int("limit", 16, "maximum number of results, between 1 and 32")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *uid == "" {
		return errors.New("rollout-history requires --deployment-uid")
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
	records, err := store.History(ctx, *uid, *after, *limit)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(records)
}
