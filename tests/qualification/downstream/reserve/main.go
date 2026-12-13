// This fixture verifies reservation replay without executing a response.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/lib/pq"
	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/response"
)

func run() error {
	if len(os.Args) != 3 || os.Getenv("VETOMESH_T11_RESPONSE_DSN") == "" {
		return fmt.Errorf("provide a disposable response DSN, event UUID, and canonical fixture digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", os.Getenv("VETOMESH_T11_RESPONSE_DSN"))
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := response.Open(ctx, db)
	if err != nil {
		return err
	}
	key := response.ResponseKey{OriginatingTransactionID: os.Args[1], BindingID: "39000000-0000-4000-8000-000000000001",
		Action: pb.ResponseActionKind_UNLOAD_OWNED_PLAN, PlanDigest: "sha256:" + strings.Repeat("a", 64)}
	mapping, err := store.ReserveResponse(ctx, key, os.Args[2])
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(mapping)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
