package catalog

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/lib/pq"
)

// Postgres serves discovery from a provisioned PostgreSQL database.
type Postgres struct {
	db *sql.DB
}

// Snapshot replacement and channel publication share this advisory lock namespace.
const catalogLockNamespace, catalogSnapshotLock = 90381, 55

func OpenPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	if dsn == "" {
		return nil, errors.New("missing catalog database connection string")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errors.New("invalid catalog database connection string")
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	if _, err := readSnapshot(db.QueryRowContext(ctx, snapshotQuery)); err != nil {
		_ = db.Close()
		return nil, errors.New("could not read catalog database snapshot; check the connection, grants and migration")
	}
	return &Postgres{db: db}, nil
}

func (c *Postgres) Close() error {
	return c.db.Close()
}

// Publish replaces the complete snapshot atomically. Reimporting the active source is a no-op.
func (c *Postgres) Publish(ctx context.Context, source io.Reader) error {
	index, err := Load(source)
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return errors.New("could not begin catalog publication")
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::integer, $2::integer)`, catalogLockNamespace, catalogSnapshotLock); err != nil {
		return errors.New("could not lock catalog publication")
	}
	var active []byte
	err = tx.QueryRowContext(ctx, `SELECT source_digest FROM vetomesh_catalog.current_snapshot WHERE singleton FOR UPDATE`).Scan(&active)
	if err != nil {
		return errors.New("could not lock catalog snapshot for publication")
	}
	if bytes.Equal(active, index.snapshot[:]) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return errors.New("could not configure the catalog publication commit")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vetomesh_catalog.releases`); err != nil {
		return errors.New("could not clear previous catalog releases")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vetomesh_catalog.manifests`); err != nil {
		return errors.New("could not clear previous catalog manifests")
	}
	scenarios := make([]string, len(index.releases))
	repositories := make([]string, len(index.releases))
	digests := make([]string, len(index.releases))
	for i, release := range index.releases {
		scenarios[i] = release.ScenarioID
		repositories[i] = release.Repository
		digests[i] = release.Digest
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vetomesh_catalog.manifests (scenario_id, digest)
		SELECT DISTINCT scenario_id, digest
		FROM unnest($1::text[], $2::text[]) AS input(scenario_id, digest)`,
		pq.Array(scenarios), pq.Array(digests)); err != nil {
		return errors.New("could not write catalog manifests")
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vetomesh_catalog.releases (scenario_id, repository, digest, ordinal)
		SELECT scenario_id, repository, digest, ordinal
		FROM unnest($1::text[], $2::text[], $3::text[]) WITH ORDINALITY AS input(scenario_id, repository, digest, ordinal)`,
		pq.Array(scenarios), pq.Array(repositories), pq.Array(digests)); err != nil {
		return errors.New("could not write catalog releases")
	}
	identity := sha256.Sum256([]byte(rand.Text()))
	if _, err := tx.ExecContext(ctx, `
		UPDATE vetomesh_catalog.current_snapshot SET identity = $1, source_digest = $2 WHERE singleton`,
		identity[:], index.snapshot[:]); err != nil {
		return errors.New("could not advance catalog snapshot")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("could not confirm catalog publication")
	}
	return nil
}

func (c *Postgres) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	serveHTTP(c, w, r.WithContext(ctx))
}

func (c *Postgres) lookup(ctx context.Context, key Release) (Release, bool, error) {
	var release Release
	err := c.db.QueryRowContext(ctx, `
		SELECT scenario_id, repository, digest FROM vetomesh_catalog.releases
		WHERE scenario_id = $1 AND repository = $2 AND digest = $3`,
		key.ScenarioID, key.Repository, key.Digest).Scan(&release.ScenarioID, &release.Repository, &release.Digest)
	if errors.Is(err, sql.ErrNoRows) {
		return Release{}, false, nil
	}
	return release, err == nil, err
}

const snapshotQuery = `SELECT identity FROM vetomesh_catalog.current_snapshot WHERE singleton`

func readSnapshot(row *sql.Row) ([sha256.Size]byte, error) {
	var identity [sha256.Size]byte
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		return identity, err
	}
	if len(raw) != len(identity) {
		return identity, errors.New("invalid catalog snapshot identity")
	}
	copy(identity[:], raw)
	return identity, nil
}

func (c *Postgres) page(ctx context.Context, target string, limit int, cursor string) (Page, error) {
	// The catalog identity and its release rows must come from the same commit.
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Page{}, err
	}
	defer tx.Rollback()

	id, err := readSnapshot(tx.QueryRowContext(ctx, snapshotQuery))
	if err != nil {
		return Page{}, err
	}
	prefix := cursorPrefix(id, target)
	after, err := cursorPosition(cursor, prefix)
	if err != nil {
		return Page{}, err
	}
	query := `
		SELECT ordinal, scenario_id, repository, digest FROM vetomesh_catalog.releases WHERE ordinal > $1`
	args := []any{after, limit + 1}
	if target != "" {
		query += ` AND scenario_id = $3`
		args = append(args, target)
	}
	rows, err := tx.QueryContext(ctx, query+` ORDER BY ordinal LIMIT $2`, args...)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	page := Page{Releases: make([]Release, 0, limit)}
	for rows.Next() {
		var ordinal int
		var release Release
		if err := rows.Scan(&ordinal, &release.ScenarioID, &release.Repository, &release.Digest); err != nil {
			return Page{}, err
		}
		if len(page.Releases) == limit {
			page.NextCursor = prefix + strconv.Itoa(after)
			break
		}
		page.Releases = append(page.Releases, release)
		after = ordinal
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil {
		return Page{}, err
	}
	if cursor != "" && len(page.Releases) == 0 {
		return Page{}, errInvalidCursor
	}
	return page, nil
}
