package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	_ "github.com/lib/pq"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type pgStream struct {
	db                    *sql.DB
	tenant, source, keyID string
}

type pgHead struct {
	Revision, Complete int64
	Chain              string
}

type pgRow struct {
	Revision          int64
	ID, Digest, Chain string
	Complete          bool
	Body, Signature   []byte
}

type pgTx struct {
	ctx      context.Context
	tx       *sql.Tx
	stream   int64
	write    bool
	head     pgHead
	onCommit func()
}

// The lock pins the enrollment and both head pointers through commit. Even
// readers require a primary. Never return driver errors containing login data.
func (s *pgStream) transaction(ctx context.Context, write bool, fn func(*pgTx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return errors.New("console database unavailable")
	}
	defer tx.Rollback()
	if write {
		if _, err := tx.ExecContext(ctx, "SET LOCAL synchronous_commit = on"); err != nil {
			return errors.New("cannot require synchronous console commit")
		}
	}
	t := &pgTx{ctx: ctx, tx: tx, write: write}
	var tenant, source, key string
	err = tx.QueryRowContext(ctx, `
		SELECT stream_id, tenant_id, source_id, key_id, revision, complete_revision, chain
		FROM vetomesh_console.lock_stream($1)`, write).
		Scan(&t.stream, &tenant, &source, &key, &t.head.Revision, &t.head.Complete, &t.head.Chain)
	if err != nil || tenant != s.tenant || source != s.source || key != s.keyID {
		return errors.New("cannot verify console stream enrollment")
	}
	// A mismatched restore must not hide a newer row behind an older head.
	// Check the indexed last row after taking the stream lock.
	var revision int64
	var chain string
	err = tx.QueryRowContext(ctx, `SELECT revision,chain FROM vetomesh_console.reports
 WHERE stream_id=$1 ORDER BY revision DESC LIMIT 1`, t.stream).Scan(&revision, &chain)
	if (err != nil && !errors.Is(err, sql.ErrNoRows)) || revision != t.head.Revision || chain != t.head.Chain {
		return errors.New("console stream head does not match the archive")
	}
	if err := fn(t); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.New("console commit unconfirmed")
	}
	if t.onCommit != nil {
		t.onCommit()
	}
	return nil
}

const readReport = `SELECT revision, snapshot_id, digest, chain, complete, body, signature
	FROM vetomesh_console.reports WHERE stream_id=$1`

func scanReport(row interface{ Scan(...any) error }) (pgRow, error) {
	var r pgRow
	err := row.Scan(&r.Revision, &r.ID, &r.Digest, &r.Chain, &r.Complete, &r.Body, &r.Signature)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return pgRow{}, errors.New("cannot read console report")
	}
	return r, err
}

func (t *pgTx) get(id string) (pgRow, error) {
	return scanReport(t.tx.QueryRowContext(t.ctx, readReport+" AND snapshot_id=$2", t.stream, id))
}

// Close each bounded page before a callback looks up an older event origin
// using the same database connection.
func (t *pgTx) after(revision int64, visit func(pgRow) error) error {
	end := t.head.Revision
	for revision < end {
		rows, err := t.tx.QueryContext(t.ctx, readReport+" AND revision>$2 AND revision<=$3 ORDER BY revision LIMIT 4", t.stream, revision, end)
		if err != nil {
			return errors.New("cannot query console history")
		}
		var page []pgRow
		for rows.Next() {
			r, err := scanReport(rows)
			if err != nil {
				rows.Close()
				return err
			}
			page = append(page, r)
		}
		if rows.Close() != nil || rows.Err() != nil || len(page) == 0 {
			return errors.New("incomplete console history")
		}
		for _, r := range page {
			if err := visit(r); err != nil {
				return err
			}
			revision = r.Revision
		}
	}
	return nil
}

func (t *pgTx) append(r pgRow) error {
	if !t.write {
		return errors.New("read-only console transaction")
	}
	_, err := t.tx.ExecContext(t.ctx, `SELECT vetomesh_console.append_report($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		t.stream, t.head.Revision, t.head.Chain, r.Revision, r.ID, r.Digest, r.Chain, r.Complete, r.Body, r.Signature)
	if err != nil {
		return errors.New("console append failed")
	}
	t.head.Revision, t.head.Chain = r.Revision, r.Chain
	if r.Complete {
		t.head.Complete = r.Revision
	}
	return nil
}

func (t *pgTx) drafts() ([]model.Preview, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT preview, request_digest, snapshot_digest
		FROM vetomesh_console.drafts WHERE stream_id=$1 ORDER BY draft_id`, t.stream)
	if err != nil {
		return nil, errors.New("cannot query console drafts")
	}
	defer rows.Close()
	var drafts []model.Preview
	for rows.Next() {
		var raw []byte
		var request, cut string
		var p model.Preview
		if rows.Scan(&raw, &request, &cut) != nil || strict(raw, &p) != nil ||
			!p.Allowed || p.ActivationAuthorized || p.Effect != "OBSERVE" ||
			cut != p.SnapshotDigest || request != requestDigest(p.Request) {
			return nil, errors.New("invalid console draft")
		}
		drafts = append(drafts, p)
	}
	if rows.Err() != nil {
		return nil, errors.New("incomplete console drafts")
	}
	return drafts, nil
}

func requestDigest(r model.Request) string {
	body, _ := json.Marshal(r) // Request contains only strings.
	return digest(body)
}

func (t *pgTx) save(p model.Preview, expiresAt time.Time) error {
	// PostgreSQL timestamps are precise to microseconds. Never round up
	// a source deadline beyond the authorized window.
	return t.writeDraft(p, false, expiresAt.UTC().Truncate(time.Microsecond))
}

func (t *pgTx) restoreDraft(p model.Preview) error {
	return t.writeDraft(p, true, nil)
}

func (t *pgTx) writeDraft(p model.Preview, restore bool, expiry any) error {
	if !t.write || !p.Allowed || p.ActivationAuthorized || p.Effect != "OBSERVE" {
		return errors.New("invalid console draft")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = t.tx.ExecContext(t.ctx, `SELECT vetomesh_console.save_draft($1,$2,$3,$4,$5,$6)`, t.stream, t.head.Revision,
		requestDigest(p.Request), string(raw), restore, expiry)
	if err != nil {
		return errors.New("console draft write failed")
	}
	return nil
}
