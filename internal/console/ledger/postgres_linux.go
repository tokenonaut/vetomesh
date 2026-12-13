package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

// Postgres projects a single enrolled source. The pool belongs to the caller.
// No operation serves cached state without first locking the database stream.
type Postgres struct {
	mu     sync.Mutex
	stream pgStream
	key    ed25519.PublicKey
	view   projection
	chain  string
}

func OpenPostgres(ctx context.Context, db *sql.DB, tenant, source string, key ed25519.PublicKey) (*Postgres, error) {
	if db == nil || !signatures.ValidEd25519Key(key) || checkIdentity(tenant, source) != nil {
		return nil, errors.New("invalid console database configuration")
	}
	p := &Postgres{key: bytes.Clone(key), stream: pgStream{db: db, tenant: tenant, source: source, keyID: digest(key)}}
	if err := p.run(ctx, false, func(*pgTx) error { return nil }); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Postgres) SourceKeyID() string { return p.stream.keyID }

// History reads only verified summaries, without loading a selected report.
func (p *Postgres) History(before int64, limit int) (model.HistoryPage, error) {
	if before < 0 || before >= 1<<53 || limit < 1 || limit > 100 {
		return model.HistoryPage{}, errors.New("invalid history page")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var page model.HistoryPage
	err := p.run(ctx, false, func(tx *pgTx) error {
		page = model.Page(p.view.history(), before, limit)
		return nil
	})
	if err != nil {
		return model.HistoryPage{}, err
	}
	return page, nil
}

// The chain detects omitted or reordered rows during replay. It cannot
// authenticate a backup without an independent checkpoint.
func chainDigest(previous string, r pgRow) string {
	h := sha256.New()
	h.Write([]byte("vetomesh.console.history.v1\x00"))
	h.Write([]byte(previous))
	h.Write(r.Signature)
	h.Write(r.Body)
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

func (p *Postgres) decode(r pgRow) (model.Snapshot, error) {
	if !(signedReport{Body: r.Body, Signature: r.Signature}).valid(p.key) {
		return model.Snapshot{}, ErrSignature
	}
	x, err := decodeSnapshot(r.Body)
	if err != nil || x.TenantID != p.stream.tenant || x.SourceID != p.stream.source || inventory.Validate(x) != nil {
		return model.Snapshot{}, ErrRejected
	}
	return x, nil
}

var errHistory = errors.New("inconsistent signed database history")

func (p *Postgres) verify(r pgRow) (model.Snapshot, error) {
	x, err := p.decode(r)
	if err != nil || r.ID != x.SnapshotID || r.Revision != x.Revision || r.Complete != (x.Completeness == "COMPLETE") {
		return model.Snapshot{}, errHistory
	}
	if sum, err := snapshotDigest(x); err != nil || r.Digest != sum {
		return model.Snapshot{}, errHistory
	}
	return x, nil
}

func (p *Postgres) lookup(tx *pgTx) func(string) (model.Snapshot, error) {
	return func(id string) (model.Snapshot, error) {
		r, err := tx.get(id)
		if err != nil {
			return model.Snapshot{}, errHistory
		}
		return p.verify(r)
	}
}

func (p *Postgres) head() pgHead {
	revision, complete := p.view.head()
	return pgHead{Revision: revision, Complete: complete, Chain: p.chain}
}

func (p *Postgres) follows(x model.Snapshot) bool {
	h := p.view.history()
	if len(h) == 0 {
		return true
	}
	last := h[len(h)-1]
	return x.Revision > last.Revision && !x.AsOf.Before(last.AsOf)
}

// Keep each verified, committed prefix across timeouts. Never serve a
// partially refreshed view. The complete head must match under the stream lock.
func (p *Postgres) refresh(tx *pgTx) error {
	current := p.head()
	if current == tx.head {
		return nil
	}
	if tx.head.Revision <= current.Revision {
		return errHistory
	}
	err := tx.after(current.Revision, func(r pgRow) error {
		x, err := p.verify(r)
		if err != nil || !p.follows(x) || r.Chain != chainDigest(p.chain, r) {
			return errHistory
		}
		if err = p.view.add(x, r.Digest, p.lookup(tx)); err != nil {
			return errHistory
		}
		p.chain = r.Chain
		return nil
	})
	if err != nil {
		return err
	}
	if p.head() != tx.head {
		return errHistory
	}
	return nil
}

func (p *Postgres) run(ctx context.Context, write bool, fn func(*pgTx) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stream.transaction(ctx, write, func(tx *pgTx) error {
		if err := p.refresh(tx); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (p *Postgres) ImportSigned(raw, signature []byte, now time.Time) error {
	if len(raw) > MaxImportBytes {
		return ErrRejected
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrSignature
	}
	r := pgRow{Body: bytes.Clone(raw), Signature: bytes.Clone(signature)}
	x, err := p.decode(r)
	if err != nil {
		return err
	}
	if now.Before(x.AsOf) {
		return ErrRejected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return p.run(ctx, true, func(tx *pgTx) error {
		apply, err := p.publish(tx, x, r)
		if err != nil {
			return err
		}
		tx.onCommit = apply
		return nil
	})
}

func (p *Postgres) publish(tx *pgTx, x model.Snapshot, r pgRow) (func(), error) {
	existing, err := tx.get(x.SnapshotID)
	index, known := p.view.byID[x.SnapshotID]
	if err == nil {
		if !known || existing.Digest != p.view.history()[index].SnapshotDigest {
			return nil, errHistory
		}
		if _, err := p.verify(existing); err != nil {
			return nil, err
		}
		if !bytes.Equal(existing.Body, r.Body) {
			return nil, ErrRejected
		}
		return nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if known {
		return nil, errHistory
	}
	if !p.follows(x) {
		return nil, ErrRejected
	}
	r.ID, r.Revision, r.Complete = x.SnapshotID, x.Revision, x.Completeness == "COMPLETE"
	r.Digest, err = snapshotDigest(x)
	if err != nil {
		return nil, ErrRejected
	}
	r.Chain = chainDigest(p.chain, r)
	apply, err := p.view.prepare(x, r.Digest, p.lookup(tx))
	if err != nil {
		return nil, err
	}
	if err := tx.append(r); err != nil {
		return nil, err
	}
	return func() {
		apply()
		p.chain = r.Chain
	}, nil
}

func (p *Postgres) State(id string, now time.Time) (model.State, error) {
	return p.StateWindow(id, now, 0)
}

// StateWindow limits the copied summary list. A zero limit returns the
// original complete response. Historical selection always uses the full index.
func (p *Postgres) StateWindow(id string, now time.Time, limit int) (model.State, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var state model.State
	err := p.run(ctx, false, func(tx *pgTx) error {
		var err error
		state, err = p.view.window(id, now, p.lookup(tx), limit)
		if err != nil {
			return err
		}
		state.SourceKeyID = p.SourceKeyID()
		state.Proposals, err = tx.drafts()
		return err
	})
	if err != nil {
		return model.State{}, err
	}
	return state, nil
}

func (p *Postgres) Save(draft model.Preview) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return p.run(ctx, true, func(tx *pgTx) error {
		state, err := p.view.selection("", time.Now().UTC(), p.lookup(tx))
		if err != nil {
			return err
		}
		if !validDraft(state, draft) || !time.Now().Before(state.Snapshot.ExpiresAt) {
			return errors.New("invalid or stale proposal")
		}
		return tx.save(draft, state.Snapshot.ExpiresAt)
	})
}
