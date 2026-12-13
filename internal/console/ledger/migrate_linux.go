package ledger

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// Migrate copies a locked signed file into an empty stream. A retry may
// encounter the same prefix. Never create, repair or rewrite the source.
func (p *Postgres) Migrate(ctx context.Context, dir string) error {
	if dir == "" {
		return errors.New("missing signed file directory")
	}
	file, err := lockDirectory(dir, p.key)
	if err != nil {
		return err
	}
	defer file.Close()
	source, err := file.read()
	if err != nil {
		return err
	}
	if source.Tenant != p.stream.tenant || source.Source != p.stream.source {
		return errors.New("migration source mismatch")
	}
	return p.run(ctx, true, func(tx *pgTx) error {
		history := p.view.history()
		if len(history) > len(source.Signed) {
			return errors.New("database ahead of migration source")
		}
		// Migration stages multiple revisions in a separate projection.
		// Its existing prefix cannot exceed the bounded source file.
		candidate := &Postgres{key: p.key, stream: p.stream}
		if err := candidate.refresh(tx); err != nil {
			return err
		}
		cuts := make(map[string]int, len(source.Snapshots))
		for i, x := range source.Snapshots {
			if time.Now().Before(x.AsOf) {
				return errors.New("migration report is in the future")
			}
			if i < len(history) && history[i].SnapshotID != x.SnapshotID {
				return errors.New("migration histories diverge")
			}
			report := source.Signed[i]
			apply, err := candidate.publish(tx, x, pgRow{Body: report.Body, Signature: report.Signature})
			if err != nil {
				return err
			}
			if apply != nil {
				apply()
			}
			cuts[candidate.view.history()[i].SnapshotDigest] = i
		}
		drafts, err := tx.drafts()
		if err != nil {
			return err
		}
		if len(drafts) > len(source.Proposals) {
			return errors.New("database ahead of source drafts")
		}
		seen := make(map[model.Request]bool)
		for i, draft := range source.Proposals {
			cut, ok := cuts[draft.SnapshotDigest]
			if !ok || seen[draft.Request] || i < len(drafts) && !reflect.DeepEqual(draft, drafts[i]) {
				return errors.New("migration draft conflict")
			}
			seen[draft.Request] = true
			// Replay only the original prefix. A later revocation cannot authorize
			// or modify an earlier non-executable proposal.
			prefix := document{Snapshots: source.Snapshots[:cut+1]}
			state, err := prefix.state("", draft.CreatedAt)
			if err != nil || !validDraft(state, draft) {
				return errors.New("invalid historical proposal")
			}
			if i >= len(drafts) {
				if err := tx.restoreDraft(draft); err != nil {
					return err
				}
			}
		}
		if candidate.head() != tx.head {
			return errHistory
		}
		tx.onCommit = func() {
			p.view, p.chain = candidate.view, candidate.chain
		}
		return nil
	})
}
