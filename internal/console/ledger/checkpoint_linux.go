package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

// OpenExistingSigned verifies the committed file and retains its directory
// lock. It never initializes a missing ledger or discards pending writes.
func OpenExistingSigned(dir, tenant, source string, key ed25519.PublicKey) (*Store, error) {
	if dir == "" || !signatures.ValidEd25519Key(key) {
		return nil, errors.New("invalid signed archive configuration")
	}
	if err := checkIdentity(tenant, source); err != nil {
		return nil, err
	}
	s, err := lockDirectory(dir, bytes.Clone(key))
	if err != nil {
		return nil, err
	}
	d, err := s.read()
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	if d.Tenant != tenant || d.Source != source {
		return nil, errors.Join(errors.New("console identity mismatch"), s.Close())
	}
	return s, nil
}

// Checkpoint commits to the original signed bytes and the ordered local drafts.
func (s *Store) Checkpoint() (model.Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkpointLocked()
}

// ResumeSigned discards an interrupted write only after the committed file
// matches the independently retained checkpoint under the same lock.
func (s *Store) ResumeSigned(expected model.Checkpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	got, err := s.checkpointLocked()
	if err != nil {
		return err
	}
	if got != expected {
		return errors.New("console checkpoint mismatch")
	}
	return s.discardPending()
}

func (s *Store) checkpointLocked() (model.Checkpoint, error) {
	if s.key == nil {
		return model.Checkpoint{}, errors.New("checkpoint requires signed history")
	}
	d, err := s.read()
	if err != nil {
		return model.Checkpoint{}, err
	}
	// Match the database's non-executable draft boundary.
	for _, draft := range d.Proposals {
		if !draft.Allowed || draft.ActivationAuthorized || draft.Effect != "OBSERVE" {
			return model.Checkpoint{}, errors.New("invalid console draft")
		}
	}
	var head pgHead
	for i, r := range d.Signed {
		x := &d.Snapshots[i]
		head.Revision = x.Revision
		if x.Completeness == "COMPLETE" {
			head.Complete = x.Revision
		}
		head.Chain = chainDigest(head.Chain, pgRow{Body: r.Body, Signature: r.Signature})
	}
	return checkpoint(d.Tenant, d.Source, d.SourceKeyID, head, len(d.Signed), d.Proposals)
}

// Checkpoint reads the verified stream head and drafts in one transaction.
func (p *Postgres) Checkpoint() (model.Checkpoint, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var result model.Checkpoint
	err := p.run(ctx, false, func(tx *pgTx) error {
		drafts, err := tx.drafts()
		if err != nil {
			return err
		}
		result, err = checkpoint(p.stream.tenant, p.stream.source, p.SourceKeyID(), tx.head, len(p.view.history()), drafts)
		return err
	})
	if err != nil {
		return model.Checkpoint{}, err
	}
	return result, nil
}

func checkpoint(tenant, source, keyID string, head pgHead, count int, drafts []model.Preview) (model.Checkpoint, error) {
	if count == 0 {
		return model.Checkpoint{}, errors.New("cannot checkpoint empty history")
	}
	if drafts == nil {
		drafts = []model.Preview{}
	}
	raw, err := json.Marshal(drafts)
	if err != nil {
		return model.Checkpoint{}, err
	}
	scope, _ := json.Marshal([3]string{tenant, source, keyID}) // Only strings.
	return model.Checkpoint{
		Version:     "vetomesh.console.checkpoint.v1",
		ScopeDigest: digest(scope), SourceKeyID: keyID,
		ReportCount: count, Revision: head.Revision, CompleteRevision: head.Complete,
		ChainDigest: head.Chain, DraftCount: len(drafts), DraftDigest: digest(raw),
	}, nil
}
