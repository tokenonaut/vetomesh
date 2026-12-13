package ledger

import (
	"context"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

// Keep a gap at the stream head distinct from the last complete report's deadline.
func streamStatus(storage string, signed bool, revision int64, complete *model.Snapshot) model.StreamStatus {
	out := model.StreamStatus{Storage: storage, Signed: signed, Revision: revision,
		Freshness: "EMPTY", CompleteFreshness: "EMPTY"}
	if complete != nil {
		out.CompleteRevision = complete.Revision
		out.CompleteFreshness = freshness(complete, time.Now(), true, false)
		out.Freshness = out.CompleteFreshness
	}
	if revision != out.CompleteRevision {
		out.Freshness = "PARTIAL"
	}
	return out
}

func (s *Store) Status() (model.StreamStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read()
	if err != nil {
		return model.StreamStatus{}, err
	}
	var revision int64
	var complete *model.Snapshot
	for i := range d.Snapshots {
		x := &d.Snapshots[i]
		revision = x.Revision
		if x.Completeness == "COMPLETE" {
			complete = x
		}
	}
	return streamStatus("FILE", s.key != nil, revision, complete), nil
}

func (p *Postgres) Status() (model.StreamStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out model.StreamStatus
	err := p.run(ctx, false, func(tx *pgTx) error {
		var complete *model.Snapshot
		if id := p.view.latestComplete; id != "" {
			x := p.view.summaries[p.view.byID[id]]
			complete = &model.Snapshot{Revision: x.Revision, Completeness: x.Completeness, AsOf: x.AsOf, ExpiresAt: x.ExpiresAt}
		}
		out = streamStatus("POSTGRESQL", true, tx.head.Revision, complete)
		return nil
	})
	if err != nil {
		return model.StreamStatus{}, err
	}
	return out, nil
}
