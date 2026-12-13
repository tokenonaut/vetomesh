package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	kjson "sigs.k8s.io/json"
)

// BindingOffer identifies the central selection and the independently held
// local proposal. Only an external authority may approve their correspondence.
type BindingOffer struct {
	localUntil                                     time.Time
	LocalProposal                                  *planner.NodePlanData
	Selection                                      BindingSelection
	BindingResourceVersion, BindingSelectionDigest string
	TransactionID, IdempotencyKey                  string
	LocalPlanDigest, BackendSnapshot               string
	ValidUntil                                     time.Time
	BootNS, MaxLeaseMS                             int64
}

// BindingAgentResult distinguishes the last broker inspection from an
// attempted submission. Handle state never establishes an observed event.
type BindingAgentResult struct {
	Status        string                `json:"status"`
	Dispatch      string                `json:"dispatch"`
	Handle        string                `json:"handle"`
	BindingUID    string                `json:"bindingUID,omitempty"`
	TransactionID string                `json:"transactionID,omitempty"`
	Publication   string                `json:"statusPublication,omitempty"`
	Offer         *BindingOffer         `json:"offer,omitempty"`
	Gap           *observation.ProbeGap `json:"probeGap,omitempty"`
	Journal       *journal.Record       `json:"journal,omitempty"`
	readback      *bindingStatusSource
}

// RunBindingAgent handles one externally triggered reconciliation. A supervisor
// can retry with the original independently signed request after a lost reply.
func RunBindingAgent(ctx context.Context, action string, in io.Reader, out io.Writer) error {
	if os.Geteuid() == 0 || (action != "offer" && action != "submit" && action != "status") {
		return errors.Join(errDenied, json.NewEncoder(out).Encode(BindingAgentResult{Status: "AGENT_DENIED", Dispatch: "WITHHELD", Handle: "UNKNOWN"}))
	}
	a, err := installedBindingAgent()
	if err != nil {
		return errors.Join(err, json.NewEncoder(out).Encode(BindingAgentResult{Status: "AGENT_INSTALLATION_UNAVAILABLE", Dispatch: "WITHHELD", Handle: "UNKNOWN"}))
	}
	defer a.client.CloseIdleConnections()
	return a.run(ctx, action, in, out)
}

func (a *bindingAgent) call(ctx context.Context, r Request, challenge func(Reply) error, beforeSend func() error) (Reply, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return Reply{}, err
	}
	var terminal Reply
	err = exchangePackets(ctx, a.path, a.serverUID, raw, beforeSend, func(_ []byte, reply Reply) error {
		if reply.Status == "WAITING_FOR_RUNTIME" {
			if challenge == nil || reply.Challenge == nil {
				return errDenied
			}
			return challenge(reply)
		}
		terminal = reply
		return nil
	})
	return terminal, err
}

func (a *bindingAgent) requireCurrentEnrollment() error {
	if !a.current() {
		return errSelection
	}
	return nil
}

func (a *bindingAgent) currentAt(r bindingRead) (time.Time, int64, error) {
	now, bootNS, boot, err := a.clock()
	if err != nil || boot != a.cfg.BootID || !a.current() || !now.Before(r.localUntil) || !now.Before(r.selection.Spec.NotAfter.Time) {
		return time.Time{}, 0, errSelection
	}
	return now, bootNS, nil
}

func (a *bindingAgent) confirmSelection(ctx context.Context, first bindingRead) error {
	last, err := a.read(ctx)
	if err != nil || last.digest != first.digest || last.resourceVersion != first.resourceVersion {
		return errSelection
	}
	return nil
}

func (a *bindingAgent) finalRead(ctx context.Context, first bindingRead) error {
	if err := a.confirmSelection(ctx, first); err != nil {
		return err
	}
	_, _, err := a.currentAt(first)
	return err
}

func (a *bindingAgent) buildOffer(r bindingRead, reply Reply) (*BindingOffer, error) {
	now, _, err := a.currentAt(r)
	p := reply.Proposal
	scope := reply.Scope
	budgets, budgetErr := json.Marshal(r.selection.Spec.Budgets)
	if err != nil || budgetErr != nil || reply.BudgetDigest != sum(budgets) || scope == nil || scope.Binding != r.selection.UID || scope.Suppressed || scope.Pending || scope.Generation != r.selection.JournalGeneration || scope.Fence != r.selection.Spec.FencingEpoch || scope.Recovery != r.selection.Spec.RecoveryEpoch || reply.Status != "OBSERVATION_PROPOSED" || !r.matches(p) || !now.Before(p.ValidUntil) || !shaPattern.MatchString(reply.Snapshot) ||
		reply.BootNS <= 0 || reply.MaxLeaseMS <= 0 || reply.MaxLeaseMS > (30*time.Minute).Milliseconds() {
		return nil, errSelection
	}
	until := p.ValidUntil
	if r.selection.Spec.NotAfter.Time.Before(until) {
		until = r.selection.Spec.NotAfter.Time
	}
	return &BindingOffer{localUntil: now.Add(until.Sub(now.UTC())), LocalProposal: p, Selection: r.selection, BindingResourceVersion: r.resourceVersion, BindingSelectionDigest: r.digest, TransactionID: r.transaction, IdempotencyKey: r.key,
		LocalPlanDigest: p.PlanDigest, BackendSnapshot: reply.Snapshot, ValidUntil: until, BootNS: reply.BootNS, MaxLeaseMS: reply.MaxLeaseMS}, nil
}

func readBindingRequest(in io.Reader) (Request, error) {
	raw, err := io.ReadAll(io.LimitReader(in, maxPacket+1))
	if err != nil || len(raw) > maxPacket {
		return Request{}, errDenied
	}
	var req Request
	if issues, err := kjson.UnmarshalStrict(raw, &req); err != nil || len(issues) != 0 || req.Command != "execute" {
		return Request{}, errDenied
	}
	return req, nil
}

func (a *bindingAgent) signed(r bindingRead, in io.Reader) (Request, Grant, error) {
	req, err := readBindingRequest(in)
	if err != nil {
		return Request{}, Grant{}, err
	}
	g, err := a.verifySelectionGrant(r, req)
	return req, g, err
}

// historyWithoutBinding uses the installed scope and broker's exact journal
// match when a former Binding can no longer be read or verified.
func (a *bindingAgent) historyWithoutBinding(ctx context.Context, req Request) (BindingAgentResult, error) {
	g, err := verifySignedGrant(req, a.cfg.PrimaryKey)
	c := a.cfg
	op := domain.OperationContext(g.Operation)
	op.RequestDigest = sum(req.Grant)
	if err != nil || g.Version != "v1alpha1" || g.Action != "activate" || g.BindingSelectionDigest == "" ||
		g.Binding != c.BindingUID || g.Tenant != c.Tenant || g.ReleaseDigest != c.ReleaseDigest || g.BootID != c.BootID ||
		g.IntentRevision != c.DesiredGeneration || g.NextEpoch != 0 || g.OriginalCreate != nil || g.Operation.RequestDigest != "" ||
		op.Validate(domain.MethodActivate) != nil || *op.ExpectedGeneration != *c.JournalGeneration ||
		op.FencingEpoch != *c.Fence || op.RecoveryEpoch != *c.Recovery {
		return BindingAgentResult{}, errDenied
	}
	req.Command = "status"
	rep, err := a.call(ctx, req, nil, a.requireCurrentEnrollment)
	if !negativeCreateHistory(rep, op.TransactionID, *op.ExpectedGeneration) || a.requireCurrentEnrollment() != nil {
		return BindingAgentResult{}, errDenied
	}
	return BindingAgentResult{Status: rep.Status, Dispatch: "READ_ONLY", Handle: "UNKNOWN", BindingUID: c.BindingUID,
		TransactionID: op.TransactionID, Journal: rep.Record}, err
}

func (a *bindingAgent) verifySelectionGrant(r bindingRead, req Request) (Grant, error) {
	g, err := verifySignedGrant(req, a.cfg.PrimaryKey)
	op := domain.OperationContext(g.Operation)
	op.RequestDigest = sum(req.Grant)
	selection := r.selection
	if err != nil || g.Version != "v1alpha1" || g.Action != "activate" || g.BindingSelectionDigest != r.digest || g.Binding != selection.UID || g.Tenant != selection.Tenant ||
		g.ReleaseDigest != selection.Spec.ScenarioDigest || g.BootID != a.cfg.BootID || g.IntentRevision != selection.DesiredGeneration || g.NextEpoch != 0 ||
		g.Operation.RequestDigest != "" || op.Validate(domain.MethodActivate) != nil || op.TransactionID != r.transaction || op.IdempotencyKey != r.key ||
		op.IntentDigest == nil || *op.IntentDigest != selection.Spec.IntentDigest || op.ExpectedGeneration == nil || *op.ExpectedGeneration != selection.JournalGeneration ||
		op.FencingEpoch != selection.Spec.FencingEpoch || op.RecoveryEpoch != selection.Spec.RecoveryEpoch || g.LeaseUntil.After(selection.Spec.NotAfter.Time) {
		return Grant{}, errDenied
	}
	return g, nil
}

func (a *bindingAgent) admit(r bindingRead, g Grant, offer *BindingOffer) error {
	now, bootNS, err := a.currentAt(r)
	op := g.Operation
	start, e1 := time.Parse(time.RFC3339Nano, string(op.RequestedAt))
	end, e2 := time.Parse(time.RFC3339Nano, string(op.NotAfter))
	if err != nil || e1 != nil || e2 != nil || now.Before(start) || !now.Before(end) || !now.Before(offer.ValidUntil) || !now.Before(offer.localUntil) || !now.Before(g.LeaseUntil) ||
		g.LeaseUntil.Before(end) || g.LeaseUntil.Sub(start) > time.Duration(offer.MaxLeaseMS)*time.Millisecond ||
		g.BootFromNS <= 0 || bootNS < g.BootFromNS || bootNS >= g.BootGrantUntilNS || g.BootGrantUntilNS > g.BootLeaseUntilNS ||
		time.Duration(g.BootLeaseUntilNS-bootNS) > r.localUntil.Sub(now) ||
		g.BootLeaseUntilNS-g.BootFromNS > int64(time.Duration(offer.MaxLeaseMS)*time.Millisecond) ||
		op.PlanDigest == nil || *op.PlanDigest != offer.LocalPlanDigest || op.TargetSnapshotDigest == nil || *op.TargetSnapshotDigest != offer.BackendSnapshot {
		return errDenied
	}
	return nil
}

func (a *bindingAgent) run(ctx context.Context, action string, in io.Reader, out io.Writer) error {
	enc := json.NewEncoder(out)
	result, err := a.reconcile(ctx, action, in, func(r Reply) error { return enc.Encode(r) })
	if result.Journal != nil && a.requireCurrentEnrollment() != nil {
		result.Status, result.Journal = "BINDING_NOT_CURRENT", nil
		err = errors.Join(err, errSelection)
	}
	return errors.Join(err, enc.Encode(result))
}

func (a *bindingAgent) reconcile(ctx context.Context, action string, in io.Reader, emitChallenge func(Reply) error) (BindingAgentResult, error) {
	result := BindingAgentResult{Dispatch: "WITHHELD", Handle: "UNKNOWN"}
	finish := func(status string, err error) (BindingAgentResult, error) {
		result.Status = status
		return result, err
	}
	first, err := a.read(ctx)
	if err != nil {
		if action == "status" {
			if req, parseErr := readBindingRequest(in); parseErr == nil {
				if history, statusErr := a.historyWithoutBinding(ctx, req); history.Journal != nil {
					return history, statusErr
				}
			}
		}
		return finish("BINDING_UNAVAILABLE", err)
	}
	result.BindingUID = first.selection.UID
	result.TransactionID = first.transaction
	if action == "offer" {
		if _, _, err := a.currentAt(first); err != nil {
			return finish("BINDING_NOT_CURRENT", err)
		}
		next := 0
		attempt := ""
		phases := [...]string{"VMR2", "VMC1"}
		rep, err := a.call(ctx, Request{Command: "prepare"}, func(r Reply) error {
			c := r.Challenge
			if next >= len(phases) || c.Kind != phases[next] || c.IntentRevision != first.selection.DesiredGeneration || !shaPattern.MatchString(c.IntentDigest) || next > 0 && c.IntentDigest != attempt {
				return errSelection
			}
			if _, _, err := a.currentAt(first); err != nil {
				return err
			}
			attempt = c.IntentDigest
			next++
			return emitChallenge(r)
		}, nil)
		if err != nil {
			result.Gap = rep.ProbeGap
			return finish(terminalStatus(rep, "SOURCE_UNAVAILABLE"), err)
		}
		if next != len(phases) || a.finalRead(ctx, first) != nil {
			return finish("BINDING_OR_SOURCE_CHANGED", errSelection)
		}
		result.Offer, err = a.buildOffer(first, rep)
		if err != nil {
			return finish("PROPOSAL_MISMATCH", err)
		}
		return finish("OBSERVATION_OFFERED", nil)
	}
	if action != "submit" && action != "status" {
		return finish("INVALID_OPERATION", errDenied)
	}
	req, g, err := a.signed(first, in)
	if err != nil {
		if action == "status" {
			if history, statusErr := a.historyWithoutBinding(ctx, req); history.Journal != nil {
				return history, statusErr
			}
		}
		return finish("GRANT_REJECTED", err)
	}
	// Always perform signed readback first. Only the broker's definite absence
	// can move a submission forward. A lost readback is not proof of absence.
	status := req
	status.Command = "status"
	rep, readErr := a.call(ctx, status, nil, a.requireCurrentEnrollment)
	if action == "status" || !errors.Is(readErr, ErrReply) || rep.Status != "TRANSACTION_NOT_FOUND" {
		result.Dispatch = "READ_ONLY"
		history := negativeCreateHistory(rep, result.TransactionID, first.selection.JournalGeneration)
		if action == "status" && history {
			if err := a.requireCurrentEnrollment(); err != nil {
				return finish("BINDING_NOT_CURRENT", err)
			}
			result.Journal = rep.Record
			return finish(rep.Status, readErr)
		}
		if readErr == nil && a.confirmSelection(ctx, first) != nil {
			return finish("BINDING_CHANGED_AFTER_INSPECTION", errSelection)
		}
		status, err := handleStatus(&result, rep, first.selection.JournalGeneration, readErr)
		if !history {
			result.readback = &bindingStatusSource{first, g, rep}
		}
		return finish(status, err)
	}
	if g.BindingResourceVersion != first.resourceVersion {
		return finish("BINDING_VERSION_CHANGED", errSelection)
	}
	rep, err = a.call(ctx, Request{Command: "current-proposal"}, nil, nil)
	if err != nil {
		return finish(terminalStatus(rep, "SOURCE_UNAVAILABLE"), err)
	}
	offer, err := a.buildOffer(first, rep)
	if err != nil {
		return finish("PROPOSAL_MISMATCH", err)
	}
	rep, err = a.call(ctx, req, nil, func() error {
		// The root Unix peer is connected. Recheck the named API object and
		// both clocks immediately before handing the signed bytes to it.
		if err := a.finalRead(ctx, first); err != nil {
			return err
		}
		if err := a.admit(first, g, offer); err != nil {
			return err
		}
		result.Dispatch = "SUBMISSION_ATTEMPTED"
		return nil
	})
	if result.Dispatch == "WITHHELD" {
		return finish("SUBMISSION_WITHHELD", err)
	}
	if err == nil && a.confirmSelection(ctx, first) != nil {
		return finish("BINDING_CHANGED_AFTER_SUBMISSION", errSelection)
	}
	return finish(handleStatus(&result, rep, first.selection.JournalGeneration, err))
}

func terminalStatus(r Reply, fallback string) string {
	if r.Status != "" {
		return r.Status
	}
	return fallback
}

func negativeCreateHistory(r Reply, id domain.UUID, generation domain.UInt64) bool {
	if r.Record == nil || r.Record.TransactionID != id || r.Record.Generation != generation || r.Record.CreateDispatch != journal.NotDispatched {
		return false
	}
	return r.Status == "RECONCILIATION_REQUIRED" && r.Record.State == journal.Pending ||
		r.Status == "CREATE_ABANDONED" && r.Record.State == journal.Abandoned
}

func handleStatus(result *BindingAgentResult, r Reply, generation domain.UInt64, err error) (string, error) {
	if negativeCreateHistory(r, result.TransactionID, generation) {
		return r.Status, err
	}
	if err != nil {
		return terminalStatus(r, "BROKER_OUTCOME_UNKNOWN"), err
	}
	switch r.Status {
	case "OWNED_OBSERVATION_PRESENT", "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN":
		if r.Record != nil && r.Record.TransactionID == result.TransactionID && r.Record.State == journal.Recorded &&
			r.Record.Generation > generation && r.Record.Generation-generation == 1 {
			result.Handle = r.Status
			return r.Status, nil
		}
	}
	return "BROKER_REPLY_INVALID", errDenied
}

// bindingAdmission runs under the broker lock before acquiring the journal.
// Its write callback repeats the named GET after the adapter's last inspection
// and uses the original elapsed cutoff. It must not reenter the journal.
func (b *broker) bindingAdmission(ctx context.Context, a *bindingAgent, req Request, historical bool) (func(context.Context, func() error) error, error) {
	first, err := a.read(ctx)
	if err != nil {
		return nil, errDenied
	}
	g, err := a.verifySelectionGrant(first, req)
	if err != nil || !a.current() {
		return nil, errDenied
	}
	if historical {
		// Exact journal replays can corroborate an unchanged selection after
		// status-only writes. ReconcileObservation never issues a backend write.
		return nil, nil
	}
	if first.resourceVersion != g.BindingResourceVersion {
		return nil, errDenied
	}
	reply, err := b.proposal(ctx, b.plan)
	if err != nil {
		return nil, err
	}
	offer, err := a.buildOffer(first, reply)
	if err != nil {
		return nil, errDenied
	}
	if err := a.admit(first, g, offer); err != nil {
		return nil, errDenied
	}
	return func(writeCtx context.Context, dispatch func() error) error {
		if err := a.finalRead(writeCtx, first); err != nil {
			return errDenied
		}
		if err := a.admit(first, g, offer); err != nil {
			return err
		}
		if err := dispatch(); err != nil {
			return err
		}
		// Journal sync can delay dispatch long enough for the Binding to change.
		if err := a.finalRead(writeCtx, first); err != nil {
			return errDenied
		}
		return a.admit(first, g, offer)
	}, nil
}
