// Package noderuntime serves the enrolled observation lifecycle.
package noderuntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	kjson "sigs.k8s.io/json"
)

var errDenied = errors.New("broker request denied")
var errWrongBoot = errors.New("target boot changed")

// Config is installed by the node administrator. Only public signer keys belong here.
type Config struct {
	SensorIdentity                                      *observation.BrokerSensorIdentity `json:",omitempty"`
	Version, Binding, Tenant, ClusterUID, ReleaseDigest string
	PrimaryUID, RecoveryUID                             uint32
	PrimaryKey, RecoveryKey                             []byte
	Enrollment                                          tetragon.Enrollment
	InitialGeneration, InitialFence, InitialRecovery    domain.UInt64
}

// Grant is signed by the authority for precisely one local binding and epoch.
// The broker derives RequestDigest from the authenticated grant bytes.
type AuthorizedOperation domain.OperationContext

type Grant struct {
	BindingSelectionDigest                                  string                   `json:",omitempty"`
	BindingResourceVersion                                  string                   `json:",omitempty"`
	OriginalCreate                                          *journal.CreateReference `json:",omitempty"`
	Version, Action, Binding, Tenant, ReleaseDigest, BootID string
	IntentRevision                                          uint64
	Operation                                               AuthorizedOperation
	NextEpoch                                               domain.UInt64
	LeaseUntil                                              time.Time
	BootFromNS, BootGrantUntilNS, BootLeaseUntilNS          int64
}

type Request struct {
	Command   string          `json:"command"`
	Grant     json.RawMessage `json:"grant,omitempty"`
	Signature []byte          `json:"signature,omitempty"`
}

type Reply struct {
	Readback     *BindingReadback           `json:"readback,omitempty"`
	BudgetDigest string                     `json:"budgetDigest,omitempty"`
	Scope        *journal.ObservationScope  `json:"journalScope,omitempty"`
	ProbeGap     *observation.ProbeGap      `json:"probeGap,omitempty"`
	Status       string                     `json:"status"`
	Record       *journal.Record            `json:"journal,omitempty"`
	Proposal     *planner.NodePlanData      `json:"proposal,omitempty"`
	Challenge    *observation.NodeChallenge `json:"challenge,omitempty"`
	MaxLeaseMS   int64                      `json:"maxLeaseMs,omitempty"`
	BootNS       int64                      `json:"bootNS,omitempty"`
	Snapshot     string                     `json:"backendSnapshot,omitempty"`
}

// BindingReadback is the original broker observation, distinct from a saved
// transaction and from the activation lease.
type BindingReadback struct {
	SelectionDigest string    `json:"selectionDigest"`
	ObservedAt      time.Time `json:"observedAt"`
	ValidUntil      time.Time `json:"validUntil"`
	BootUntilNS     int64     `json:"bootUntilNS"`
}

type observationPlan interface {
	BudgetDigest() string
	MaxLease() time.Duration
	WithCurrent(func(planner.NodePlanData) error) error
}

type broker struct {
	openBindingReader func() (*bindingAgent, error)
	mu                sync.Mutex
	prepareMu         sync.Mutex
	cfg               Config
	store             *journal.Durable
	backend           journal.ObservationBackend
	clock             func() (time.Time, int64, string, error)
	installed         func() bool
	prepare           func(context.Context, func(observation.NodeChallenge) error) (observationPlan, error)
	plan              observationPlan
	retire            context.CancelFunc
	planContext       context.Context
	lifetime          context.Context
}

// CanonicalGrant returns the JSON bytes covered by the domain-separated
// Ed25519 grant signature. It never issues a signature or opens a backend.
func CanonicalGrant(raw []byte) ([]byte, error) {
	if len(raw) > maxPacket {
		return nil, errDenied
	}
	var g Grant
	if issues, err := kjson.UnmarshalStrict(raw, &g); err != nil || len(issues) > 0 || g.Operation.RequestDigest != "" {
		return nil, errDenied
	}
	return json.Marshal(g)
}

func sum(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func verifySignedGrant(r Request, key ed25519.PublicKey) (Grant, error) {
	var g Grant
	if !signatures.ValidEd25519Key(key) || !ed25519.Verify(key, append([]byte("vetomesh/node-grant/v1\n"), r.Grant...), r.Signature) {
		return g, errDenied
	}
	issues, err := kjson.UnmarshalStrict(r.Grant, &g)
	canonical, marshalErr := json.Marshal(g)
	if err != nil || marshalErr != nil || len(issues) != 0 || !bytes.Equal(canonical, r.Grant) ||
		(g.BindingSelectionDigest == "") != (g.BindingResourceVersion == "") ||
		g.BindingSelectionDigest != "" && (g.Action != "activate" || !shaPattern.MatchString(g.BindingSelectionDigest) || len(g.BindingResourceVersion) > 256) {
		return Grant{}, errDenied
	}
	return g, nil
}

func (b *broker) grant(r Request, recovery bool) (Grant, error) {
	key := b.cfg.PrimaryKey
	if recovery {
		key = b.cfg.RecoveryKey
	}
	g, err := verifySignedGrant(r, key)
	if err != nil || g.Version != "v1alpha1" || g.Binding != b.cfg.Binding ||
		g.Tenant != b.cfg.Tenant || g.ReleaseDigest != b.cfg.ReleaseDigest || g.BootID != b.cfg.Enrollment.BootID || g.IntentRevision == 0 ||
		g.Operation.RequestDigest != "" || g.Operation.TargetSnapshotDigest == nil || *g.Operation.TargetSnapshotDigest != b.backend.SnapshotDigest() {
		return Grant{}, errDenied
	}
	switch g.Action {
	case "activate", "unload", "advance-fence":
		if recovery {
			return Grant{}, errDenied
		}
	case "suppress", "restore", "restore-initial-absence", "withdraw":
		if !recovery {
			return Grant{}, errDenied
		}
	case "abandon-create":
		if !recovery || g.OriginalCreate == nil || !shaPattern.MatchString(g.OriginalCreate.RequestDigest) {
			return Grant{}, errDenied
		}
	default:
		return Grant{}, errDenied
	}
	if g.OriginalCreate != nil && g.Action != "abandon-create" {
		return Grant{}, errDenied
	}
	g.Operation.RequestDigest = sum(r.Grant)
	if domain.OperationContext(g.Operation).Validate(g.method()) != nil || g.LeaseUntil.IsZero() || g.LeaseUntil.Location() != time.UTC ||
		g.BootFromNS <= 0 || g.BootGrantUntilNS <= g.BootFromNS || g.BootLeaseUntilNS < g.BootGrantUntilNS ||
		g.BootLeaseUntilNS-g.BootFromNS > int64(30*time.Minute) {
		return Grant{}, errDenied
	}
	start, _ := time.Parse(time.RFC3339Nano, string(g.Operation.RequestedAt))
	end, _ := time.Parse(time.RFC3339Nano, string(g.Operation.NotAfter))
	if g.LeaseUntil.Before(end) || g.LeaseUntil.Sub(start) > 30*time.Minute {
		return Grant{}, errDenied
	}
	return g, nil
}

func (g Grant) method() domain.Method {
	if g.Action == "activate" {
		return domain.MethodActivate
	}
	return domain.MethodUnload
}

func (b *broker) current(g Grant, leaseOnly bool, expiredAt *time.Time) error {
	if !b.installed() {
		return errDenied
	}
	now, elapsed, boot, err := b.clock()
	if err != nil || elapsed < g.BootFromNS {
		return journal.ErrClock
	}
	if boot != g.BootID {
		return errWrongBoot
	}
	if !now.Before(g.LeaseUntil) {
		*expiredAt = now
		return journal.ErrExpired
	}
	if elapsed >= g.BootLeaseUntilNS {
		return journal.ErrExpired
	}
	if g.Action == "activate" && b.cfg.Enrollment.Worker != nil {
		until := now.Add(time.Duration(g.BootLeaseUntilNS - elapsed))
		if g.LeaseUntil.After(until) {
			until = g.LeaseUntil
		}
		if !b.cfg.Enrollment.GuardsCover(now, until) {
			return errDenied
		}
	}
	start, _ := time.Parse(time.RFC3339Nano, string(g.Operation.RequestedAt))
	end, _ := time.Parse(time.RFC3339Nano, string(g.Operation.NotAfter))
	if !leaseOnly && !now.Before(end) {
		*expiredAt = now
		return journal.ErrExpired
	}
	if now.Before(start) || !leaseOnly && elapsed >= g.BootGrantUntilNS {
		return journal.ErrExpired
	}
	return nil
}

func (b *broker) matches(g Grant, p planner.NodePlanData) bool {
	issued, _ := time.Parse(time.RFC3339Nano, string(g.Operation.RequestedAt))
	if b.plan == nil || g.LeaseUntil.Sub(issued) > b.plan.MaxLease() || time.Duration(g.BootLeaseUntilNS-g.BootFromNS) > b.plan.MaxLease() {
		return false
	}
	e := b.cfg.Enrollment
	target := inventory.WorkloadKey(b.cfg.ClusterUID, e.NodeUID, e.BootID, e.PodUID, e.ContainerID)
	return p.Owner == e.Owner && p.Tenant == b.cfg.Tenant && p.Candidate.Target == target && p.Slot == "target" &&
		p.Candidate.ReleaseDigest == g.ReleaseDigest && p.Candidate.Effect == domain.Observe && p.Candidate.Scope == domain.NodeRuntime &&
		p.IntentRevision == g.IntentRevision && p.IntentDigest == *g.Operation.IntentDigest && p.PlanDigest == *g.Operation.PlanDigest &&
		p.NativePolicyDigest == sum(p.NativePolicy) && b.matchesWorkerPlan(p)
}

func (b *broker) matchesWorkerPlan(p planner.NodePlanData) bool {
	e := b.cfg.Enrollment
	if e.Worker == nil {
		return p.WorkerSnapshot == "" && p.SensorExecutableDigest == ""
	}
	now := time.Now().UTC()
	if !now.Before(p.ValidUntil) || !e.GuardsCover(now, p.ValidUntil) ||
		p.WorkerSnapshot != string(e.SnapshotDigest()) || b.cfg.SensorIdentity == nil || !e.WorkerSensor.Valid() ||
		p.SensorExecutableDigest != e.WorkerSensor.ExecutableDigest || p.SensorExecutableDigest != b.cfg.SensorIdentity.ExecutableDigest ||
		b.cfg.SensorIdentity.SocketDevice != e.WorkerSensor.SocketDevice || b.cfg.SensorIdentity.SocketInode != e.WorkerSensor.SocketInode ||
		p.Owner != e.Owner || p.Tenant != b.cfg.Tenant || p.Slot != "target" ||
		p.Candidate.Target != inventory.WorkloadKey(b.cfg.ClusterUID, e.NodeUID, e.BootID, e.PodUID, e.ContainerID) ||
		p.Candidate.ReleaseDigest != b.cfg.ReleaseDigest || p.Candidate.Effect != domain.Observe || p.Candidate.Scope != domain.NodeRuntime {
		return false
	}
	native, err := e.CompilePolicy()
	return err == nil && bytes.Equal(native, p.NativePolicy) && p.NativePolicyDigest == sum(native)
}

// The journal and adapter invoke this guard after the adapter's last read,
// immediately before the single owned write. Backend reads are gated too.
type guardedAdapter struct {
	journal.ObservationBackend
	check        func() error
	beforeCreate func(context.Context, func() error) error
}

func (b guardedAdapter) Inspect(ctx context.Context) (string, error) {
	if err := b.check(); err != nil {
		return "", err
	}
	return b.ObservationBackend.Inspect(ctx)
}
func (b guardedAdapter) Create(ctx context.Context, permit func() error) (string, error) {
	return b.ObservationBackend.Create(ctx, func() error {
		dispatch := func() error {
			if err := b.check(); err != nil {
				return err
			}
			return permit()
		}
		var err error
		if b.beforeCreate != nil {
			err = b.beforeCreate(ctx, dispatch)
		} else {
			err = dispatch()
		}
		if err != nil {
			return err
		}
		return b.check()
	})
}
func (b guardedAdapter) Remove(ctx context.Context, uid string, permit func() error) error {
	return b.ObservationBackend.Remove(ctx, uid, func() error {
		if err := permit(); err != nil {
			return err
		}
		if err := b.check(); err != nil {
			return err
		}
		return permit()
	})
}

func (b *broker) execute(ctx context.Context, r Request, recovery bool, emit func(Reply) error) (reply Reply, outcome error) {
	if r.Command == "prepare" || r.Command == "current-proposal" {
		if recovery || len(r.Grant) > 0 || len(r.Signature) > 0 {
			return Reply{}, errDenied
		}
		if r.Command == "current-proposal" {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.proposal(ctx, b.plan)
		}
		return b.preparePlan(ctx, emit)
	}
	g, err := b.grant(r, recovery)
	if err != nil {
		return Reply{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var expiredAt time.Time
	defer func() {
		if !expiredAt.IsZero() {
			if err := b.store.CheckpointObservedUTC(expiredAt); err != nil {
				reply, outcome = Reply{Status: "UNAVAILABLE"}, errors.Join(journal.ErrUncertain, err)
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return Reply{}, err
	}
	status := r.Command == "status"
	if !status && r.Command != "execute" {
		return Reply{}, errDenied
	}
	historical := status
	neverDispatched := false
	if g.Action == "activate" || !status && (g.Action == "unload" || g.Action == "withdraw") {
		rec, err := b.store.Status(g.Operation.TransactionID)
		if err == nil {
			historical = true
			neverDispatched = g.Action == "activate" && rec.CreateDispatch == journal.NotDispatched
		} else if !errors.Is(err, journal.ErrNotFound) {
			return Reply{}, err
		}
	}
	if !b.installed() {
		return Reply{}, errDenied
	}
	start, _ := time.Parse(time.RFC3339Nano, string(g.Operation.RequestedAt))
	end, _ := time.Parse(time.RFC3339Nano, string(g.Operation.NotAfter))
	if historical {
		end = g.LeaseUntil
	}
	if err := b.store.CheckAuthorizationTime(start, end); err != nil {
		if historical && errors.Is(err, journal.ErrExpired) {
			return Reply{Status: "ENFORCEMENT_EXPIRED"}, err
		}
		return Reply{}, err
	}
	if err := b.current(g, historical, &expiredAt); err != nil {
		if errors.Is(err, journal.ErrExpired) {
			return Reply{Status: "ENFORCEMENT_EXPIRED"}, err
		}
		return Reply{}, err
	}
	op := domain.OperationContext(g.Operation)
	lease := journal.ObservationLease{ReleaseDigest: g.ReleaseDigest, BootID: g.BootID, Until: g.LeaseUntil, BootUntilNS: g.BootLeaseUntilNS}
	if neverDispatched {
		rec, err := b.store.ReconcileObservation(ctx, b.backend, "node-primary", g.method(), op, lease)
		if err != nil {
			if errors.Is(err, journal.ErrReconcile) && rec.State == journal.Pending {
				return Reply{Status: "RECONCILIATION_REQUIRED", Record: &rec}, err
			}
			return Reply{}, err
		}
		return Reply{Status: "CREATE_ABANDONED", Record: &rec}, nil
	}
	switch g.Action {
	case "abandon-create":
		if status {
			return Reply{}, errDenied
		}
		permit := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return b.current(g, false, &expiredAt)
		}
		rec, advanced, err := b.store.AbandonObservationCreate(ctx, b.backend, *g.OriginalCreate, "node-primary", op, g.NextEpoch, permit)
		if err != nil {
			return Reply{}, err
		}
		if advanced {
			b.retirePlan()
		}
		return Reply{Status: "RECOVERY_EPOCH_RECORDED", Record: &rec}, nil
	case "suppress", "restore", "restore-initial-absence":
		if status {
			return Reply{}, errDenied
		}
		var err error
		permit := func() error { return b.current(g, false, &expiredAt) }
		switch g.Action {
		case "restore-initial-absence":
			err = b.store.RestoreInitialAbsence(ctx, b.backend, *op.TargetSnapshotDigest, op.FencingEpoch, *op.ExpectedGeneration, op.RecoveryEpoch, g.NextEpoch, permit)
		case "restore":
			err = b.store.RestoreObservation(ctx, b.backend, op.FencingEpoch, *op.ExpectedGeneration, op.RecoveryEpoch, g.NextEpoch, permit)
		default:
			err = b.store.SuppressObservation(*op.TargetSnapshotDigest, op.FencingEpoch, *op.ExpectedGeneration, op.RecoveryEpoch, g.NextEpoch)
		}
		if err != nil {
			return Reply{}, err
		}
		b.retirePlan()
		return Reply{Status: "RECOVERY_EPOCH_RECORDED"}, nil
	case "advance-fence":
		if status || g.NextEpoch <= op.FencingEpoch {
			return Reply{}, errDenied
		}
		if err := b.store.AdvanceScopedFence(*op.ExpectedGeneration, op.RecoveryEpoch, op.FencingEpoch, g.NextEpoch); err != nil {
			return Reply{}, err
		}
		b.retirePlan()
		return Reply{Status: "FENCE_RECORDED"}, nil
	}
	var beforeCreate func(context.Context, func() error) error
	if g.BindingSelectionDigest != "" {
		if b.openBindingReader == nil {
			return Reply{}, errDenied
		}
		reader, err := b.openBindingReader()
		if err != nil {
			return Reply{}, errDenied
		}
		defer reader.client.CloseIdleConnections()
		beforeCreate, err = b.bindingAdmission(ctx, reader, r, historical)
		if err != nil {
			return Reply{}, err
		}
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !recovery && !historical {
			if b.plan == nil {
				return errDenied
			}
			if err := b.plan.WithCurrent(func(p planner.NodePlanData) error {
				if !b.matches(g, p) {
					return errDenied
				}
				return nil
			}); err != nil {
				return errDenied
			}
		}
		return b.current(g, historical, &expiredAt)
	}
	if err := guard(); err != nil {
		if historical && errors.Is(err, journal.ErrExpired) {
			return Reply{Status: "ENFORCEMENT_EXPIRED"}, err
		}
		return Reply{}, err
	}
	peer := "node-primary"
	if recovery {
		peer = "node-recovery"
	}
	backend := b.backend
	if recovery && g.Action == "withdraw" && b.cfg.Enrollment.Worker != nil {
		worker, ok := backend.(interface {
			independentWithdrawal() journal.ObservationBackend
		})
		if !ok {
			return Reply{}, errDenied
		}
		backend = worker.independentWithdrawal()
	}
	adapter := guardedAdapter{ObservationBackend: backend, check: guard, beforeCreate: beforeCreate}
	var rec journal.Record
	publishReadback := status && !recovery && g.Action == "activate" && g.BindingSelectionDigest != ""
	var started, observed time.Time
	var startedNS, observedNS int64
	if publishReadback {
		var boot string
		started, startedNS, boot, err = b.clock()
		publishReadback = err == nil && boot == g.BootID && startedNS >= g.BootFromNS
	}
	if historical {
		rec, err = b.store.ReconcileObservation(ctx, adapter, peer, g.method(), op, lease)
	} else {
		rec, err = b.store.ObserveLeased(ctx, adapter, peer, g.method(), op, lease)
	}
	if err != nil {
		if rec.TransactionID != "" {
			return Reply{Status: "RECONCILIATION_REQUIRED", Record: &rec}, err
		}
		return Reply{}, err
	}
	if publishReadback {
		var boot string
		observed, observedNS, boot, err = b.clock()
		publishReadback = err == nil && boot == g.BootID && observedNS >= startedNS && !observed.UTC().Before(started.UTC())
	}
	if err := guard(); err != nil {
		if historical && errors.Is(err, journal.ErrExpired) {
			return Reply{Status: "ENFORCEMENT_EXPIRED", Record: &rec}, err
		}
		return Reply{Status: "CURRENT_EVIDENCE_UNAVAILABLE", Record: &rec}, err
	}
	state := "OWNED_OBSERVATION_ABSENT"
	var planUntil time.Time
	if g.method() == domain.MethodActivate {
		state = "OWNED_OBSERVATION_PRESENT"
		if historical {
			if b.plan == nil || b.plan.WithCurrent(func(p planner.NodePlanData) error {
				if !b.matches(g, p) {
					return errDenied
				}
				planUntil = p.ValidUntil
				return nil
			}) != nil {
				state = "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN"
			}
		}
	}
	result := Reply{Status: state, Record: &rec}
	if publishReadback {
		at, bootNS, boot, err := b.clock()
		if err == nil && boot == g.BootID && bootNS >= observedNS && !at.UTC().Before(observed.UTC()) {
			// Start the window before backend inspection. Later current-plan
			// checks cannot turn an old inspection into a fresh observation.
			delta := min(started.UTC().Add(5*time.Second).Sub(at.UTC()), time.Duration(startedNS+int64(5*time.Second)-bootNS),
				g.LeaseUntil.Sub(at), time.Duration(g.BootLeaseUntilNS-bootNS))
			if !planUntil.IsZero() {
				delta = min(delta, planUntil.Sub(at))
			}
			if delta > 0 && ctx.Err() == nil && b.installed() {
				result.Readback = &BindingReadback{g.BindingSelectionDigest, observed.UTC(), at.UTC().Add(delta), bootNS + int64(delta)}
			}
		}
	}
	return result, nil
}

// retirePlan is called with b.mu held. Cancel acquisitions as well as an
// already-published proposal, so a delayed result cannot undo recovery.
func (b *broker) retirePlan() {
	if b.retire != nil {
		b.retire()
	}
	b.retire, b.plan, b.planContext = nil, nil, nil
}

func (b *broker) preparePlan(ctx context.Context, emit func(Reply) error) (Reply, error) {
	if !b.prepareMu.TryLock() {
		return Reply{}, errDenied
	}
	defer b.prepareMu.Unlock()
	b.mu.Lock()
	if ctx.Err() != nil || !b.installed() {
		b.mu.Unlock()
		return Reply{}, errDenied
	}
	b.retirePlan()
	// A handshake has its own connection deadline. The retained plan has a
	// separate lifetime so closing the prepare client does not retire it.
	live, retire := context.WithCancel(b.lifetime)
	b.retire, b.planContext = retire, live
	b.mu.Unlock()
	issued := false
	defer func() {
		if !issued {
			b.mu.Lock()
			if b.planContext == live {
				b.retirePlan()
			}
			b.mu.Unlock()
		}
	}()
	stop := context.AfterFunc(ctx, retire)
	p, prepareErr := b.prepare(live, func(c observation.NodeChallenge) error {
		return emit(Reply{Status: "WAITING_FOR_RUNTIME", Challenge: &c})
	})
	if !stop() {
		retire()
		return Reply{}, errDenied
	}
	if prepareErr != nil {
		retire()
		var gap *observation.ProbeUnavailable
		if errors.As(prepareErr, &gap) {
			return Reply{Status: string(planner.CapabilitiesNotConfirmed), ProbeGap: &gap.Gap}, prepareErr
		}
		return Reply{}, prepareErr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if live.Err() != nil || b.planContext != live {
		return Reply{}, errDenied
	}
	reply, err := b.proposal(ctx, p)
	if err != nil {
		return Reply{}, err
	}
	b.plan = p
	issued = true
	return reply, nil
}

// The caller holds b.mu. The public copy can be reviewed and signed against
// this exact acquisition. The broker retains the only executable plan.
func (b *broker) proposal(ctx context.Context, p observationPlan) (Reply, error) {
	var data planner.NodePlanData
	if ctx.Err() != nil || b.planContext != nil && b.planContext.Err() != nil || p == nil ||
		p.WithCurrent(func(d planner.NodePlanData) error { data = d; return nil }) != nil ||
		!b.matchesWorkerPlan(data) {
		return Reply{}, errDenied
	}
	_, elapsed, boot, err := b.clock()
	if err != nil || boot != b.cfg.Enrollment.BootID || ctx.Err() != nil || !b.installed() {
		return Reply{}, errDenied
	}
	scope, err := b.store.ObservationScope()
	if err != nil {
		return Reply{}, err
	}
	return Reply{Status: "OBSERVATION_PROPOSED", Proposal: &data, Scope: &scope, BudgetDigest: p.BudgetDigest(), Snapshot: b.backend.SnapshotDigest(), BootNS: elapsed, MaxLeaseMS: p.MaxLease().Milliseconds()}, nil
}
