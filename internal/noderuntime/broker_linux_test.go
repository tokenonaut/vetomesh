package noderuntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
)

const fixtureBoot = "11111111-2222-4333-8444-555555555555"
const fixtureBinding = "aaaaaaaa-2222-4333-8444-555555555555"
const fixtureUID = "11111111-2222-4333-8444-bbbbbbbbbbbb"

func TestWorkerPrepareRequiresExactBackendPlanScope(t *testing.T) {
	f, _ := newWorkerBrokerFixture(t, 15*time.Second)
	if _, err := f.b.proposal(t.Context(), f.p); err != nil {
		t.Fatalf("matching enrollment rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		change func(*planner.NodePlanData)
	}{
		{"missing snapshot", func(p *planner.NodePlanData) { p.WorkerSnapshot = "" }},
		{"different snapshot", func(p *planner.NodePlanData) { p.WorkerSnapshot = sum([]byte("replacement")) }},
		{"different executable", func(p *planner.NodePlanData) { p.SensorExecutableDigest = sum([]byte("other tetragon")) }},
		{"validity beyond guard evidence", func(p *planner.NodePlanData) { p.ValidUntil = f.now.Add(time.Minute) }},
		{"reregistered target", func(p *planner.NodePlanData) { p.Candidate.Target.PodUID = "replacement" }},
		{"different policy", func(p *planner.NodePlanData) {
			p.NativePolicy = json.RawMessage(`{"other":"policy"}`)
			p.NativePolicyDigest = sum(p.NativePolicy)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := *f.p
			tc.change(&other.data)
			if _, err := f.b.proposal(t.Context(), &other); !errors.Is(err, errDenied) {
				t.Fatalf("worker proposed a plan for incompatible enrollment: %v", err)
			}
		})
	}
}

func newWorkerBrokerFixture(t *testing.T, guardDuration time.Duration) (*fixture, ed25519.PrivateKey) {
	t.Helper()
	api := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(api.Close)
	f := newFixture(t)
	e := &f.b.cfg.Enrollment
	e.NodeUID, e.PodUID, e.ContainerID = fixtureUID, fixtureBinding, "containerd://"+strings.Repeat("a", 64)
	e.SensorPodName, e.SensorPodUID = "sensor-pod", "eeeeeeee-2222-4333-8444-555555555555"
	e.SensorContainerID = "containerd://" + strings.Repeat("c", 64)
	e.WorkerSensor = &tetragon.WorkerSensorPins{ExecutableDigest: sum([]byte("running tetragon")), SocketDevice: 1, SocketInode: 2}
	e.Worker = &tetragon.WorkerProfile{
		Version: tetragon.WorkerProfileVersion, LocalHostname: "worker-1", NodeName: "worker-1", NodeHostnameLabel: "worker-1",
		WorkloadNamespace: "workloads", WorkloadPodName: "fixture-pod", WorkloadLabel: "worker-observe",
		WorkloadImage:   "repo.test/workload@sha256:" + strings.Repeat("a", 64),
		SensorNamespace: "sensors", SensorImage: "repo.test/tetragon@sha256:" + strings.Repeat("b", 64),
		APIOrigin: api.URL, APIServerKeyDigest: sum(api.Certificate().RawSubjectPublicKeyInfo),
		APICA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.WorkerGuards = &tetragon.WorkerScopeGuards{
		NodePolicyUID: "61000000-0000-4000-8000-000000000001", NodeBindingUID: "61000000-0000-4000-8000-000000000002",
		PodPolicyUID: "61000000-0000-4000-8000-000000000003", PodBindingUID: "61000000-0000-4000-8000-000000000004",
		PublicKey: pub, NotBefore: f.now.Add(-time.Minute), ValidUntil: f.now.Add(guardDuration),
	}
	statement, err := e.ScopeGuardStatement()
	if err != nil {
		t.Fatal(err)
	}
	e.WorkerGuards.Signature = ed25519.Sign(key, statement)
	f.b.cfg.SensorIdentity = &observation.BrokerSensorIdentity{
		ExecutableDigest: e.WorkerSensor.ExecutableDigest, SocketDevice: e.WorkerSensor.SocketDevice, SocketInode: e.WorkerSensor.SocketInode,
	}
	native, err := f.b.cfg.Enrollment.CompilePolicy()
	if err != nil {
		t.Fatal(err)
	}
	f.p.data.NativePolicy, f.p.data.NativePolicyDigest = native, sum(native)
	f.p.data.WorkerSnapshot = string(f.b.cfg.Enrollment.SnapshotDigest())
	f.p.data.SensorExecutableDigest = f.b.cfg.SensorIdentity.ExecutableDigest
	f.p.data.ValidUntil = f.now.Add(5 * time.Second)
	f.p.data.Candidate.Target = inventory.WorkloadKey(f.b.cfg.ClusterUID, e.NodeUID, e.BootID, e.PodUID, e.ContainerID)
	f.raw.snapshot = f.p.data.WorkerSnapshot
	return f, key
}

func TestWorkerSignedActivationLeaseRequiresBothGuardClockBounds(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wall, boot time.Duration
		status     string
	}{
		{"exact cutoff", 30 * time.Second, 30 * time.Second, "OWNED_OBSERVATION_PRESENT"},
		{"utc exceeds cutoff", 31 * time.Second, 30 * time.Second, "PERMISSION_DENIED"},
		{"boot budget exceeds cutoff", 30 * time.Second, 31 * time.Second, "PERMISSION_DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newWorkerBrokerFixture(t, 30*time.Second)
			g := f.grant("activate")
			g.LeaseUntil = f.now.Add(tc.wall)
			g.BootLeaseUntilNS = f.elapsed + int64(tc.boot)
			reply := roundtrip(t, f.b, signed(t, g, f.primary), false, uint32(os.Getuid()))
			if reply.Status != tc.status {
				t.Fatalf("want %s, got %+v", tc.status, reply)
			}
			if tc.status == "PERMISSION_DENIED" && (f.raw.reads != 0 || f.raw.writes != 0) {
				t.Fatal("invalid activation lease reached the backend")
			}
		})
	}
}

func TestWorkerGuardSignerIsIndependentOfBrokerRoles(t *testing.T) {
	f, _ := newWorkerBrokerFixture(t, time.Minute)
	cfg := f.b.cfg
	cfg.Version, cfg.PrimaryUID, cfg.RecoveryUID = "v1alpha1", 4100, 4200
	for _, tc := range []struct {
		name string
		role ed25519.PrivateKey
	}{
		{"independent", nil},
		{"primary alias", f.primary},
		{"recovery alias", f.recovery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := cfg
			guards := *cfg.Enrollment.WorkerGuards
			other.Enrollment.WorkerGuards = &guards
			if tc.role != nil {
				guards.PublicKey = tc.role.Public().(ed25519.PublicKey)
				wire, err := other.Enrollment.ScopeGuardStatement()
				if err != nil {
					t.Fatal(err)
				}
				guards.Signature = ed25519.Sign(tc.role, wire)
			}
			if err := other.Enrollment.Validate(); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(other)
			if err != nil {
				t.Fatal(err)
			}
			_, err = decodeConfiguration(raw)
			if tc.role == nil && err != nil || tc.role != nil && !errors.Is(err, errDenied) {
				t.Fatalf("unexpected broker configuration result: %v", err)
			}
		})
	}
}

func TestWorkerSignedWithdrawalUsesIndependentExactOwnerPath(t *testing.T) {
	f, guardSigner := newWorkerBrokerFixture(t, time.Minute)
	owner := &fixtureWorkerWithdrawal{fixtureBackend: f.raw, withdrawal: &fixtureExactWithdrawal{fixtureBackend: f.raw}}
	f.b.backend = owner
	uid := uint32(os.Getuid())
	activate := signed(t, f.grant("activate"), f.primary)
	if got := roundtrip(t, f.b, activate, false, uid); got.Status != "OWNED_OBSERVATION_PRESENT" || got.Record == nil || got.Record.Generation != 1 || owner.withdrawal.removedUID != "" {
		t.Fatal(got)
	}
	e := &f.b.cfg.Enrollment
	e.WorkerGuards.NotBefore, e.WorkerGuards.ValidUntil = f.now.Add(-2*time.Minute), f.now.Add(-time.Minute)
	statement, err := e.ScopeGuardStatement()
	if err != nil {
		t.Fatal(err)
	}
	e.WorkerGuards.Signature = ed25519.Sign(guardSigner, statement)
	withdraw := f.grant("withdraw")
	withdraw.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
	withdraw.Operation.IdempotencyKey = "worker-withdraw"
	*withdraw.Operation.ExpectedGeneration = 1
	if got := roundtrip(t, f.b, signed(t, withdraw, f.primary), false, uid); got.Status != "PERMISSION_DENIED" {
		t.Fatal(got)
	}
	if got := roundtrip(t, f.b, signed(t, withdraw, f.recovery), true, uid); got.Status != "OWNED_OBSERVATION_ABSENT" ||
		got.Record == nil || got.Record.Generation != 2 || owner.withdrawal.removedUID != fixtureUID || f.raw.uid != "" || f.raw.writes != 2 {
		t.Fatalf("independent exact owner withdrawal failed: %+v", got)
	}
}

type fixtureWorkerWithdrawal struct {
	*fixtureBackend
	withdrawal *fixtureExactWithdrawal
}

func (b *fixtureWorkerWithdrawal) independentWithdrawal() journal.ObservationBackend {
	return b.withdrawal
}

func (b *fixtureWorkerWithdrawal) Remove(context.Context, string, func() error) error {
	return errors.New("normal sensor path unavailable")
}

type fixtureExactWithdrawal struct {
	*fixtureBackend
	removedUID string
}

func (b *fixtureExactWithdrawal) Remove(ctx context.Context, uid string, permit func() error) error {
	if err := b.fixtureBackend.Remove(ctx, uid, permit); err != nil {
		return err
	}
	b.removedUID = uid
	return nil
}

type fixtureBackend struct {
	snapshot      string
	loseCreate    bool
	uid           string
	writes, reads int
	prewrite      func()
}

func (b *fixtureBackend) SnapshotDigest() string {
	if b.snapshot != "" {
		return b.snapshot
	}
	return sum([]byte("exact backend enrollment"))
}
func (b *fixtureBackend) Inspect(context.Context) (string, error) { b.reads++; return b.uid, nil }
func (b *fixtureBackend) Create(_ context.Context, permit func() error) (string, error) {
	if b.prewrite != nil {
		b.prewrite()
	}
	if err := permit(); err != nil {
		return "", err
	}
	b.writes++
	b.uid = fixtureUID
	if b.loseCreate {
		return "", context.DeadlineExceeded
	}
	return b.uid, nil
}
func (b *fixtureBackend) Remove(_ context.Context, uid string, permit func() error) error {
	if uid != b.uid || uid == "" {
		return errDenied
	}
	if b.prewrite != nil {
		b.prewrite()
	}
	if err := permit(); err != nil {
		return err
	}
	b.writes++
	b.uid = ""
	return nil
}

type fixturePlan struct {
	budget string
	data   planner.NodePlanData
	live   bool
}

func (p *fixturePlan) BudgetDigest() string    { return p.budget }
func (p *fixturePlan) MaxLease() time.Duration { return 60 * time.Second }
func (p *fixturePlan) WithCurrent(use func(planner.NodePlanData) error) error {
	if !p.live {
		return errDenied
	}
	return use(p.data)
}

type fixture struct {
	b                 *broker
	p                 *fixturePlan
	raw               *fixtureBackend
	primary, recovery ed25519.PrivateKey
	now               time.Time
	elapsed           int64
	boot, dir         string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureAtGeneration(t, 0)
}

func newFixtureAtGeneration(t *testing.T, initial domain.UInt64) *fixture {
	t.Helper()
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	rpub, rsk, _ := ed25519.GenerateKey(rand.Reader)
	f := &fixture{primary: sk, recovery: rsk, dir: t.TempDir(), boot: fixtureBoot, elapsed: int64(time.Hour), now: time.Now().UTC()}
	if err := os.Chmod(f.dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(f.dir, fixtureBinding, initial, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := tetragon.Enrollment{Owner: "0123456789abcdef0123456789abcdef", BootID: f.boot, NodeUID: "node", PodUID: "pod", ContainerID: "container"}
	cfg := Config{Tenant: "tenant", Binding: fixtureBinding, ReleaseDigest: sum([]byte("release")), ClusterUID: "cluster", PrimaryKey: pub, RecoveryKey: rpub, Enrollment: e}
	f.raw = &fixtureBackend{}
	native, err := tetragon.CompileObservationPolicy(e.Owner)
	if err != nil {
		t.Fatal(err)
	}
	f.p = &fixturePlan{live: true, data: planner.NodePlanData{Candidate: planner.Candidate{Target: inventory.WorkloadKey(cfg.ClusterUID, e.NodeUID, e.BootID, e.PodUID, e.ContainerID),
		ReleaseDigest: cfg.ReleaseDigest, Effect: domain.Observe, Scope: domain.NodeRuntime}, Tenant: cfg.Tenant, Owner: e.Owner, Slot: "target", IntentRevision: 1, IntentDigest: sum([]byte("intent")),
		PlanDigest: sum([]byte("plan")), NativePolicy: native, NativePolicyDigest: sum(native)}}
	f.b = &broker{cfg: cfg, store: j, backend: f.raw, installed: func() bool { return true }, clock: func() (time.Time, int64, string, error) { return f.now, f.elapsed, f.boot, nil }, plan: f.p, lifetime: t.Context()}
	t.Cleanup(func() { f.b.store.Close() })
	return f
}

func (f *fixture) grant(action string) Grant {
	gen := domain.UInt64(0)
	snapshot := f.raw.SnapshotDigest()
	op := domain.OperationContext{TransactionID: "bbbbbbbb-2222-4333-8444-555555555555", IdempotencyKey: "sample-activate", IntentDigest: &f.p.data.IntentDigest, PlanDigest: &f.p.data.PlanDigest,
		TargetSnapshotDigest: &snapshot, RequestedAt: domain.UtcTimestamp(f.now.Add(-time.Second).Format(time.RFC3339Nano)), NotAfter: domain.UtcTimestamp(f.now.Add(20 * time.Second).Format(time.RFC3339Nano)),
		ExpectedGeneration: &gen, FencingEpoch: 1, MaxExecutionMS: 20000}
	return Grant{Version: "v1alpha1", Action: action, Binding: fixtureBinding, Tenant: "tenant", ReleaseDigest: f.b.cfg.ReleaseDigest, BootID: fixtureBoot, IntentRevision: 1, Operation: AuthorizedOperation(op), LeaseUntil: f.now.Add(45 * time.Second),
		BootFromNS: f.elapsed - int64(time.Second), BootGrantUntilNS: f.elapsed + int64(20*time.Second), BootLeaseUntilNS: f.elapsed + int64(45*time.Second)}
}

func (f *fixture) abandonCreate(original Request, id domain.UUID) Grant {
	g := f.grant("abandon-create")
	g.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
	g.Operation.IdempotencyKey = "abandon-create"
	g.OriginalCreate = &journal.CreateReference{TransactionID: id, RequestDigest: sum(original.Grant)}
	g.NextEpoch = 1
	return g
}
func signed(t *testing.T, g Grant, key ed25519.PrivateKey) Request {
	t.Helper()
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return Request{Command: "execute", Grant: raw, Signature: ed25519.Sign(key, append([]byte("vetomesh/node-grant/v1\n"), raw...))}
}

func roundtrip(t *testing.T, b *broker, r Request, recovery bool, uid uint32) Reply {
	t.Helper()
	path := filepath.Join(t.TempDir(), "b.sock")
	// Linux has a short sockaddr_un pathname. Abstract names are local to the fixture.
	path = "@vm77-" + sum([]byte(path))[7:39]
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.AcceptUnix()
		if err == nil {
			b.serveConn(t.Context(), c, uid, recovery)
		}
	}()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	raw, err := packet(c)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	var reply Reply
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestBrokerOwnedReceiptAndIndependentRecovery(t *testing.T) {
	f := newFixture(t)
	uid := uint32(os.Getuid())
	g := f.grant("activate")
	r := signed(t, g, f.primary)
	for _, bad := range []Reply{
		roundtrip(t, f.b, r, true, uid), roundtrip(t, f.b, r, false, uid+1),
		roundtrip(t, f.b, signed(t, g, f.recovery), false, uid),
	} {
		if bad.Status != "PERMISSION_DENIED" {
			t.Fatal(bad)
		}
	}
	if f.raw.reads != 0 || f.raw.writes != 0 {
		t.Fatal("untrusted request reached backend")
	}
	reply := roundtrip(t, f.b, r, false, uid)
	if reply.Status != "OWNED_OBSERVATION_PRESENT" || reply.Record == nil || reply.Record.Generation != 1 {
		t.Fatal(reply)
	}
	retry := roundtrip(t, f.b, r, false, uid)
	if retry.Record == nil || *retry.Record != *reply.Record || f.raw.writes != 1 {
		t.Fatal("duplicate activation", retry)
	}
	if err := f.b.store.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := journal.OpenDurable(f.dir, fixtureBinding)
	if err != nil {
		t.Fatal(err)
	}
	f.b.store = d
	f.b.plan = nil
	if got := roundtrip(t, f.b, r, false, uid); got.Record == nil || *got.Record != *reply.Record || got.Status != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" || f.raw.writes != 1 {
		t.Fatal("lost response replay changed state", got)
	}
	r.Command = "status"
	recovered := roundtrip(t, f.b, r, false, uid)
	if recovered.Status != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" || recovered.Record == nil || *recovered.Record != *reply.Record {
		t.Fatal(recovered)
	}
	suppress := f.grant("suppress")
	*suppress.Operation.ExpectedGeneration = 1
	suppress.NextEpoch = 1
	if got := roundtrip(t, f.b, signed(t, suppress, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	if got := roundtrip(t, f.b, r, false, uid); got.Status != "RECOVERY_SUPPRESSED" {
		t.Fatal(got)
	}
	remove := f.grant("withdraw")
	remove.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
	remove.Operation.IdempotencyKey = "withdraw"
	*remove.Operation.ExpectedGeneration = 1
	remove.Operation.RecoveryEpoch = 1
	if got := roundtrip(t, f.b, signed(t, remove, f.recovery), true, uid); got.Status != "OWNED_OBSERVATION_ABSENT" || got.Record == nil || got.Record.Generation != 2 || f.raw.writes != 2 {
		t.Fatal(got)
	}
}

func TestBrokerExpiryAndPrewriteDrift(t *testing.T) {
	for _, change := range []string{"boot", "expired", "queued-rotation", "scope", "long-lease", "different-plan"} {
		t.Run(change, func(t *testing.T) {
			f := newFixture(t)
			g := f.grant("activate")
			switch change {
			case "boot":
				f.boot = "different"
			case "expired":
				f.elapsed = g.BootGrantUntilNS
			case "queued-rotation":
				f.raw.prewrite = func() { f.b.installed = func() bool { return false } }
			case "scope":
				g.Tenant = "other"
			case "long-lease":
				g.LeaseUntil = f.now.Add(time.Minute)
			case "different-plan":
				other := sum([]byte("other"))
				g.Operation.PlanDigest = &other
			}
			_, err := f.b.execute(t.Context(), signed(t, g, f.primary), false, nil)
			if err == nil || f.raw.writes != 0 {
				t.Fatal("unapproved backend mutation")
			}
		})
	}
}

func TestBrokerRejectsAmbiguousGrantAndUnsignedJSON(t *testing.T) {
	f := newFixture(t)
	g := f.grant("activate")
	r := signed(t, g, f.primary)
	r.Grant = bytes.Replace(r.Grant, []byte(`"Action":"activate"`), []byte(`"Action":"unload","Action":"activate"`), 1)
	r.Signature = ed25519.Sign(f.primary, append([]byte("vetomesh/node-grant/v1\n"), r.Grant...))
	if _, err := f.b.grant(r, false); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
	r = signed(t, g, f.primary)
	r.Signature = nil
	if _, err := f.b.grant(r, false); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
}

func TestUnknownCreateReceiptCannotAdoptExternalHandle(t *testing.T) {
	f := newFixture(t)
	f.raw.loseCreate = true
	r := signed(t, f.grant("activate"), f.primary)
	first, err := f.b.execute(t.Context(), r, false, nil)
	if err == nil || first.Record == nil || first.Record.State != journal.Pending || first.Record.CreateDispatch != journal.PossiblyDispatched {
		t.Fatal("missing uncertain state", first, err)
	}
	for _, command := range []string{"execute", "status"} {
		r.Command = command
		_, err = f.b.execute(t.Context(), r, false, nil)
		if !errors.Is(err, journal.ErrReconcile) || f.raw.writes != 1 {
			t.Fatal("ambiguous create adopted or repeated", err)
		}
	}
	f.raw.uid = ""
	recover := f.abandonCreate(r, first.Record.TransactionID)
	if got, err := f.b.execute(t.Context(), signed(t, recover, f.recovery), true, nil); !errors.Is(err, journal.ErrReconcile) || got.Record != nil || f.raw.writes != 1 {
		t.Fatal("ambiguous create was recoverable from absence alone", got, err)
	}
}

func TestRestoreAfterAbandoningCreateAtNonzeroInitialGeneration(t *testing.T) {
	const initial = 5
	f := newFixtureAtGeneration(t, initial)
	uid := uint32(os.Getuid())
	grant := func(action string, epoch domain.UInt64) Grant {
		g := f.grant(action)
		*g.Operation.ExpectedGeneration = initial
		g.Operation.RecoveryEpoch = epoch
		return g
	}
	create := grant("activate", 0)
	original := signed(t, create, f.primary)
	f.raw.prewrite = func() { f.p.live = false }
	got := roundtrip(t, f.b, original, false, uid)
	if got.Record == nil || got.Record.State != journal.Pending || got.Record.CreateDispatch != journal.NotDispatched {
		t.Fatalf("missing never-dispatched create: %+v", got)
	}
	suppress := grant("suppress", 0)
	suppress.NextEpoch = 1
	if got := roundtrip(t, f.b, signed(t, suppress, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	recover := f.abandonCreate(original, create.Operation.TransactionID)
	*recover.Operation.ExpectedGeneration = initial
	recover.Operation.RecoveryEpoch, recover.NextEpoch = 1, 2
	if got := roundtrip(t, f.b, signed(t, recover, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" || got.Record == nil || got.Record.State != journal.Abandoned {
		t.Fatal(got)
	}
	restore := grant("restore", 2)
	restore.NextEpoch = 3
	request := signed(t, restore, f.recovery)
	f.raw.uid = fixtureUID
	if got := roundtrip(t, f.b, request, true, uid); got.Status != "RECONCILIATION_REQUIRED" {
		t.Fatalf("restored despite a foreign handle: %+v", got)
	}
	f.raw.uid = ""
	if got := roundtrip(t, f.b, request, true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatalf("initial generation with verified abandoned history stayed suppressed: %+v", got)
	}
	scope, err := f.b.store.ObservationScope()
	if err != nil || scope.Generation != initial || scope.Recovery != 3 || scope.Suppressed || scope.Pending || f.raw.writes != 0 {
		t.Fatalf("unexpected scope after read-only recovery: %+v, %v, %d writes", scope, err, f.raw.writes)
	}
}

func TestRecoveryWithdrawalRequiresOriginalBootAndHandle(t *testing.T) {
	f := newFixture(t)
	if _, err := f.b.execute(t.Context(), signed(t, f.grant("activate"), f.primary), false, nil); err != nil {
		t.Fatal(err)
	}
	g := f.grant("withdraw")
	g.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
	g.Operation.IdempotencyKey = "withdraw"
	*g.Operation.ExpectedGeneration = 1
	r := signed(t, g, f.recovery)
	f.boot = "other"
	if _, err := f.b.execute(t.Context(), r, true, nil); !errors.Is(err, errWrongBoot) {
		t.Fatal(err)
	}
	f.boot = fixtureBoot
	f.raw.uid = fixtureBinding
	if _, err := f.b.execute(t.Context(), r, true, nil); !errors.Is(err, journal.ErrReconcile) {
		t.Fatal(err)
	}
	if f.raw.writes != 1 || f.raw.uid != fixtureBinding {
		t.Fatal("removed foreign handle")
	}
}

func TestAuthenticatedUnknownRefreshRetiresPriorProposal(t *testing.T) {
	f := newFixture(t)
	b := f.b
	b.plan = nil
	b.prepare = func(context.Context, func(observation.NodeChallenge) error) (observationPlan, error) { return f.p, nil }
	if _, err := b.preparePlan(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	g := signed(t, f.grant("activate"), f.primary)
	start, release := make(chan struct{}), make(chan struct{})
	b.prepare = func(context.Context, func(observation.NodeChallenge) error) (observationPlan, error) {
		close(start)
		<-release
		return nil, &observation.ProbeUnavailable{Gap: observation.ProbeGap{Status: "UNKNOWN"}}
	}
	done := make(chan Reply, 1)
	go func() { v, _ := b.preparePlan(t.Context(), nil); done <- v }()
	<-start
	if _, err := b.preparePlan(t.Context(), nil); err == nil {
		t.Error("allowed concurrent prepare")
	}
	if _, err := b.execute(t.Context(), g, false, nil); err == nil {
		t.Error("old grant used during refresh")
	}
	close(release)
	v := <-done
	if v.ProbeGap == nil || v.Status != "CAPABILITIES_NOT_CONFIRMED" {
		t.Fatal(v)
	}
	if _, err := b.execute(t.Context(), g, false, nil); err == nil || f.raw.writes != 0 {
		t.Fatal("old proposal survived authenticated UNKNOWN")
	}
}

func TestRecoveryFencesInFlightAffirmativePrepare(t *testing.T) {
	f := newFixture(t)
	b := f.b
	start, release := make(chan struct{}), make(chan struct{})
	b.prepare = func(context.Context, func(observation.NodeChallenge) error) (observationPlan, error) {
		close(start)
		<-release
		return f.p, nil
	}
	done := make(chan error, 1)
	go func() { _, e := b.preparePlan(t.Context(), nil); done <- e }()
	<-start
	g := f.grant("suppress")
	g.NextEpoch = 1
	_, err := b.execute(t.Context(), signed(t, g, f.recovery), true, nil)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if e := <-done; e == nil || b.plan != nil {
		t.Fatal("suppression did not retire pending prepare")
	}
}

func TestIndependentRestoreMatchesJournalAcrossRestart(t *testing.T) {
	for _, mode := range []string{"active", "absent", "wrong", "missing", "unexpected", "pending", "snapshot"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			b := f.b
			f.raw.loseCreate = mode == "pending"
			_, err := b.execute(t.Context(), signed(t, f.grant("activate"), f.primary), false, nil)
			if (err != nil) != (mode == "pending") {
				t.Fatal(err)
			}
			gen := domain.UInt64(1)
			if mode == "pending" {
				gen = 0
			}
			if mode == "absent" || mode == "unexpected" {
				g := f.grant("withdraw")
				g.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
				g.Operation.IdempotencyKey = "withdraw"
				*g.Operation.ExpectedGeneration = gen
				if _, err := b.execute(t.Context(), signed(t, g, f.recovery), true, nil); err != nil {
					t.Fatal(err)
				}
				gen++
			}
			g := f.grant("suppress")
			g.NextEpoch = 1
			*g.Operation.ExpectedGeneration = gen
			if _, err := b.execute(t.Context(), signed(t, g, f.recovery), true, nil); err != nil {
				t.Fatal(err)
			}
			if err := b.store.Close(); err != nil {
				t.Fatal(err)
			}
			d, err := journal.OpenDurable(f.dir, fixtureBinding)
			if err != nil {
				t.Fatal(err)
			}
			b.store = d
			switch mode {
			case "wrong", "unexpected":
				f.raw.uid = fixtureBinding
			case "missing":
				f.raw.uid = ""
			case "snapshot":
				f.raw.snapshot = sum([]byte("another enrollment"))
			}
			restore := f.grant("restore")
			restore.NextEpoch = 2
			restore.Operation.RecoveryEpoch = 1
			*restore.Operation.ExpectedGeneration = gen
			v, err := b.execute(t.Context(), signed(t, restore, f.recovery), true, nil)
			if mode == "active" || mode == "absent" {
				if err != nil || v.Status != "RECOVERY_EPOCH_RECORDED" {
					t.Fatal(v, err)
				}
			} else if err == nil {
				t.Fatal("unwitnessed restoration", mode)
			}
		})
	}
}

func TestSecondBindFailureRejectsQueuedPrimary(t *testing.T) {
	f := newFixture(t)
	b := f.b
	b.cfg.PrimaryUID = uint32(os.Getuid())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready, queued := make(chan string, 1), make(chan struct{})
	secondFailure := errors.New("recovery address unavailable")
	open := func(path string, _ uint32) (*net.UnixListener, error) {
		if path == socketPath(true) {
			<-queued
			return nil, secondFailure
		}
		addr := "@vm77-" + sum([]byte(t.TempDir()))[7:39]
		l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: addr, Net: "unixpacket"})
		if err == nil {
			ready <- addr
		}
		return l, err
	}
	done := make(chan error, 1)
	go func() { done <- b.serveEndpoints(ctx, cancel, open) }()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: <-ready, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	g := f.grant("activate")
	raw, _ := json.Marshal(signed(t, g, f.primary))
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	close(queued)
	if !errors.Is(<-done, secondFailure) || ctx.Err() == nil {
		t.Fatal("failed startup remained live")
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := packet(c); err == nil {
		t.Fatal("partially started broker accepted request")
	}
	if _, err := b.store.Status(g.Operation.TransactionID); !errors.Is(err, journal.ErrNotFound) || f.raw.reads != 0 || f.raw.writes != 0 {
		t.Fatal("partial startup admitted", err)
	}
}

func TestSignedInitialAbsenceRestore(t *testing.T) {
	for _, mode := range []string{"pristine", "foreign", "pending", "changed-target"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			b := f.b
			if mode == "pending" {
				f.raw.loseCreate = true
				if _, err := b.execute(t.Context(), signed(t, f.grant("activate"), f.primary), false, nil); err == nil {
					t.Fatal("missing pending activation")
				}
				f.raw.uid = ""
			}
			suppress := f.grant("suppress")
			suppress.NextEpoch = 1
			if _, err := b.execute(t.Context(), signed(t, suppress, f.recovery), true, nil); err != nil {
				t.Fatal(err)
			}
			if err := b.store.Close(); err != nil {
				t.Fatal(err)
			}
			d, err := journal.OpenDurable(f.dir, fixtureBinding)
			if err != nil {
				t.Fatal(err)
			}
			b.store = d
			switch mode {
			case "foreign":
				f.raw.uid = fixtureUID
			case "changed-target":
				f.raw.snapshot = sum([]byte("replacement enrollment"))
			}
			before := f.raw.writes
			restore := f.grant("restore-initial-absence")
			restore.Operation.RecoveryEpoch = 1
			restore.NextEpoch = 2
			if _, err := b.execute(t.Context(), signed(t, restore, f.primary), true, nil); !errors.Is(err, errDenied) {
				t.Fatal("primary signed independent recovery", err)
			}
			ordinary := restore
			ordinary.Action = "restore"
			if _, err := b.execute(t.Context(), signed(t, ordinary, f.recovery), true, nil); err == nil {
				t.Fatal("ordinary restore bypassed witness")
			}
			r := signed(t, restore, f.recovery)
			v, err := b.execute(t.Context(), r, true, nil)
			if f.raw.writes != before {
				t.Fatal("restore changed backend")
			}
			if mode != "pristine" {
				if !errors.Is(err, journal.ErrReconcile) {
					t.Fatalf("expected unresolved scope, got %v", err)
				}
				f.raw.snapshot = *suppress.Operation.TargetSnapshotDigest
				if _, err := b.execute(t.Context(), signed(t, suppress, f.recovery), true, nil); err != nil {
					t.Fatal("original suppression was lost", err)
				}
				return
			}
			if err != nil || v.Status != "RECOVERY_EPOCH_RECORDED" {
				t.Fatal(v, err)
			}
			if _, err := b.execute(t.Context(), r, true, nil); err != nil {
				t.Fatal("exact restore replay", err)
			}
			b.plan = f.p
			g := f.grant("activate")
			g.Operation.RecoveryEpoch = 1
			if _, err := b.execute(t.Context(), signed(t, g, f.primary), false, nil); !errors.Is(err, journal.ErrStaleRecovery) {
				t.Fatal("previous epoch admitted", err)
			}
			g.Operation.RecoveryEpoch = 2
			if _, err := b.execute(t.Context(), signed(t, g, f.primary), false, nil); err != nil || f.raw.writes != 1 {
				t.Fatal("fresh activation", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = journal.OpenDurable(f.dir, fixtureBinding)
			if err != nil {
				t.Fatal("reopen after first activation", err)
			}
			b.store = d
			if record, err := b.store.Status(g.Operation.TransactionID); err != nil || record.Generation != 1 {
				t.Fatal("first activation was not durable", record, err)
			}
		})
	}
}
