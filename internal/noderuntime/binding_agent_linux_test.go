package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

func TestReadRetainedProposalRequiresCurrentPrimaryScope(t *testing.T) {
	f := newFixture(t)
	r := Request{Command: "current-proposal"}
	reply, err := f.b.execute(t.Context(), r, false, nil)
	if err != nil || reply.Proposal == nil || reply.Proposal.PlanDigest != f.p.data.PlanDigest {
		t.Fatal(reply, err)
	}
	if _, err := f.b.execute(t.Context(), r, true, nil); err == nil {
		t.Fatal("proposal exposed on recovery socket")
	}
	f.p.live = false
	if _, err := f.b.execute(t.Context(), r, false, nil); err == nil {
		t.Fatal("retained stale proposal")
	}
}

type agentFixture struct {
	*fixture
	a                           *bindingAgent
	mu                          sync.Mutex
	uid, rv                     string
	approval                    string
	changedAfter                int
	reads                       int
	dropResponse                atomic.Bool
	replaceAfterStatus          atomic.Bool
	rotateEnrollmentAfterStatus atomic.Bool
	enrollmentChanged           atomic.Bool
	statusRequests              atomic.Int32
	submissions                 atomic.Int32
	status                      json.RawMessage
	statusPatch                 http.HandlerFunc
}

func (f *agentFixture) binding(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodPatch && f.statusPatch != nil {
		f.statusPatch(w, req)
		return
	}
	if req.Method != "GET" || req.URL.Path != "/apis/"+api.SchemeGroupVersion.String()+"/namespaces/policy/mitigationbindings/bind-one" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer readonly-token" {
		http.Error(w, "denied", 403)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	uid := f.uid
	if uid == "" {
		http.NotFound(w, req)
		return
	}
	if f.changedAfter > 0 && f.reads >= f.changedAfter {
		uid = fixtureBoot
	}
	c := f.a.cfg
	until := f.now.Add(55 * time.Second).Truncate(time.Second).Format(time.RFC3339)
	annotations := map[string]string{api.GroupName + "/pod-uid": c.PodUID, api.GroupName + "/deployment-generation": strconv.FormatUint(c.DesiredGeneration, 10), api.GroupName + "/binding-approval": f.approval}
	obj := map[string]any{"apiVersion": api.SchemeGroupVersion.String(), "kind": "MitigationBinding",
		"metadata": map[string]any{"namespace": c.Namespace, "name": c.Name, "uid": uid, "generation": c.BindingGeneration, "resourceVersion": f.rv, "annotations": annotations,
			"ownerReferences": []any{map[string]any{"kind": "MitigationDeployment", "apiVersion": api.SchemeGroupVersion.String(), "name": c.Deployment, "uid": c.DeploymentUID, "controller": true}}},
		"spec": map[string]any{"deploymentUID": c.DeploymentUID, "node": map[string]string{"node_uid": c.NodeUID, "cluster_uid": c.ClusterUID, "boot_id": c.BootID}, "intentDigest": f.p.data.IntentDigest, "targetSnapshotDigest": sum([]byte("central pod snapshot")),
			"scenarioDigest": c.ReleaseDigest, "variantID": "vm37", "adapterDigest": sum([]byte("adapter")), "authorization": map[string]string{"policy_id": c.ApprovalPolicy, "decision_id": fixtureUID, "decision_digest": sum([]byte("decision")), "expires_at": until},
			"adaptationScope": "NODE_RUNTIME", "notAfter": until, "fencingEpoch": "1", "recoveryEpoch": "0", "planDigest": sum([]byte("central approved plan")), "expectedGeneration": "0", "requiredEffect": "OBSERVE", "restartAllowed": false,
			"budgets": map[string]any{"max_programs": 1, "max_links": 1, "max_maps": 1, "max_map_bytes": "4096", "max_pinned_bytes": "4096", "max_events_per_second": "100", "max_event_bytes": 4096,
				"max_queue_bytes": "4096", "max_plugin_memory_bytes": "4096", "max_plugin_cpu_milli": 100, "max_decision_latency_micros": "1000", "on_exceeded": "REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS"}, "dependencyBindingUIDs": []string{}}}
	if f.status != nil {
		obj["status"] = f.status
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(obj)
}

func listenAgentFixture(t *testing.T, serve func(*net.UnixConn)) string {
	t.Helper()
	path := "@vm-binding-" + sum([]byte(t.TempDir()))[7:39]
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			serve(c)
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return path
}

func newAgentFixture(t *testing.T) *agentFixture {
	t.Helper()
	f := &agentFixture{fixture: newFixture(t), uid: fixtureBinding, rv: "21", approval: sum([]byte("posted decision"))}
	https := httptest.NewTLSServer(http.HandlerFunc(f.binding))
	t.Cleanup(https.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw})
	gen, fence := domain.UInt64(0), domain.UInt64(1)
	c := BindingAgentConfig{Version: "v1alpha1", Origin: https.URL, Token: "readonly-token", KubernetesCA: ca, PrimaryKey: f.b.cfg.PrimaryKey,
		Namespace: "policy", Name: "bind-one", BindingUID: fixtureBinding, Deployment: "deploy-one", DeploymentUID: fixtureUID, Tenant: f.b.cfg.Tenant,
		ClusterUID: "cccccccc-1111-4111-8111-111111111111", NodeUID: "dddddddd-1111-4111-8111-111111111111", PodUID: "eeeeeeee-1111-4111-8111-111111111111", BootID: fixtureBoot,
		ContainerID: "containerd://" + strings.Repeat("a", 64), Owner: f.b.cfg.Enrollment.Owner, ReleaseDigest: f.b.cfg.ReleaseDigest, ApprovalPolicy: "node-policy", CompatibilityID: "vm37-fixture",
		DesiredGeneration: 1, BindingGeneration: 1, Fence: &fence, Recovery: &gen, JournalGeneration: &gen}
	a, err := newBindingAgent(c)
	if err != nil {
		t.Fatal(err)
	}
	f.a = a
	// The broker opens its own TLS client and rereads the API. It does not
	// receive the agent's selection or reuse its HTTP connection.
	f.b.openBindingReader = func() (*bindingAgent, error) {
		reader, err := newBindingAgent(c)
		if err == nil {
			reader.clock = f.b.clock
			reader.current = func() bool { return true }
		}
		return reader, err
	}
	a.serverUID = uint32(os.Getuid())
	a.current = func() bool { return !f.enrollmentChanged.Load() }
	a.clock = f.b.clock
	t.Cleanup(a.client.CloseIdleConnections)
	f.b.cfg.ClusterUID = c.ClusterUID
	f.b.cfg.Enrollment.NodeUID = c.NodeUID
	f.b.cfg.Enrollment.PodUID = c.PodUID
	f.b.cfg.Enrollment.ContainerID = c.ContainerID
	f.p.data.Candidate.Target = inventory.WorkloadKey(c.ClusterUID, c.NodeUID, c.BootID, c.PodUID, c.ContainerID)
	f.p.data.Candidate.VariantID = "vm37"
	f.p.data.Candidate.CompatibilityID = c.CompatibilityID
	f.p.data.Candidate.Build.AdapterDigest = sum([]byte("adapter"))
	f.p.data.ValidUntil = f.now.Add(time.Minute)
	// The signer fixture supplies its own canonical ABI budget bytes.
	f.p.budget = sum([]byte(`{"max_decision_latency_micros":"1000","max_event_bytes":4096,"max_events_per_second":"100","max_links":1,"max_map_bytes":"4096","max_maps":1,"max_pinned_bytes":"4096","max_plugin_cpu_milli":100,"max_plugin_memory_bytes":"4096","max_programs":1,"max_queue_bytes":"4096","on_exceeded":"REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS"}`))
	f.b.prepare = func(_ context.Context, emit func(observation.NodeChallenge) error) (observationPlan, error) {
		f.mu.Lock()
		revision := f.a.cfg.DesiredGeneration
		f.mu.Unlock()
		for _, kind := range []string{"VMR2", "VMC1"} {
			if err := emit(observation.NodeChallenge{Kind: kind, IntentRevision: revision, IntentDigest: sum([]byte("fresh acquisition nonce"))}); err != nil {
				return nil, err
			}
		}
		return f.p, nil
	}
	// The production broker authenticates the Unix peer and owns the real private
	// journal. The forwarding peer can drop a reply only after the broker handled it.
	brokerPath := listenAgentFixture(t, func(conn *net.UnixConn) { f.b.serveConn(t.Context(), conn, uint32(os.Getuid()), false) })
	a.path = listenAgentFixture(t, func(c *net.UnixConn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		wire, err := packet(c)
		if err != nil {
			return
		}
		var req Request
		if json.Unmarshal(wire, &req) != nil {
			return
		}
		drop := req.Command == "execute" && f.dropResponse.Swap(false)
		if req.Command == "execute" {
			f.submissions.Add(1)
		}
		if req.Command == "status" {
			f.statusRequests.Add(1)
		}
		exchangePackets(t.Context(), brokerPath, uint32(os.Getuid()), wire, nil, func(reply []byte, _ Reply) error {
			if drop {
				return nil
			}
			if req.Command == "status" {
				if f.replaceAfterStatus.Swap(false) {
					f.mu.Lock()
					f.uid = fixtureBoot
					f.mu.Unlock()
				}
				if f.rotateEnrollmentAfterStatus.Swap(false) {
					f.enrollmentChanged.Store(true)
				}
			}
			_, err := c.Write(reply)
			return err
		})
	})
	return f
}

func (f *agentFixture) run(t *testing.T, action string, r Request) (BindingAgentResult, error) {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = f.a.run(t.Context(), action, bytes.NewReader(raw), &out)
	d := json.NewDecoder(&out)
	var last BindingAgentResult
	for {
		var next BindingAgentResult
		de := d.Decode(&next)
		if errors.Is(de, io.EOF) {
			break
		}
		if de != nil {
			t.Fatal(de)
		}
		last = next
	}
	return last, err
}

// Socket completion does not synchronize fixture counters with the broker goroutine.
func (f *agentFixture) backendCalls() (reads, writes int) {
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	return f.raw.reads, f.raw.writes
}

func (f *agentFixture) offered(t *testing.T) Grant {
	t.Helper()
	reply, err := f.run(t, "offer", Request{})
	if err != nil || reply.Status != "OBSERVATION_OFFERED" || reply.Offer == nil {
		t.Fatal(reply, err)
	}
	o := reply.Offer
	s := o.Selection.Spec
	if o.BindingResourceVersion != "21" || o.Selection.UID != fixtureBinding || s.TargetSnapshotDigest == o.BackendSnapshot || s.PlanDigest == o.LocalPlanDigest || o.Selection.Workload != f.p.data.Candidate.Target {
		t.Fatal("central/local scopes conflated", o)
	}
	g := f.grant("activate")
	g.BindingSelectionDigest = o.BindingSelectionDigest
	g.BindingResourceVersion = o.BindingResourceVersion
	g.Operation.TransactionID = o.TransactionID
	g.Operation.IdempotencyKey = o.IdempotencyKey
	return g
}

func TestBindingAgentLostReplyAndJournalReadback(t *testing.T) {
	f := newAgentFixture(t)
	grant := f.offered(t)
	req := signed(t, grant, f.primary)
	f.dropResponse.Store(true)
	got, err := f.run(t, "submit", req)
	_, writes := f.backendCalls()
	if err == nil || got.Status != "BROKER_OUTCOME_UNKNOWN" || got.Dispatch != "SUBMISSION_ATTEMPTED" || writes != 1 {
		t.Fatal(got, err, writes)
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
	f.mu.Lock()
	f.rv = "22"
	f.mu.Unlock()
	got, err = f.run(t, "submit", req)
	_, writes = f.backendCalls()
	if err != nil || got.Dispatch != "READ_ONLY" || got.Handle != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" || f.submissions.Load() != 1 || writes != 1 {
		t.Fatal(got, err)
	}
	got, err = f.run(t, "status", req)
	if err != nil || got.TransactionID != grant.Operation.TransactionID || got.Handle != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" {
		t.Fatal(got, err)
	}
}

func TestFinalBindingRecheckPersistsNeverDispatchedCreate(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	f.raw.prewrite = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.uid = fixtureBoot
	}
	request := signed(t, g, f.primary)
	if got, err := f.b.execute(t.Context(), request, false, nil); err == nil || got.Record == nil || got.Record.State != journal.Pending || f.raw.writes != 0 {
		t.Fatalf("expected a rejected final Binding check with a pending journal entry: %+v, %v, %d writes", got, err, f.raw.writes)
	}
	if err := f.b.store.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := journal.OpenDurable(f.dir, fixtureBinding)
	if err != nil {
		t.Fatal(err)
	}
	f.b.store = d
	pending, err := d.Status(g.Operation.TransactionID)
	if err != nil || pending.CreateDispatch != journal.NotDispatched {
		t.Fatalf("missing durable pre-dispatch evidence: %+v, %v", pending, err)
	}
	// Independent recovery remains available after losing the plan and Binding.
	f.b.plan = nil
	f.b.openBindingReader = nil
	recover := f.abandonCreate(request, g.Operation.TransactionID)
	uid := uint32(os.Getuid())
	for _, got := range []Reply{
		roundtrip(t, f.b, signed(t, recover, f.primary), true, uid),
		roundtrip(t, f.b, signed(t, recover, f.recovery), true, uid+1),
		roundtrip(t, f.b, signed(t, recover, f.recovery), false, uid),
	} {
		if got.Status != "PERMISSION_DENIED" {
			t.Fatal(got)
		}
	}
	for _, mode := range []string{"original transaction", "original digest", "fencing epoch", "recovery epoch", "generation", "foreign handle", "expired"} {
		t.Run(mode, func(t *testing.T) {
			bad := f.abandonCreate(request, g.Operation.TransactionID)
			switch mode {
			case "original transaction":
				bad.OriginalCreate.TransactionID = fixtureUID
			case "original digest":
				bad.OriginalCreate.RequestDigest = sum([]byte("different signed bytes"))
			case "fencing epoch":
				bad.Operation.FencingEpoch++
			case "recovery epoch":
				bad.Operation.RecoveryEpoch++
				bad.NextEpoch++
			case "generation":
				*bad.Operation.ExpectedGeneration++
			case "foreign handle":
				f.raw.uid = fixtureUID
				defer func() { f.raw.uid = "" }()
			case "expired":
				bad.BootGrantUntilNS = f.elapsed
			}
			got := roundtrip(t, f.b, signed(t, bad, f.recovery), true, uid)
			scope, err := f.b.store.ObservationScope()
			if err != nil || got.Status == "RECOVERY_EPOCH_RECORDED" || scope.Recovery != 0 || !scope.Pending || f.raw.writes != 0 {
				t.Fatalf("invalid recovery changed admission: %+v %+v %v, %d writes", got, scope, err, f.raw.writes)
			}
		})
	}
	recoveryRequest := signed(t, recover, f.recovery)
	got := roundtrip(t, f.b, recoveryRequest, true, uid)
	if got.Status != "RECOVERY_EPOCH_RECORDED" || got.Record == nil || got.Record.State != journal.Abandoned ||
		got.Record.TransactionID != pending.TransactionID || got.Record.CreateDispatch != pending.CreateDispatch || got.Record.Generation != pending.Generation || got.Record.Deadline != pending.Deadline || f.raw.writes != 0 {
		t.Fatalf("unexpected recovery: %+v, %d writes", got, f.raw.writes)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	f.b.store, err = journal.OpenDurable(f.dir, fixtureBinding)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := f.b.store.ObservationScope()
	if err != nil || scope.Recovery != 1 || scope.Generation != 0 || scope.Pending || scope.Suppressed {
		t.Fatalf("unexpected recovered scope: %+v, %v", scope, err)
	}
	reads := f.raw.reads
	if replay := roundtrip(t, f.b, recoveryRequest, true, uid); replay.Status != got.Status || replay.Record == nil || *replay.Record != *got.Record {
		t.Fatalf("recovery retry changed the original result: %+v", replay)
	}
	for _, command := range []string{"execute", "status"} {
		request.Command = command
		if got := roundtrip(t, f.b, request, false, uid); got.Status != "CREATE_ABANDONED" || got.Record == nil || got.Record.State != journal.Abandoned {
			t.Fatalf("original grant did not return terminal history: %+v", got)
		}
	}
	if f.raw.reads != reads || f.raw.writes != 0 {
		t.Fatal("terminal replays accessed the backend")
	}
	f.b.plan, f.raw.prewrite = f.p, nil
	fresh := f.grant("activate")
	fresh.Operation.RecoveryEpoch = 1
	fresh.Operation.TransactionID = fixtureUID
	originalKey := fresh.Operation.IdempotencyKey
	fresh.Operation.IdempotencyKey = g.Operation.IdempotencyKey
	if got := roundtrip(t, f.b, signed(t, fresh, f.primary), false, uid); got.Status != "CONFLICT" {
		t.Fatalf("reused a spent idempotency key: %+v", got)
	}
	fresh.Operation.IdempotencyKey = originalKey
	if got := roundtrip(t, f.b, signed(t, fresh, f.primary), false, uid); got.Status != "OWNED_OBSERVATION_PRESENT" || got.Record == nil || got.Record.Generation != 1 || f.raw.writes != 1 {
		t.Fatalf("fresh create did not advance generation: %+v, %d writes", got, f.raw.writes)
	}
}

func TestBindingIdentityChangingAcrossDispatchBoundaryPreventsCreate(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	// The raw broker first reads once at admission, then immediately before
	// arming. Replace the UID on the first read after the durable boundary.
	f.raw.prewrite = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.changedAfter = f.reads + 2
	}
	got, err := f.b.execute(t.Context(), signed(t, g, f.primary), false, nil)
	rec, statusErr := f.b.store.Status(g.Operation.TransactionID)
	if err == nil || statusErr != nil || got.Record == nil || rec.State != journal.Pending || rec.CreateDispatch != journal.PossiblyDispatched || f.raw.writes != 0 {
		t.Fatalf("changed Binding crossed the durable dispatch boundary: %+v %+v %v %v, %d writes", got, rec, err, statusErr, f.raw.writes)
	}
}

func TestBindingStatusRecoversNeverDispatchedEvidenceAfterLostReply(t *testing.T) {
	for _, change := range []string{"deleted", "replaced", "approval"} {
		t.Run(change, func(t *testing.T) {
			f := newAgentFixture(t)
			g := f.offered(t)
			req := signed(t, g, f.primary)
			f.raw.prewrite = func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				switch change {
				case "deleted":
					f.uid = ""
				case "replaced":
					f.uid = fixtureBoot
				case "approval":
					f.approval = sum([]byte("different approved selection"))
				}
			}
			f.dropResponse.Store(true)
			result, err := f.run(t, "submit", req)
			reads, writes := f.backendCalls()
			if err == nil || result.Status != "BROKER_OUTCOME_UNKNOWN" || f.submissions.Load() != 1 || writes != 0 {
				t.Fatal(result, err, f.submissions.Load(), writes)
			}
			uid := uint32(os.Getuid())
			for _, command := range []string{"status", "execute"} {
				status := req
				status.Command = command
				reply := roundtrip(t, f.b, status, false, uid)
				if reply.Status != "RECONCILIATION_REQUIRED" || reply.Record == nil || reply.Record.State != journal.Pending ||
					reply.Record.CreateDispatch != journal.NotDispatched || reply.Record.TransactionID != g.Operation.TransactionID || reply.Readback != nil {
					t.Fatalf("exact historical %s lost negative evidence: %+v", command, reply)
				}
			}
			got, err := f.run(t, "status", req)
			if err == nil || got.Status != "RECONCILIATION_REQUIRED" || got.Dispatch != "READ_ONLY" ||
				got.Handle != "UNKNOWN" || got.TransactionID != g.Operation.TransactionID || got.Journal == nil || got.Journal.CreateDispatch != journal.NotDispatched {
				t.Fatalf("binding-status lost exact evidence: %+v, %v", got, err)
			}
			changed := g
			changed.Operation.MaxExecutionMS--
			if got, _ := f.run(t, "status", signed(t, changed, f.primary)); got.Journal != nil || got.Handle != "UNKNOWN" {
				t.Fatalf("altered grant exposed evidence: %+v", got)
			}
			if got, _ := f.run(t, "status", signed(t, g, f.recovery)); got.Journal != nil || got.Handle != "UNKNOWN" {
				t.Fatalf("wrong signer exposed evidence: %+v", got)
			}
			result, err = f.run(t, "submit", req)
			finalReads, finalWrites := f.backendCalls()
			if err == nil || result.Dispatch != "WITHHELD" || f.submissions.Load() != 1 || finalReads != reads || finalWrites != 0 {
				t.Fatalf("historical read authorized a backend decision: %+v, %v", result, err)
			}
		})
	}
}

func TestBindingStatusWithholdsPositiveEvidenceWithoutLiveBinding(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	req := signed(t, g, f.primary)
	f.mu.Lock()
	f.uid = ""
	f.mu.Unlock()
	var statusCalls atomic.Int32
	f.a.path = listenAgentFixture(t, func(c *net.UnixConn) {
		defer c.Close()
		wire, err := packet(c)
		var r Request
		if err != nil || json.Unmarshal(wire, &r) != nil || r.Command != "status" {
			return
		}
		statusCalls.Add(1)
		reply, _ := json.Marshal(Reply{Status: "OWNED_OBSERVATION_PRESENT", Record: &journal.Record{TransactionID: g.Operation.TransactionID,
			State: journal.Recorded, Generation: 1, CreateDispatch: journal.PossiblyDispatched}})
		c.Write(reply)
	})
	got, err := f.run(t, "status", req)
	if err == nil || got.Status != "BINDING_UNAVAILABLE" || got.Handle != "UNKNOWN" || got.Journal != nil || statusCalls.Load() != 1 {
		t.Fatalf("reported a positive handle without the enrolled Binding: %+v, %v, %d status calls", got, err, statusCalls.Load())
	}
}

func TestBindingSubmitKeepsHistoryDiagnosticAndRechecksLiveBinding(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	req := signed(t, g, f.primary)
	f.raw.prewrite = func() { f.p.live = false }
	if got, err := f.run(t, "submit", req); err == nil || got.Status != "RECONCILIATION_REQUIRED" || got.Journal != nil {
		t.Errorf("submit exposed diagnostic history: %+v, %v", got, err)
	}
	for i := 0; i < 2; i++ {
		if got, err := f.run(t, "submit", req); err == nil || got.Status != "RECONCILIATION_REQUIRED" || got.Dispatch != "READ_ONLY" || got.Journal != nil {
			t.Errorf("repeat submit exposed diagnostic history: %+v, %v", got, err)
		}
	}
	if got, err := f.run(t, "status", req); err == nil || got.Status != "RECONCILIATION_REQUIRED" || got.Journal == nil || got.Journal.State != journal.Pending {
		t.Fatal(got, err)
	}
	recover := f.abandonCreate(req, g.Operation.TransactionID)
	if got := roundtrip(t, f.b, signed(t, recover, f.recovery), true, uint32(os.Getuid())); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	f.replaceAfterStatus.Store(true)
	if got, err := f.run(t, "submit", req); err == nil || got.Status != "BINDING_CHANGED_AFTER_INSPECTION" || got.Journal != nil {
		t.Errorf("submit accepted a historical result after its Binding changed: %+v, %v", got, err)
	}
	if got, err := f.run(t, "status", req); err != nil || got.Status != "CREATE_ABANDONED" || got.Journal == nil || got.Journal.State != journal.Abandoned || got.Handle != "UNKNOWN" {
		t.Fatal(got, err)
	}
	if f.submissions.Load() != 1 || f.raw.writes != 0 {
		t.Fatal("diagnostic reads repeated the original create")
	}
}

type enrollmentRotatingReader struct {
	io.Reader
	changed *atomic.Bool
}

func (r enrollmentRotatingReader) Read(p []byte) (int, error) {
	r.changed.Store(true)
	return r.Reader.Read(p)
}

func TestBindingStatusRechecksEnrollmentAroundNegativeReadback(t *testing.T) {
	for _, missingBinding := range []bool{false, true} {
		name := "live Binding"
		if missingBinding {
			name = "missing Binding"
		}
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t)
			g := f.offered(t)
			req := signed(t, g, f.primary)
			f.raw.prewrite = func() { f.p.live = false }
			if got := roundtrip(t, f.b, req, false, uint32(os.Getuid())); got.Status != "RECONCILIATION_REQUIRED" {
				t.Fatal(got)
			}
			if missingBinding {
				f.mu.Lock()
				f.uid = ""
				f.mu.Unlock()
			}
			wire, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			input := enrollmentRotatingReader{Reader: bytes.NewReader(wire), changed: &f.enrollmentChanged}
			got, err := f.a.reconcile(t.Context(), "status", input, nil)
			if err == nil || got.Journal != nil || f.statusRequests.Load() != 0 {
				t.Errorf("status reached broker after enrollment rotated while reading input: %+v, %v, %d calls", got, err, f.statusRequests.Load())
			}
			f.enrollmentChanged.Store(false)
			f.rotateEnrollmentAfterStatus.Store(true)
			if got, err := f.run(t, "status", req); err == nil || got.Journal != nil {
				t.Errorf("status exported history after enrollment rotated during readback: %+v, %v", got, err)
			}
		})
	}
}

func TestBindingAgentWithholdsChangedOrUnauthorizedSelection(t *testing.T) {
	for _, mode := range []string{"replacement", "late-replacement", "stale-rv", "stale-generation", "source", "unavailable-refresh", "mismatched-challenge", "grant", "signature", "deadline", "selection", "wrong-journal-generation", "recovery", "installation", "peer", "budgets", "new-workload"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			g := f.offered(t)
			key := f.primary
			switch mode {
			case "replacement":
				f.mu.Lock()
				f.uid = fixtureBoot
				f.mu.Unlock()
			case "late-replacement":
				f.mu.Lock()
				f.changedAfter = f.reads + 2
				f.mu.Unlock()
			case "stale-rv":
				f.mu.Lock()
				f.rv = "22"
				f.mu.Unlock()
			case "stale-generation":
				f.a.cfg.BindingGeneration = 2
			case "source":
				f.p.live = false
			case "unavailable-refresh":
				f.b.prepare = func(context.Context, func(observation.NodeChallenge) error) (observationPlan, error) {
					return nil, &observation.ProbeUnavailable{Gap: observation.ProbeGap{Status: "UNKNOWN", Missing: []string{"exact build"}}}
				}
				got, err := f.run(t, "offer", Request{})
				if err == nil || got.Gap == nil || got.Handle != "UNKNOWN" {
					t.Fatal(got, err)
				}
			case "mismatched-challenge":
				f.b.prepare = func(_ context.Context, emit func(observation.NodeChallenge) error) (observationPlan, error) {
					for _, kind := range []string{"VMR2", "VMC1"} {
						if err := emit(observation.NodeChallenge{Kind: kind, IntentRevision: 1, IntentDigest: sum([]byte(kind))}); err != nil {
							return nil, err
						}
					}
					return f.p, nil
				}
				got, err := f.run(t, "offer", Request{})
				if err == nil || got.Offer != nil {
					t.Fatal(got, err)
				}
				return
			case "grant":
				g.Operation.PlanDigest = &g.ReleaseDigest
			case "signature":
				key = f.recovery
			case "deadline":
				g.BootGrantUntilNS = f.elapsed
			case "selection":
				g.BindingSelectionDigest = sum([]byte("different binding"))
			case "wrong-journal-generation":
				f.a.cfg.JournalGeneration = new(domain.UInt64)
				*f.a.cfg.JournalGeneration = 9
			case "recovery":
				s := f.grant("suppress")
				s.NextEpoch = 1
				if _, err := f.b.execute(t.Context(), signed(t, s, f.recovery), true, nil); err != nil {
					t.Fatal(err)
				}
			case "installation":
				f.a.current = func() bool { return false }
			case "peer":
				f.a.serverUID++
			case "budgets":
				f.p.budget = sum([]byte("different selected variant budgets"))
			case "new-workload":
				f.p.data.Candidate.Target.ContainerID = "containerd://" + strings.Repeat("b", 64)
			}
			got, err := f.run(t, "submit", signed(t, g, key))
			if err == nil || got.Dispatch == "SUBMISSION_ATTEMPTED" || f.submissions.Load() != 0 || f.raw.writes != 0 {
				t.Fatal(got, err, f.submissions.Load(), f.raw.writes)
			}
		})
	}
}

func TestBindingAgentReportsObservedHandleAndRecovery(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	req := signed(t, g, f.primary)
	got, err := f.run(t, "submit", req)
	if err != nil || got.Status != "OWNED_OBSERVATION_PRESENT" || got.Handle != "OWNED_OBSERVATION_PRESENT" || got.Dispatch != "SUBMISSION_ATTEMPTED" || f.raw.writes != 1 {
		t.Fatal(got, err)
	}
	s := f.grant("suppress")
	s.NextEpoch = 1
	*s.Operation.ExpectedGeneration = 1
	if _, err := f.b.execute(t.Context(), signed(t, s, f.recovery), true, nil); err != nil {
		t.Fatal(err)
	}
	got, err = f.run(t, "submit", req)
	if err == nil || got.Status != "RECOVERY_SUPPRESSED" || got.Handle != "UNKNOWN" || got.Dispatch != "READ_ONLY" || f.raw.writes != 1 || f.submissions.Load() != 1 {
		t.Fatal(got, err)
	}
}

func TestRawPrimaryChecksBindingAtAdmissionAndWrite(t *testing.T) {
	for _, mode := range []string{"fresh", "stale-version", "replaced", "selection-digest", "changed-approval", "missing-reader", "late-version"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			g := f.offered(t)
			switch mode {
			case "stale-version":
				f.mu.Lock()
				f.rv = "22"
				f.mu.Unlock()
			case "replaced":
				f.mu.Lock()
				f.uid = fixtureBoot
				f.mu.Unlock()
			case "selection-digest":
				g.BindingSelectionDigest = sum([]byte("other approval"))
			case "changed-approval":
				f.mu.Lock()
				f.approval = sum([]byte("replacement approval"))
				f.mu.Unlock()
			case "missing-reader":
				f.b.openBindingReader = nil
			case "late-version":
				f.raw.prewrite = func() { f.mu.Lock(); f.rv = "22"; f.mu.Unlock() }
			}
			req := signed(t, g, f.primary)
			uid := uint32(os.Getuid())
			reply := roundtrip(t, f.b, req, false, uid)
			if mode != "fresh" {
				if f.raw.writes != 0 || reply.Status == "OWNED_OBSERVATION_PRESENT" {
					t.Fatal(reply, f.raw.writes)
				}
				record, err := f.b.store.Status(g.Operation.TransactionID)
				if mode == "late-version" && (err != nil || record.State != journal.Pending) {
					t.Fatal("lost pending intent", record, err)
				}
				if mode != "late-version" && !errors.Is(err, journal.ErrNotFound) {
					t.Fatal("stale request reached journal", err)
				}
				return
			}
			if reply.Status != "OWNED_OBSERVATION_PRESENT" || f.raw.writes != 1 {
				t.Fatal(reply, f.raw.writes)
			}
			f.mu.Lock()
			f.rv = "22"
			f.mu.Unlock()
			duplicate := roundtrip(t, f.b, req, false, uid)
			if duplicate.Status != "OWNED_OBSERVATION_PRESENT" || duplicate.Record == nil || *duplicate.Record != *reply.Record || f.raw.writes != 1 {
				t.Fatal(duplicate, f.raw.writes)
			}
			f.mu.Lock()
			f.uid = fixtureBoot
			f.mu.Unlock()
			if replaced := roundtrip(t, f.b, req, false, uid); replaced.Status == "OWNED_OBSERVATION_PRESENT" || f.raw.writes != 1 {
				t.Fatal(replaced)
			}
		})
	}
}
