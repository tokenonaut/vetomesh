package tetragon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	admission "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/types"
)

func workerEnrollment(s *httptest.Server) Enrollment {
	e := sampleEnrollment()
	e.WorkerSensor = &WorkerSensorPins{ExecutableDigest: "sha256:" + strings.Repeat("c", 64), SocketDevice: 1, SocketInode: 2}
	cert := s.Certificate()
	e.Worker = &WorkerProfile{
		Version: WorkerProfileVersion, LocalHostname: "worker-host", NodeName: "enrolled-node", NodeHostnameLabel: "node-label",
		WorkloadNamespace: "audit-fixture", WorkloadPodName: "only-workload", WorkloadLabel: "enrolled",
		WorkloadImage:   "registry.example/audit@sha256:" + strings.Repeat("a", 64),
		SensorNamespace: "audit-sensor", SensorImage: "registry.example/tetragon@sha256:" + strings.Repeat("b", 64),
		APIOrigin: s.URL, APIServerKeyDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo)),
		APICA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
	}
	return e
}

func TestWorkerEnrollmentCompilesFixedObservationAndBindsSnapshot(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	e := workerEnrollment(server)
	withScopeGuardFixture(t, &e, time.Now().UTC())
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	compiled, err := e.CompilePolicy()
	want := `{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicyNamespaced","metadata":{"name":"` + e.PolicyName() +
		`","namespace":"audit-fixture","annotations":{"vetomesh.security.example/observation-owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"spec":{"containerSelector":{"matchLabels":{"name":"target"}},"nodeSelector":{"matchLabels":{"kubernetes.io/hostname":"node-label","vetomesh.security.example/observe-worker":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"podSelector":{"matchLabels":{"vetomesh-observe":"enrolled","vetomesh.security.example/observe-workload":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"tracepoints":[{"event":"sys_enter_getpid","subsystem":"syscalls"}]}}`
	if err != nil || string(compiled) != want || e.PolicyName() == sampleEnrollment().PolicyName() {
		t.Fatalf("unexpected worker policy: %s (%v)", compiled, err)
	}
	original := e.SnapshotDigest()
	for _, change := range []struct {
		name string
		edit func(*Enrollment)
	}{
		{"origin", func(e *Enrollment) { e.Worker.APIOrigin = "https://api.example" }},
		{"CA", func(e *Enrollment) { e.Worker.APICA = []byte("different") }},
		{"SPKI", func(e *Enrollment) { e.Worker.APIServerKeyDigest = "sha256:" + strings.Repeat("c", 64) }},
		{"local hostname", func(e *Enrollment) { e.Worker.LocalHostname = "changed-host" }},
		{"node name", func(e *Enrollment) { e.Worker.NodeName = "changed-node" }},
		{"node selector", func(e *Enrollment) { e.Worker.NodeHostnameLabel = "changed-label" }},
		{"workload name", func(e *Enrollment) { e.Worker.WorkloadPodName = "changed-workload" }},
		{"namespace", func(e *Enrollment) { e.Worker.WorkloadNamespace = "changed-namespace" }},
		{"pod selector", func(e *Enrollment) { e.Worker.WorkloadLabel = "changed-label" }},
		{"workload image", func(e *Enrollment) { e.Worker.WorkloadImage = e.Worker.SensorImage }},
		{"sensor namespace", func(e *Enrollment) { e.Worker.SensorNamespace = "changed-sensor-namespace" }},
		{"sensor image", func(e *Enrollment) { e.Worker.SensorImage = e.Worker.WorkloadImage }},
		{"sensor UID", func(e *Enrollment) { e.SensorPodUID = "40000000-0000-4000-8000-000000000002" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			other := e
			profile := *e.Worker
			other.Worker = &profile
			change.edit(&other)
			if other.SnapshotDigest() == original {
				t.Fatal("changed enrollment retained its original snapshot")
			}
		})
	}
	e.SensorPodUID = "40000000-0000-4000-8000-000000000002"
	reenrolled, err := e.CompilePolicy()
	if err != nil || string(reenrolled) != want {
		t.Fatalf("sensor replacement changed the policy slot: %s (%v)", reenrolled, err)
	}
}

func TestLegacyObservationPolicyAndSnapshotRemainCompatible(t *testing.T) {
	e := sampleEnrollment()
	legacy, err := e.CompilePolicy()
	want := `{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicyNamespaced","metadata":{"name":"vm37-observe-ecdfcbe7bc628c8585b9bc4a","namespace":"vm37","annotations":{"vetomesh.security.example/observation-owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"spec":{"containerSelector":{"matchLabels":{"name":"target"}},"nodeSelector":{"matchLabels":{"kubernetes.io/hostname":"vm37-node"}},"podSelector":{"matchLabels":{"vetomesh-observe":"vm37"}},"tracepoints":[{"event":"sys_enter_getpid","subsystem":"syscalls"}]}}`
	if err != nil || string(legacy) != want {
		t.Fatalf("changed legacy policy: %s (%v)", legacy, err)
	}
	if got := e.SnapshotDigest(); got != "sha256:fc0910030c8df7f1b98d88f0443e9c669c58a2f6a0b70bad2b2f41071d45105d" {
		t.Fatalf("changed legacy snapshot: %s", got)
	}
}

func TestWorkerScopeGuardBindsIdentityAndSurvivesAttestationRenewal(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	e := workerEnrollment(server)
	now := time.Now().UTC()
	sign := withScopeGuardFixture(t, &e, now)
	if err := e.Validate(); err != nil || !e.GuardsCover(now, now.Add(10*time.Minute)) || e.GuardsCover(now, now.Add(16*time.Minute)) {
		t.Fatalf("unexpected scope-guard validity: %v", err)
	}
	snapshot := e.SnapshotDigest()
	e.WorkerGuards.ValidUntil = now.Add(20 * time.Minute)
	if err := e.Validate(); err == nil {
		t.Fatal("accepted a modified validity cutoff")
	}
	sign()
	if err := e.Validate(); err != nil || e.SnapshotDigest() != snapshot || !e.GuardsCover(now, now.Add(16*time.Minute)) {
		t.Fatalf("same-identity attestation renewal replaced ownership: %v", err)
	}
	e.WorkerGuards.PodBindingUID = "61000000-0000-4000-8000-000000000005"
	if err := e.Validate(); err == nil || e.SnapshotDigest() == snapshot {
		t.Fatal("guard replacement retained enrollment proof")
	}
}

func TestWorkerScopeGuardManifestReservesOnlyExistingUIDs(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	e := workerEnrollment(server)
	raw, err := e.ScopeGuardManifests()
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		APIVersion, Kind string
		Items            []json.RawMessage
	}
	if err := json.Unmarshal(raw, &list); err != nil || list.APIVersion != "v1" || list.Kind != "List" || len(list.Items) != 4 {
		t.Fatalf("unexpected admission objects: %s (%v)", raw, err)
	}
	for i, scope := range []struct {
		uid, reservation, subresource string
	}{
		{e.NodeUID, WorkerNodeReservationLabel, "nodes/status"},
		{e.PodUID, WorkerPodReservationLabel, "pods/ephemeralcontainers"},
	} {
		var policy admission.ValidatingAdmissionPolicy
		var binding admission.ValidatingAdmissionPolicyBinding
		if err := json.Unmarshal(list.Items[2*i], &policy); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(list.Items[2*i+1], &binding); err != nil {
			t.Fatal(err)
		}
		if policy.UID != "" || binding.UID != "" || binding.Spec.PolicyName != policy.Name || binding.Spec.MatchResources != nil ||
			len(binding.Spec.ValidationActions) != 1 || binding.Spec.ValidationActions[0] != admission.Deny ||
			policy.Spec.FailurePolicy == nil || *policy.Spec.FailurePolicy != admission.Fail || len(policy.Spec.Validations) != 2 {
			t.Fatalf("unsafe guard shape: %+v %+v", policy.Spec, binding.Spec)
		}
		match := policy.Spec.MatchConstraints
		if match == nil || len(match.ResourceRules) != 1 || len(match.ExcludeResourceRules) != 0 ||
			!strings.Contains(string(list.Items[2*i]), scope.subresource) {
			t.Fatalf("unexpected admission match constraints: %+v", match)
		}
		expression := policy.Spec.Validations[0].Expression
		retained := policy.Spec.Validations[1].Expression
		if !strings.Contains(expression, "request.operation == 'UPDATE'") ||
			!strings.Contains(expression, "oldObject.metadata.uid == "+fmt.Sprintf("%q", scope.uid)) ||
			!strings.Contains(expression, "object.metadata.uid == "+fmt.Sprintf("%q", scope.uid)) ||
			!strings.Contains(retained, "oldObject.metadata.labels") || !strings.Contains(retained, scope.reservation) {
			t.Fatalf("admission expression could transfer reservation: %q, %q", expression, retained)
		}
	}
}

func withScopeGuardFixture(t *testing.T, e *Enrollment, now time.Time) func() {
	t.Helper()
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.WorkerGuards = &WorkerScopeGuards{
		NodePolicyUID: "61000000-0000-4000-8000-000000000001", NodeBindingUID: "61000000-0000-4000-8000-000000000002",
		PodPolicyUID: "61000000-0000-4000-8000-000000000003", PodBindingUID: "61000000-0000-4000-8000-000000000004",
		PublicKey: pub, NotBefore: now.Add(-time.Minute), ValidUntil: now.Add(15 * time.Minute),
	}
	sign := func() {
		t.Helper()
		wire, err := e.ScopeGuardStatement()
		if err != nil {
			t.Fatal(err)
		}
		e.WorkerGuards.Signature = ed25519.Sign(secret, wire)
	}
	sign()
	return sign
}

func TestWorkerEnrollmentRejectsIncompleteIdentity(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	for _, invalid := range []struct {
		name string
		edit func(*WorkerProfile)
	}{
		{"unknown version", func(p *WorkerProfile) { p.Version = "unknown" }},
		{"namespace path", func(p *WorkerProfile) { p.WorkloadNamespace = "../other" }},
		{"node selector expression", func(p *WorkerProfile) { p.NodeHostnameLabel = "some,node" }},
		{"empty workload selector", func(p *WorkerProfile) { p.WorkloadLabel = "" }},
		{"mutable image", func(p *WorkerProfile) { p.WorkloadImage = "registry.example/audit:latest" }},
		{"non-HTTPS endpoint", func(p *WorkerProfile) { p.APIOrigin = "http://api.example" }},
		{"endpoint user info", func(p *WorkerProfile) { p.APIOrigin = "https://user@api.example" }},
		{"endpoint path", func(p *WorkerProfile) { p.APIOrigin = "https://api.example/version" }},
		{"endpoint query", func(p *WorkerProfile) { p.APIOrigin = "https://api.example?query=1" }},
		{"endpoint port", func(p *WorkerProfile) { p.APIOrigin = "https://api.example:65536" }},
		{"missing SPKI", func(p *WorkerProfile) { p.APIServerKeyDigest = "" }},
		{"missing CA", func(p *WorkerProfile) { p.APICA = nil }},
		{"malformed CA bundle", func(p *WorkerProfile) { p.APICA = append(p.APICA, []byte("trailing data")...) }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			e := workerEnrollment(server)
			invalid.edit(e.Worker)
			if err := e.Validate(); err == nil {
				t.Fatal("accepted incomplete worker enrollment")
			}
			if compiled, err := e.CompilePolicy(); err == nil || compiled != nil {
				t.Fatalf("compiled invalid worker enrollment: %s (%v)", compiled, err)
			}
		})
	}
}

func TestWorkerObservationRejectsIdentityDriftBeforeDispatch(t *testing.T) {
	for _, drift := range []string{"none", "wrong API key", "wrong API CA", "wrong API hostname", "API redirect", "node UID", "duplicate UID field", "duplicate node", "node pagination", "boot", "workload UID", "second workload", "workload image", "workload restart", "workload ephemeral", "sensor UID", "sensor image", "sensor container", "guard replaced", "guard warn", "guard stale", "guard changed during inspect", "expired guard", "withdraw drift", "withdraw lost sensor"} {
		t.Run(drift, func(t *testing.T) {
			e := sampleEnrollment()
			const policyUID = "51000000-0000-4000-8000-000000000022"
			const collection = "/apis/cilium.io/v1alpha1/namespaces/audit-fixture/tracingpoliciesnamespaced"
			var current *policy
			withdrawal := strings.HasPrefix(drift, "withdraw")
			writes, reads := 0, 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads++
				if got := r.Header.Get("Authorization"); got != "Bearer synthetic-token" {
					t.Errorf("missing scoped credential: %q", got)
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/apis/admissionregistration.k8s.io/v1/"):
					if withdrawal {
						t.Errorf("exact withdrawal consulted the guards: %s", r.URL)
					}
					guardDrift := drift
					if drift == "guard changed during inspect" && reads > 4 {
						guardDrift = "guard replaced"
					}
					serveScopeGuard(t, w, r, e, guardDrift)
				case r.Method == "GET" && r.URL.Path == "/api/v1/nodes":
					if withdrawal {
						t.Errorf("exact withdrawal consulted the target node list")
					}
					if drift == "API redirect" {
						http.Redirect(w, r, "/unexpected-redirect-destination", http.StatusTemporaryRedirect)
						return
					}
					if r.URL.Query().Get("labelSelector") != WorkerNodeReservationLabel+"="+e.Owner || r.URL.Query().Get("limit") != "2" {
						t.Error("unscoped node selection")
					}
					uid := e.NodeUID
					if drift == "node UID" {
						uid = e.PodUID
					}
					row := fmt.Sprintf(`{"metadata":{"name":"enrolled-node","uid":%q,"resourceVersion":"1","labels":{"kubernetes.io/hostname":"node-label","vetomesh.security.example/observe-worker":%q}},"status":{"nodeInfo":{"bootID":%q}}}`, uid, e.Owner, e.BootID)
					if drift == "duplicate UID field" {
						row = strings.Replace(row, `"uid":`, `"uid":"different", "uid":`, 1)
					}
					next := ""
					if drift == "node pagination" {
						next = "next"
					}
					if drift == "duplicate node" {
						row += "," + row
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"NodeList","metadata":{"resourceVersion":"1","continue":%q},"items":[%s]}`, next, row)
				case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/audit-fixture/pods":
					if withdrawal {
						t.Errorf("exact withdrawal consulted the deleted workload")
					}
					if r.URL.Query().Get("labelSelector") != WorkerPodReservationLabel+"="+e.Owner || r.URL.Query().Get("limit") != "2" {
						t.Error("unscoped workload selection")
					}
					uid, image := e.PodUID, e.Worker.WorkloadImage
					if drift == "workload UID" {
						uid = e.SensorPodUID
					}
					if drift == "workload image" {
						image = e.Worker.SensorImage
					}
					row := workerPodJSON("only-workload", "audit-fixture", uid, "target", e.ContainerID, e.Worker.WorkloadImage, image)
					if drift == "workload restart" {
						row = strings.Replace(row, `"restartCount":0`, `"restartCount":1`, 1)
					}
					if drift == "workload ephemeral" {
						row = strings.Replace(row, `"restartPolicy":"Never"`, `"restartPolicy":"Never","ephemeralContainers":[{"name":"debug"}]`, 1)
					}
					if drift == "second workload" {
						row += "," + row
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[%s]}`, row)
				case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/audit-sensor/pods/"+e.SensorPodName:
					if drift == "withdraw lost sensor" {
						w.WriteHeader(404)
						return
					}
					uid, cid, image := e.SensorPodUID, e.SensorContainerID, e.Worker.SensorImage
					switch drift {
					case "sensor UID":
						uid = e.PodUID
					case "sensor image":
						image = e.Worker.WorkloadImage
					case "sensor container":
						cid = e.ContainerID
					}
					io.WriteString(w, workerPodJSON(e.SensorPodName, "audit-sensor", uid, "tetragon", cid, e.Worker.SensorImage, image))
				case r.Method == "GET" && r.URL.Path == collection+"/"+e.PolicyName():
					if current == nil {
						w.WriteHeader(404)
						fmt.Fprintf(w, `{"kind":"Status","code":404,"reason":"NotFound","details":{"name":%q,"group":"cilium.io","kind":"tracingpoliciesnamespaced"}}`, e.PolicyName())
					} else {
						json.NewEncoder(w).Encode(current)
					}
				case r.Method == "POST" && r.URL.Path == collection:
					writes++
					p := new(policy)
					if err := json.NewDecoder(r.Body).Decode(p); err != nil {
						t.Error(err)
					}
					p.Metadata.UID, p.Metadata.ResourceVersion, p.Metadata.Generation = policyUID, "10", 1
					current = p
					w.WriteHeader(201)
					json.NewEncoder(w).Encode(p)
				case r.Method == "DELETE" && r.URL.Path == collection+"/"+e.PolicyName():
					writes++
					var body struct{ Preconditions map[string]string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Preconditions["uid"] != policyUID || body.Preconditions["resourceVersion"] != "10" {
						t.Errorf("unguarded deletion: %+v %v", body, err)
					}
					current = nil
					w.WriteHeader(200)
				default:
					t.Errorf("unexpected API operation %s %s", r.Method, r.URL)
					w.WriteHeader(500)
				}
			}))
			defer server.Close()
			e = workerEnrollment(server)
			switch drift {
			case "wrong API key":
				e.Worker.APIServerKeyDigest = "sha256:" + strings.Repeat("0", 64)
			case "wrong API CA":
				e.Worker.APICA = anotherWorkerCA(t)
			case "wrong API hostname":
				e.Worker.APIOrigin = strings.Replace(e.Worker.APIOrigin, "127.0.0.1", "localhost", 1)
			}
			guardAt := time.Now().UTC()
			if drift == "expired guard" || withdrawal {
				guardAt = guardAt.Add(-time.Hour)
			}
			withScopeGuardFixture(t, &e, guardAt)
			if withdrawal {
				current = manifest(e)
				current.Metadata.UID, current.Metadata.ResourceVersion, current.Metadata.Generation = policyUID, "10", 1
			}
			client, err := workerHTTPClient(*e.Worker)
			if err != nil {
				t.Fatal(err)
			}
			g := &guest{e: e, http: client, withdrawal: withdrawal, token: func() ([]byte, error) { return []byte("synthetic-token"), nil },
				bootID: func() (string, error) {
					if drift == "boot" {
						return e.NodeUID, nil
					}
					return e.BootID, nil
				}}
			o := &Observation{enrollment: e, checkIdentity: g.checkIdentity, getPolicy: g.getPolicy, request: g.request,
				readSensor: func(_ context.Context, p *policy) error {
					if p == nil {
						return policyState([]byte(`{}`), e.PolicyName(), "audit-fixture", nil)
					}
					return policyState([]byte(fmt.Sprintf(`{"policies":[{"name":%q,"namespace":"audit-fixture","domain":"k8s","state":"TP_STATE_ENABLED","mode":"TP_MODE_MONITOR_ONLY","sensors":["generic_tracepoint"]}]}`, e.PolicyName())), e.PolicyName(), "audit-fixture", p)
				}}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			permits := 0
			permit := func() error { permits++; return nil }
			if withdrawal {
				err := o.Remove(ctx, policyUID, permit)
				got, readErr := o.Inspect(ctx)
				if drift == "withdraw lost sensor" {
					if err == nil || readErr == nil || writes != 0 || permits != 0 {
						t.Fatalf("sensor loss resolved ownership: %q, %v, %v, %d writes", got, err, readErr, writes)
					}
				} else if err != nil || readErr != nil || got != "" || writes != 1 || permits != 1 {
					t.Fatalf("cannot withdraw exact owned policy after target drift: %q, %v, %v, %d writes", got, err, readErr, writes)
				}
				return
			}
			got, err := o.Create(ctx, permit)
			if drift != "none" {
				if err == nil || got != "" || writes != 0 || permits != 0 {
					t.Fatalf("drift reached dispatch: UID %q, err %v, %d writes, %d permits", got, err, writes, permits)
				}
				if strings.HasPrefix(drift, "wrong API") && reads != 0 {
					t.Fatalf("untrusted endpoint received %d authenticated requests", reads)
				}
				if drift == "API redirect" && reads != 5 {
					t.Fatalf("followed the API redirect: %d reads", reads)
				}
				return
			}
			if err != nil || got != policyUID || writes != 1 || permits != 1 {
				t.Fatalf("worker create: UID %q, err %v, %d writes, %d permits", got, err, writes, permits)
			}
			if got, err := o.Inspect(ctx); err != nil || got != policyUID {
				t.Fatalf("worker present: UID %q, err %v", got, err)
			}
			if err := o.Remove(ctx, e.PodUID, permit); err == nil || writes != 1 {
				t.Fatalf("foreign UID reached deletion: %v, %d writes", err, writes)
			}
			if err := o.Remove(ctx, policyUID, permit); err != nil || writes != 2 || permits != 2 {
				t.Fatalf("worker exact deletion: %v, %d writes, %d permits", err, writes, permits)
			}
			if got, err := o.Inspect(ctx); err != nil || got != "" {
				t.Fatalf("worker absent: UID %q, err %v", got, err)
			}
		})
	}
}

func workerPodJSON(name, ns, uid, slot, cid, declaredImage, imageID string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"1","labels":{"vetomesh-observe":"enrolled","vetomesh.security.example/observe-workload":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"spec":{"nodeName":"enrolled-node","restartPolicy":"Never","containers":[{"name":%q,"image":%q}]},"status":{"phase":"Running","containerStatuses":[{"name":%q,"ready":true,"restartCount":0,"state":{"running":{}},"containerID":%q,"imageID":%q}]}}`, name, ns, uid, slot, declaredImage, slot, cid, "docker-pullable://"+imageID)
}

func serveScopeGuard(t *testing.T, w http.ResponseWriter, r *http.Request, e Enrollment, drift string) {
	t.Helper()
	pin := e.WorkerGuards
	for i, guard := range e.scopeGuards() {
		if strings.HasSuffix(r.URL.Path, "/validatingadmissionpolicies/"+guard.policy.Name) {
			guard.policy.UID = types.UID([]string{pin.NodePolicyUID, pin.PodPolicyUID}[i])
			guard.policy.Generation, guard.policy.ResourceVersion = 1, "7"
			guard.policy.Status = admission.ValidatingAdmissionPolicyStatus{ObservedGeneration: 1, TypeChecking: &admission.TypeChecking{}}
			if drift == "guard stale" {
				guard.policy.Status.ObservedGeneration = 0
			}
			json.NewEncoder(w).Encode(guard.policy)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/validatingadmissionpolicybindings/"+guard.binding.Name) {
			guard.binding.UID = types.UID([]string{pin.NodeBindingUID, pin.PodBindingUID}[i])
			guard.binding.Generation, guard.binding.ResourceVersion = 1, "8"
			if drift == "guard replaced" {
				guard.binding.UID = types.UID(e.NodeUID)
			}
			if drift == "guard warn" {
				guard.binding.Spec.ValidationActions = []admission.ValidationAction{admission.Warn}
			}
			json.NewEncoder(w).Encode(guard.binding)
			return
		}
	}
	t.Errorf("unexpected guard path: %s", r.URL.Path)
	w.WriteHeader(404)
}

func anotherWorkerCA(t *testing.T) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}
