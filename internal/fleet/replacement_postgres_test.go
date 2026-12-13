package fleet_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/replacement"
)

const replacementCredential = "separately-enrolled-census-reader"

func repairID(i int) string { return fmt.Sprintf("0734bad1-4758-4e31-b80c-%012d", i) }

func runPostgresReplacement(t *testing.T, ctx context.Context, admin *sql.DB, adminDSN string) {
	t.Helper()
	migration, err := os.ReadFile("replacement.sql")
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, ctx, admin, string(migration))
	obs := login(t, ctx, admin, adminDSN, "tenant-a", false)
	other := login(t, ctx, admin, adminDSN, "tenant-b", false)
	name := func(dsn string) string {
		u, e := url.Parse(dsn)
		if e != nil {
			t.Fatal(e)
		}
		return u.User.Username()
	}
	for _, dsn := range []string{obs, other} {
		execSQL(t, ctx, admin, "GRANT SELECT ON vetomesh_fleet.published_replacements TO "+pq.QuoteIdentifier(name(dsn)))
	}
	execSQL(t, ctx, admin, "GRANT EXECUTE ON FUNCTION vetomesh_fleet.record_replacement(text,uuid,uuid,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bytea,bytea) TO "+pq.QuoteIdentifier(name(obs)))
	execSQL(t, ctx, admin, "GRANT EXECUTE ON FUNCTION vetomesh_fleet.publish_replacement(text,uuid,uuid,text,text,bigint,bigint,bigint,bytea,bytea) TO "+pq.QuoteIdentifier(name(obs)))
	dir, err := os.MkdirTemp("/tmp", "vtm-fr13-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	// The protected loader requires the test inputs to have a protected parent.
	file := func(n string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	marshal := func(value any) []byte {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv
	}
	originalKey, originalSign := key()
	successorKey, successorSign := key()
	vendorKey, vendorSign := key()
	censusKey, censusSign := key()
	var storageKey [32]byte
	if _, err := rand.Read(storageKey[:]); err != nil {
		t.Fatal(err)
	}
	source := inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "workload", Package: "workload", Architecture: "amd64", Distribution: "lab", Advisory: "FIXTURE-1"}
	ref := func(s string) string { return "registry.example/lab/workload@" + replacement.Digest([]byte(s)) }
	oldImage, newImage := ref("original manifest"), ref("fixed manifest")
	configOld, configNew := replacement.Digest([]byte("original config")), replacement.Digest([]byte("fixed config"))
	oldBuild := inventory.ComponentBuild{Digest: replacement.Digest([]byte("original executable")), BuildID: "original", PackageVersion: "1", State: domain.Affected}
	newBuild := inventory.ComponentBuild{Digest: replacement.Digest([]byte("fixed executable")), BuildID: "fixed", PackageVersion: "2", State: domain.Fixed, FixKind: "upstream", FixID: "repair-1"}
	vendor := func(image, config string, build inventory.ComponentBuild) []byte {
		payload := marshal(map[string]any{"version": "v1alpha1", "issuer": source.Issuer, "component": source.Component, "package": source.Package,
			"architecture": source.Architecture, "distribution": source.Distribution, "advisory": source.Advisory, "artifactKind": "linux-executable",
			"requestedImage": image, "configDigest": config, "notBefore": time.Now().UTC().Add(-time.Minute),
			"expiresAt": time.Now().UTC().Add(time.Minute), "builds": []inventory.ComponentBuild{build}})
		signature := ed25519.Sign(vendorSign, append([]byte("vetomesh-running-component-direct-image-v1\x00"), payload...))
		return marshal(map[string][]byte{"payload": payload, "signature": signature})
	}
	oldVendor, newVendor := vendor(oldImage, configOld, oldBuild), vendor(newImage, configNew, newBuild)
	scope := replacement.Scope{TenantID: "tenant-a", ClusterUID: repairID(1), DeploymentUID: repairID(2), WorkloadUID: repairID(3), TransitionID: repairID(4),
		Namespace: "repair", Workload: "application", Slot: "target", NodeUID: repairID(5), BootID: repairID(6),
		Generation: 5, WorkloadGeneration: 1, ControllerEpoch: 9, RecoveryEpoch: 3, ClockSkewMillis: 200, VendorScope: source, VendorKey: vendorKey, CensusKey: censusKey,
		Original:  replacement.Image{Reference: oldImage, ConfigDigest: configOld, VendorDigest: replacement.Digest(oldVendor), SourceKey: originalKey},
		Successor: replacement.Image{Reference: newImage, ConfigDigest: configNew, VendorDigest: replacement.Digest(newVendor), SourceKey: successorKey}}
	cidOld, cidNew := "containerd://"+strings.Repeat("a", 64), "containerd://"+strings.Repeat("b", 64)
	startedOld := time.Now().UTC().Add(-time.Minute)
	startedNew := startedOld.Add(35 * time.Second)
	var variant atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+replacementCredential || r.Method != "GET" {
			w.WriteHeader(403)
			return
		}
		v := variant.Load()
		newStage := v >= 3
		index, ref, cid, started := 0, oldImage, cidOld, startedOld
		if newStage {
			index, ref, cid, started = 1, newImage, cidNew, startedNew
		}
		typeMeta := func(kind, api string) map[string]any { return map[string]any{"kind": kind, "apiVersion": api} }
		meta := func(uid, name string) map[string]any {
			return map[string]any{"namespace": "repair", "name": name, "uid": uid, "resourceVersion": "rv-" + name}
		}
		owner := func(kind, uid, name string) []map[string]any {
			return []map[string]any{{"kind": kind, "apiVersion": "apps/v1", "uid": uid, "name": name, "controller": true}}
		}
		template := func(image string) map[string]any {
			return map[string]any{"containers": []any{map[string]string{"name": "target", "image": image}}}
		}
		set := func(i, replicas int, image string) map[string]any {
			obj := typeMeta("ReplicaSet", "apps/v1")
			m := meta(repairID(10+i), fmt.Sprintf("application-set%d", i))
			m["ownerReferences"] = owner("Deployment", scope.WorkloadUID, scope.Workload)
			obj["metadata"], obj["spec"] = m, map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]string{"app": "application"}},
				"template": map[string]any{"metadata": map[string]any{"labels": map[string]string{"app": "application"}}, "spec": template(image)}}
			return obj
		}
		pod := func(i int, container, image string, s time.Time) map[string]any {
			obj := typeMeta("Pod", "v1")
			m := meta(repairID(20+i), fmt.Sprintf("application-pod%d", i))
			m["ownerReferences"] = owner("ReplicaSet", repairID(10+i), fmt.Sprintf("application-set%d", i))
			m["labels"] = map[string]string{"app": "application"}
			p := template(image)
			p["nodeName"] = "node-lab"
			obj["metadata"], obj["spec"], obj["status"] = m, p, map[string]any{"phase": "Running", "containerStatuses": []map[string]any{
				{"name": "target", "imageID": image, "containerID": container, "ready": true, "restartCount": 0, "state": map[string]any{"running": map[string]any{"startedAt": s.Truncate(time.Second)}}}}}
			return obj
		}
		var out map[string]any
		switch r.URL.Path {
		case "/apis/apps/v1/namespaces/repair/deployments/application":
			out = typeMeta("Deployment", "apps/v1")
			m := meta(scope.WorkloadUID, scope.Workload)
			m["generation"] = 1 + index
			if v == 1 {
				m["uid"] = repairID(9)
			}
			out["metadata"] = m
			out["spec"] = map[string]any{"replicas": 1, "strategy": map[string]string{"type": "Recreate"}, "selector": map[string]any{"matchLabels": map[string]string{"app": "application"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]string{"app": "application"}}, "spec": template(ref)}}
			out["status"] = map[string]any{"observedGeneration": 1 + index, "availableReplicas": 1, "readyReplicas": 1}
		case "/apis/apps/v1/namespaces/repair/replicasets":
			out = typeMeta("ReplicaSetList", "apps/v1")
			out["metadata"] = map[string]string{"resourceVersion": "rs-list-rv"}
			if newStage {
				out["items"] = []any{set(0, 0, oldImage), set(1, 1, newImage)}
			} else {
				out["items"] = []any{set(0, 1, oldImage)}
			}
		case "/api/v1/namespaces/repair/pods":
			out = typeMeta("PodList", "v1")
			out["metadata"] = map[string]string{"resourceVersion": "pod-list-rv"}
			out["items"] = []any{pod(index, cid, ref, started)}
			if v == 2 {
				out["items"] = []any{}
			}
			if v == 4 {
				out["items"] = []any{pod(index, cid, ref, started), pod(0, cidOld, oldImage, startedOld)}
			}
		case "/api/v1/nodes/node-lab":
			out = typeMeta("Node", "v1")
			m := meta(scope.NodeUID, "node-lab")
			delete(m, "namespace")
			out["metadata"], out["status"] = m, map[string]any{"nodeInfo": map[string]string{"bootID": scope.BootID}}
		default:
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			return
		}
	}))
	defer server.Close()
	scope.APIKeyDigest = replacement.Digest(server.Certificate().RawSubjectPublicKeyInfo)
	scopeDigest, err := scope.Digest()
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, ctx, admin, "INSERT INTO vetomesh_fleet.enrollments SELECT $1,$2,oid::regrole,$3,$4,$5 FROM pg_roles WHERE rolname=$6",
		scope.TenantID, scope.DeploymentUID, scope.Generation, scope.ControllerEpoch, scope.RecoveryEpoch+1, name(obs))
	execSQL(t, ctx, admin, "INSERT INTO vetomesh_fleet.replacement_enrollments SELECT $1,$2,$3,oid::regrole,$4,$5 FROM pg_roles WHERE rolname=$6",
		scope.TenantID, scope.DeploymentUID, scope.TransitionID, scopeDigest, storageKey[:], name(obs))
	writerDB := database(t, obs)
	var deniedSQL *pq.Error
	_, err = writerDB.ExecContext(ctx, "SELECT verifier_secret FROM vetomesh_fleet.replacement_enrollments")
	if !errors.As(err, &deniedSQL) || deniedSQL.Code != "42501" {
		t.Fatalf("writer could read verifier secret: %v", err)
	}
	_, err = writerDB.ExecContext(ctx, "SELECT vetomesh_fleet.record_replacement($1,$2,$3,'ORIGINAL',$4,$5,$6,$7,$8,NULL,$9,$10,$11)",
		scope.TenantID, scope.DeploymentUID, scope.TransitionID, scopeDigest, scope.Generation, scope.ControllerEpoch, scope.RecoveryEpoch+1,
		[]byte("{}"), []byte("{}"), []byte("{}"), make([]byte, 32))
	if !errors.As(err, &deniedSQL) || deniedSQL.Code != "42501" {
		t.Fatalf("writer bypassed verifier MAC: %v", err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	pin := func(name string, raw []byte) map[string]string {
		return map[string]string{"path": file(name, raw), "digest": replacement.Digest(raw)}
	}
	config := file("operator.json", marshal(map[string]any{"Scope": scope, "KubeOrigin": server.URL,
		"KubeCA": pin("ca", ca), "KubeTokenPath": file("token", []byte(replacementCredential)),
		"OriginalVendor": pin("old-vendor", oldVendor), "SuccessorVendor": pin("fixed-vendor", newVendor),
		"CensusSigningKeyPath": file("census-seed", censusSign.Seed()), "StorageKeyPath": file("storage-key", storageKey[:])}))
	op := filepath.Join(dir, "vetomesh-operator")
	if out, err := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-mod=readonly", "-o", op, "../../cmd/vetomesh-operator").CombinedOutput(); err != nil {
		t.Fatalf("build operator: %v: %s", err, out)
	}
	cli := func(dsn string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, op, append([]string{"observe-replacement"}, args...)...)
		cmd.Env = append(os.Environ(), "VETOMESH_FLEET_DSN="+dsn)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("installed observe-replacement %s: %v: %s", args[0], err, out)
		}
		return out
	}
	measurement := func(kind replacement.Kind, at time.Time, window time.Duration) replacement.Evidence {
		image, build, cid, started, i := scope.Original, oldBuild, cidOld, startedOld, 0
		if kind == replacement.Successor {
			image, build, cid, started, i = scope.Successor, newBuild, cidNew, startedNew, 1
		}
		expires := at.Add(window)
		return replacement.Evidence{Version: "v1", ScopeDigest: scopeDigest, Kind: kind, AcquiredAt: at, PodName: fmt.Sprintf("application-pod%d", i), RuntimeStartedAt: started,
			StartLowerBootNS: int64(100+400*i) * int64(time.Millisecond), Result: &observation.RunningComponentResult{
				Scope: "RUNNING_EXECUTABLE_BACKING_ARTIFACT", State: build.State, Reason: "VERIFIED_RUNNING_COMPONENT", ExecutableDigest: build.Digest,
				VendorStatementDigest: image.VendorDigest, VendorScope: &scope.VendorScope, Build: &build, ObservedAt: &at, ExpiresAt: &expires,
				ImageEvidence: &observation.ObservedDirectComponentImage{Binding: "DIRECT_REQUEST_AND_RUNTIME_CONFIG", RequestedImage: image.Reference,
					RuntimeRequestedImage: image.Reference, KubernetesImageID: image.Reference, RuntimeImageRef: image.Reference, RuntimeConfigDigest: image.ConfigDigest, Platform: "linux/amd64"},
				Target: &observation.ObservedComponentTarget{TenantID: scope.TenantID, ClusterUID: scope.ClusterUID, NodeUID: scope.NodeUID, APIServerKey: scope.APIKeyDigest, BootID: scope.BootID,
					Slot: scope.Slot, PodUID: repairID(20 + i), ContainerID: cid, SandboxID: strings.Repeat(string(rune('d'+i)), 64), PID: int32(900 + i), StartTicks: uint64(10 + 40*i)},
			}}
	}
	seal := func(n string, e replacement.Evidence, key ed25519.PrivateKey) (string, []byte) {
		t.Helper()
		raw, err := replacement.Seal(e, key)
		if err != nil {
			t.Fatal(err)
		}
		return file(n, raw), raw
	}
	record := func(want, why, sub, sample, end string) fleet.ReplacementRecord {
		t.Helper()
		args := []string{sub, "--config", config, "--sample", sample}
		if end != "" {
			args = append(args, "--terminal", end)
		}
		var out struct {
			State, Reason string
			Record        fleet.ReplacementRecord
		}
		if err := json.Unmarshal(cli(obs, args...), &out); err != nil {
			t.Fatal(err)
		}
		if out.State != want || out.Reason != why {
			t.Fatalf("%s wanted %s/%s got %s/%s", sub, want, why, out.State, out.Reason)
		}
		return out.Record
	}
	stale, _ := seal("stale", measurement(replacement.Original, time.Now().UTC().Add(-15*time.Second), 5*time.Second), originalSign)
	record("HOLD", "ORIGINAL_ACQUISITION_WINDOW_EXPIRED", "original", stale, "")
	fresh := measurement(replacement.Original, time.Now().UTC().Add(-time.Second), 5*time.Second)
	sample, bytesOld := seal("old", fresh, originalSign)
	record("HOLD", "REPLACEMENT_CONFLICT_OR_FENCE_CHANGED", "original", sample, "")
	execSQL(t, ctx, admin, "UPDATE vetomesh_fleet.enrollments SET recovery_epoch=$1 WHERE tenant_id=$2 AND deployment_uid=$3", scope.RecoveryEpoch, scope.TenantID, scope.DeploymentUID)
	variant.Store(1)
	record("HOLD", "WORKLOAD_CONTROLLER_CHANGED", "original", sample, "")
	variant.Store(2)
	record("HOLD", "CENSUS_UNAVAILABLE_OR_AMBIGUOUS", "original", sample, "")
	variant.Store(0)
	record("HOLD", "MEASUREMENT_UNAVAILABLE", "original", sample+".absent", "")
	original := record("ORIGINAL_RECORDED", "", "original", sample, "")
	if original.Phase != replacement.Original || !original.DurableAt.Before(*fresh.Result.ExpiresAt) || original.DurableAt.Before(original.RecordedAt) {
		t.Fatal("original recording lost its acquisition window")
	}
	if wait := time.Until(*fresh.Result.ExpiresAt); wait > 0 {
		time.Sleep(wait + 15*time.Millisecond)
	}
	if replay := record("HISTORICAL_REPLAY", "", "original", sample, ""); !replay.RecordedAt.Equal(original.RecordedAt) {
		t.Fatal("old replay refreshed")
	}
	verified, err := replacement.Open(bytesOld, scope, replacement.Original)
	if err != nil {
		t.Fatal(err)
	}
	end, _ := seal("terminal", replacement.Evidence{Version: "v1", ScopeDigest: scopeDigest, Kind: replacement.Terminal, AcquiredAt: time.Now().UTC().Add(-time.Second),
		OriginalDigest: verified.Digest(), ExitUpperBootNS: 300 * int64(time.Millisecond)}, originalSign)
	freshNew := measurement(replacement.Successor, time.Now().UTC().Add(-time.Second), 8*time.Second)
	overlap := freshNew
	overlap.StartLowerBootNS = 299 * int64(time.Millisecond)
	bad, _ := seal("overlap", overlap, successorSign)
	record("HOLD", "OVERLAP_OR_UNORDERED_LIFETIMES", "complete", bad, end)
	fix, _ := seal("fixed", freshNew, successorSign)
	record("HOLD", "TERMINAL_OBSERVATION_UNAVAILABLE", "complete", fix, end+".absent")
	variant.Store(4)
	record("HOLD", "OVERLAP_OR_UNORDERED_LIFETIMES", "complete", fix, end)
	variant.Store(3)
	successor := record("REPLACEMENT_OBSERVED", "", "complete", fix, end)
	if successor.Phase != replacement.Successor || successor.Census.PreviousReplicaSet.UID != original.Census.ReplicaSet.UID {
		t.Fatal("wrong controller lineage")
	}
	server.Close()
	if replay := record("HISTORICAL_REPLAY", "", "complete", fix, end); !replay.RecordedAt.Equal(successor.RecordedAt) {
		t.Fatal("successor replay refreshed")
	}
	publicConfig := file("history.json", marshal(map[string]any{"Scope": scope}))
	args := []string{"history", "--config", publicConfig}
	var records []fleet.ReplacementRecord
	if err := json.Unmarshal(cli(obs, args...), &records); err != nil || len(records) != 2 {
		t.Fatalf("history: %d %v", len(records), err)
	}
	if err := json.Unmarshal(cli(other, args...), &records); err != nil || len(records) != 0 {
		t.Fatal("foreign tenant saw replacement history")
	}
	// A semantically identical envelope with changed bytes is a damaged
	// archive. Historical replay must detect the damage before comparing inputs.
	execSQL(t, ctx, admin, "UPDATE vetomesh_fleet.replacement_history SET sample=sample || decode('20','hex') WHERE tenant_id=$1 AND deployment_uid=$2 AND phase='ORIGINAL'", scope.TenantID, scope.DeploymentUID)
	record("HOLD", "EVIDENCE_AUTHENTICATION_FAILED", "original", sample, "")
	execSQL(t, ctx, admin, "UPDATE vetomesh_fleet.replacement_history SET sample=$1,publication=$2 WHERE tenant_id=$3 AND deployment_uid=$4 AND phase='ORIGINAL'", verified.Raw(), []byte("{}"), scope.TenantID, scope.DeploymentUID)
	broken := exec.CommandContext(ctx, op, append([]string{"observe-replacement"}, args...)...)
	broken.Env = append(os.Environ(), "VETOMESH_FLEET_DSN="+obs)
	if out, err := broken.Output(); err == nil || len(out) != 0 {
		t.Fatal("history published a corrupted proof")
	}
	record("HOLD", "EVIDENCE_AUTHENTICATION_FAILED", "original", sample, "")
	var rolloutRows int
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM vetomesh_fleet.decisions WHERE deployment_uid=$1", scope.DeploymentUID).Scan(&rolloutRows); err != nil || rolloutRows != 0 {
		t.Fatal("OBSERVE evidence wrote or changed fleet rollout state")
	}
}
