package fleet

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/replacement"
)

func TestReplacementWaitsForDatabaseAdmissionClock(t *testing.T) {
	dsn := os.Getenv("VETOMESH_FLEET_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var lower, after time.Time
	if err := conn.QueryRowContext(ctx, "SELECT clock_timestamp() + interval '200 milliseconds'").Scan(&lower); err != nil {
		t.Fatal(err)
	}
	if err := waitReplacementClock(ctx, conn, lower); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&after); err != nil || after.Before(lower) {
		t.Fatalf("recording clock after wait = %v, lower bound = %v, error = %v", after, lower, err)
	}
}

func TestReplacementDatabaseClockAtBothEndsOfSkewBound(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := replacement.Admission{NotBeforeUS: base.Add(1800 * time.Millisecond).UnixMicro(), ExpiresUS: base.Add(3800 * time.Millisecond).UnixMicro()}
	skew := 200 * time.Millisecond
	for _, tc := range []struct {
		name                            string
		earliest, pg, started, finished time.Duration
		accepted                        bool
	}{
		{"behind at enrolled bound", 1850, 1850, 2050, 2060, true},
		{"ahead at enrolled bound", 2200, 2260, 2050, 2060, true},
		{"behind beyond enrolled bound", 1849, 1849, 2050, 2060, false},
		{"ahead beyond enrolled bound", 2200, 2261, 2050, 2060, false},
		{"post commit clock regressed", 2200, 2199, 2050, 2060, false},
		{"database cutoff is exclusive even with a current operator clock", 3700, 3800, 3600, 3610, false},
		{"in-window database sample", 3700, 3799, 3600, 3610, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offset := func(ms time.Duration) time.Time { return base.Add(ms * time.Millisecond) }
			got := replacementClockWithinCut(a, offset(tc.earliest), offset(tc.pg), offset(tc.started), offset(tc.finished), skew)
			if got != tc.accepted {
				t.Fatalf("database cut admissible = %t, want %t", got, tc.accepted)
			}
		})
	}
}

func TestReplacementAdmissionRetainsIndependentCensusAndSourceBounds(t *testing.T) {
	key := func(value byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(value), ed25519.SeedSize)))
	}
	original, successor, vendor, census := key(1), key(2), key(3), key(4)
	public := func(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }
	id := func(n int) string { return fmt.Sprintf("11111111-2222-4333-8444-%012d", n) }
	digest := func(s string) string { return replacement.Digest([]byte(s)) }
	oldRef := "registry.example/lab/workload@" + digest("old manifest")
	newRef := "registry.example/lab/workload@" + digest("new manifest")
	scope := replacement.Scope{
		TenantID: "lab", ClusterUID: id(1), DeploymentUID: id(2), WorkloadUID: id(3), TransitionID: id(4),
		Namespace: "lab", Workload: "deployment", Slot: "target", NodeUID: id(5), BootID: id(6), APIKeyDigest: digest("api"),
		Generation: 1, WorkloadGeneration: 1, ControllerEpoch: 1, ClockSkewMillis: 200,
		VendorScope: inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "app", Package: "app", Distribution: "lab", Architecture: "amd64", Advisory: "NOTICE-1"},
		VendorKey:   public(vendor), CensusKey: public(census),
		Original:  replacement.Image{Reference: oldRef, ConfigDigest: digest("old config"), VendorDigest: digest("old statement"), SourceKey: public(original)},
		Successor: replacement.Image{Reference: newRef, ConfigDigest: digest("new config"), VendorDigest: digest("new statement"), SourceKey: public(successor)},
	}
	pin, err := scope.Digest()
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                                               string
		sourceEnd, censusAt, censusEnd, wantStart, wantEnd time.Duration
	}{
		{"census remains valid on a slow database and expires conservatively", 8000, 2000, 4000, 1800, 3800},
		{"source interval is still conservative", 3000, 70, 4000, 200, 2800},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offset := func(ms time.Duration) time.Time { return base.Add(ms * time.Millisecond) }
			sourceExpires := offset(tc.sourceEnd)
			o := replacement.Evidence{Version: "v1", ScopeDigest: pin, Kind: replacement.Original, AcquiredAt: base, PodName: "deployment-old", RuntimeStartedAt: base.Add(-time.Minute), StartLowerBootNS: 100,
				Result: &observation.RunningComponentResult{
					Scope: "RUNNING_EXECUTABLE_BACKING_ARTIFACT", State: domain.Affected, Reason: "VERIFIED_RUNNING_COMPONENT", ObservedAt: &base, ExpiresAt: &sourceExpires,
					ExecutableDigest: digest("ELF"), VendorScope: &scope.VendorScope, VendorStatementDigest: scope.Original.VendorDigest,
					Build: &inventory.ComponentBuild{Digest: digest("ELF"), BuildID: "old", PackageVersion: "1", State: domain.Affected},
					Target: &observation.ObservedComponentTarget{TenantID: scope.TenantID, ClusterUID: scope.ClusterUID, APIServerKey: scope.APIKeyDigest, NodeUID: scope.NodeUID, BootID: scope.BootID,
						PodUID: id(7), Slot: scope.Slot, ContainerID: "containerd://" + strings.Repeat("b", 64), SandboxID: strings.Repeat("c", 64), PID: 10, StartTicks: 1},
					ImageEvidence: &observation.ObservedDirectComponentImage{Binding: "DIRECT_REQUEST_AND_RUNTIME_CONFIG", RequestedImage: oldRef,
						RuntimeRequestedImage: oldRef, KubernetesImageID: oldRef, RuntimeImageRef: oldRef, RuntimeConfigDigest: scope.Original.ConfigDigest, Platform: "linux/amd64"},
				},
			}
			raw, err := replacement.Seal(o, original)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := replacement.Open(raw, scope, replacement.Original)
			if err != nil {
				t.Fatal(err)
			}
			cut := replacement.Census{
				Controller:           replacement.OwnerCut{UID: scope.WorkloadUID, Name: scope.Workload, ResourceVersion: "dep-1"},
				ReplicaSet:           replacement.OwnerCut{UID: id(8), Name: "deployment-rs", ResourceVersion: "rs-1"},
				Pod:                  replacement.OwnerCut{UID: id(7), Name: o.PodName, ResourceVersion: "pod-1"},
				Node:                 replacement.OwnerCut{UID: scope.NodeUID, Name: "node", ResourceVersion: "node-1"},
				ControllerGeneration: scope.WorkloadGeneration, PodListResourceVersion: "pods-1", ReplicaSetListResourceVersion: "sets-1",
				IdentityDigest: digest("census"), ObservedAt: offset(tc.censusAt), ExpiresAt: offset(tc.censusEnd),
			}
			censusRaw, err := json.Marshal(cut)
			if err != nil {
				t.Fatal(err)
			}
			admission, err := replacement.NewAdmission(scope, verified, replacement.Verified{}, cut, censusRaw, "")
			if err != nil {
				t.Fatal(err)
			}
			if admission.NotBeforeUS != offset(tc.wantStart).UnixMicro() || admission.ExpiresUS != offset(tc.wantEnd).UnixMicro() {
				t.Fatalf("admission window = [%s, %s), want [%s, %s)", time.UnixMicro(admission.NotBeforeUS), time.UnixMicro(admission.ExpiresUS), offset(tc.wantStart), offset(tc.wantEnd))
			}
		})
	}
}
