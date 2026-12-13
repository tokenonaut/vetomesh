package observation_test

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestNodePlanningFromEnrolledPeersAndVerifiedOCI(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	a := testfixture.NewNodeAudit(t, raw)
	for _, mode := range []string{"complete", "missing-hook", "unobserved-hook", "extra-target", "compiler-drift", "policy-replaced", "boot-drift", "host-unavailable", "shared-key", "busy-release", "negative-capability"} {
		t.Run(mode, func(t *testing.T) {
			i, source, err := observation.ReadFixtureNode(t, a, owner, mode)
			if mode == "negative-capability" {
				var gap *observation.ProbeUnavailable
				if !errors.As(err, &gap) || len(gap.Gap.Missing) == 0 || gap.Gap.Status != "UNKNOWN" || i.Current() {
					t.Fatal("authenticated missing evidence did not fail closed", err)
				}
				return
			}
			if mode == "extra-target" || mode == "shared-key" {
				if err == nil {
					t.Fatalf("untrusted installation accepted for %s", mode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			decision := planner.CompileNodeDecision(i)
			p, rejected := decision.Plan, decision.Rejection
			if mode == "missing-hook" || mode == "unobserved-hook" {
				state, reason := capabilities.Unsupported, capabilities.FactUnsupported
				if mode == "unobserved-hook" {
					state, reason = capabilities.Unknown, capabilities.FactNotObserved
				}
				match := decision.Compatibility
				if match == nil || match.Fact != (capabilities.FactID{Kind: capabilities.Hook, Name: "sys-enter-getpid"}) || match.State != state || match.Reason != reason {
					t.Fatalf("missing rejection detail: %+v", match)
				}
				if rejected != planner.CapabilitiesNotConfirmed {
					t.Fatalf("missing hook: %s", rejected)
				}
				return
			}
			if rejected != "" {
				t.Fatal(rejected)
			}
			err = p.WithCurrent(func(d planner.NodePlanData) error {
				if d.Owner != owner || d.Tenant != "tenant" || d.IntentRevision != 1 || d.Candidate.CompatibilityID != "exact-fixture" || d.NativePolicyDigest != a.Build.NativePayloadDigest || !bytes.Equal(d.NativePolicy, raw) || !time.Now().Before(d.ValidUntil) {
					t.Fatal("plan lost signed artifact, target or provenance")
				}
				if d.Slot != "target" || !d.Dimensions.Equal(a.Dimensions) || d.Host.Status != "COMPLETE" ||
					len(d.Capabilities.Profiles) != 1 || d.Capabilities.Profiles[0].Facts[0].ID.Name != "sys-enter-getpid" {
					t.Fatal("incomplete scoped evidence")
				}
				d.Capabilities.Profiles[0].Facts[0].ID.Name = "changed"
				d.Dimensions.ActiveLSMChain[0] = "changed"
				d.Host.ActiveLSMs.Value[0] = "changed"
				d.NativePolicy[0] = 0
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "complete":
				err = p.WithCurrent(func(d planner.NodePlanData) error {
					if !bytes.Equal(d.NativePolicy, raw) || !d.Dimensions.Equal(a.Dimensions) || d.Capabilities.Profiles[0].Facts[0].ID.Name == "changed" || d.Host.ActiveLSMs.Value[0] == "changed" {
						t.Fatal("caller changed plan")
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				return
			case "busy-release":
				if !i.Release().WithCurrent(func(time.Time) {
					if err := p.WithCurrent(func(planner.NodePlanData) error { t.Fatal("busy release admitted"); return nil }); err == nil {
						t.Fatal("busy receipt accepted")
					}
				}) {
					t.Fatal("release fixture expired")
				}
				return
			case "boot-drift":
				source.Host.BootID.Value = "11111111-2222-4333-8444-888888888888"
			case "host-unavailable":
				source.Host.Status = "PARTIAL"
			case "compiler-drift":
				source.Compiler = a.Build.AdapterDigest
			case "policy-replaced":
				source.Raw = append(source.Raw, ' ')
			}
			if err := p.WithCurrent(func(planner.NodePlanData) error { t.Fatal("stale plan reached consumer"); return nil }); err == nil {
				t.Fatal("drift survived")
			}
		})
	}
}

func TestWorkerNodePlanRequiresMatchingOriginalSources(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	a := testfixture.NewNodeAudit(t, raw)
	for _, mode := range []string{"worker-incomplete", "worker-extra-target", "worker-no-reservation", "worker-other-snapshot", "worker-other-api-key", "worker-expired-guard"} {
		t.Run(mode, func(t *testing.T) {
			i, _, err := observation.ReadFixtureNode(t, a, owner, mode)
			if i.Current() || err == nil {
				t.Fatal("incomplete or conflicting enrollment issued a plan")
			}
			var gap *observation.ProbeUnavailable
			switch mode {
			case "worker-incomplete":
				if !errors.As(err, &gap) || gap.Gap.Status != "UNKNOWN" {
					t.Fatalf("matching worker did not report its authenticated evidence gap: %v", err)
				}
			case "worker-extra-target", "worker-no-reservation":
				if !errors.Is(err, observation.ErrNodeSelector) {
					t.Fatalf("overlapping selector did not fail before VMC1: %v", err)
				}
			case "worker-expired-guard":
				if !errors.Is(err, observation.ErrNodeInstallation) {
					t.Fatalf("expired worker guard admitted: %v", err)
				}
			default:
				if errors.As(err, &gap) {
					t.Fatal("a conflicting endpoint or producer passed the earlier VMR2 boundary")
				}
			}
		})
	}
}

// awaitPlanWaiter waits for the second reader to reach the held diagnostic
// mutex. Merely launching it would leave the order of its samples ambiguous.
func awaitPlanWaiter() bool {
	until := time.Now().Add(2 * time.Second)
	buf := make([]byte, 256<<10)
	for time.Now().Before(until) {
		n := runtime.Stack(buf, true)
		for _, stack := range bytes.Split(buf[:n], []byte("\n\n")) {
			if bytes.Contains(stack, []byte("planner.NodePlan.WithCurrent")) &&
				bytes.Contains(stack, []byte("Mutex).lockSlow")) {
				return true
			}
		}
		runtime.Gosched()
	}
	return false
}

func TestQueuedPlanRechecksInstallation(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	a := testfixture.NewNodeAudit(t, raw)
	for _, change := range []string{"policy", "cancel"} {
		t.Run(change, func(t *testing.T) {
			i, input, err := observation.ReadFixtureNode(t, a, owner, "complete")
			if err != nil {
				t.Fatal(err)
			}
			p, rejected := planner.CompileNode(i)
			if rejected != "" {
				t.Fatal(rejected)
			}
			waiter := make(chan error, 1)
			called := false
			err = p.WithCurrent(func(planner.NodePlanData) error {
				go func() { waiter <- p.WithCurrent(func(planner.NodePlanData) error { called = true; return nil }) }()
				if !awaitPlanWaiter() {
					t.Error("second consumer did not queue")
					return nil
				}
				if change == "cancel" {
					input.Cancel()
				} else {
					input.Raw = append(input.Raw, ' ')
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := <-waiter; err == nil || called {
				t.Fatal("queued callback used retired installation")
			}
		})
	}
}
