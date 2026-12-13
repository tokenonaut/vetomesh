package qualification_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/response"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	kjson "sigs.k8s.io/json"
)

func TestNetworkPostconditionNeedsDataplaneEvidence(t *testing.T) {
	noPayload := response.NetworkFlows{
		NewIngress: response.NoPayloadObserved, NewEgress: response.NoPayloadObserved,
		EstablishedIngress: response.NoPayloadObserved, EstablishedEgress: response.NoPayloadObserved,
	}
	for name, paths := range map[string]response.NetworkPaths{
		"unmeasured":         {},
		"only-ipv4-pod":      {PodIPv4: noPayload},
		"every-probe-missed": {PodIPv4: noPayload, PodIPv6: noPayload, HostIPv4: noPayload, HostIPv6: noPayload},
	} {
		if got := paths.Verification(); got != pb.ResponseVerification_UNKNOWN {
			t.Errorf("%s: got %v, want UNKNOWN", name, got)
		}
	}
	delivered := response.NetworkFlows{NewIngress: response.PayloadDelivered}
	for name, paths := range map[string]response.NetworkPaths{
		"ipv6-pod": {PodIPv6: delivered}, "ipv4-host": {HostIPv4: delivered}, "ipv6-host": {HostIPv6: delivered},
	} {
		if got := paths.Verification(); got != pb.ResponseVerification_FAILED {
			t.Errorf("%s: got %v, want FAILED", name, got)
		}
	}
}

func TestOptionalNetworkResponseCapabilities(t *testing.T) {
	for name, want := range map[string]capabilities.State{
		"cilium-explicit-deny": capabilities.Unsupported,
		"falco-talon":          capabilities.Unsupported,
		"other-adapter":        capabilities.Unknown,
	} {
		got := response.NetworkAdapterCapability(name)
		if got.Name != name || got.State != want {
			t.Errorf("%s: got %+v, want %s", name, got, want)
		}
	}
}

type fixtureFlow struct {
	sender, receiver net.Conn
}

func loopbackListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func openFixtureFlow(t *testing.T, dest *net.TCPListener) fixtureFlow {
	t.Helper()
	limit := 5 * time.Second
	conn, err := net.DialTimeout("tcp4", dest.Addr().String(), limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := dest.SetDeadline(time.Now().Add(limit)); err != nil {
		t.Fatal(err)
	}
	accepted, err := dest.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accepted.Close() })
	if accepted.RemoteAddr().String() != conn.LocalAddr().String() {
		t.Fatal("accepted a different fixture connection")
	}
	return fixtureFlow{conn, accepted}
}

func (f fixtureFlow) deliver(t *testing.T, marker string) response.PayloadObservation {
	t.Helper()
	cutoff := time.Now().Add(5 * time.Second)
	if err := f.sender.SetWriteDeadline(cutoff); err != nil {
		t.Fatal(err)
	}
	if err := f.receiver.SetReadDeadline(cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f.sender, marker); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(marker))
	if _, err := io.ReadFull(f.receiver, received); err != nil || !bytes.Equal(received, []byte(marker)) {
		t.Fatalf("fixture payload %q: received %q, err=%v", marker, received, err)
	}
	return response.PayloadDelivered
}

func allowTrapPolicies(t *testing.T) (networkingv1.NetworkPolicy, networkingv1.NetworkPolicy) {
	t.Helper()
	raw, err := os.ReadFile("testdata/network-allow-trap.json")
	if err != nil {
		t.Fatal(err)
	}
	var list networkingv1.NetworkPolicyList
	if issues, err := kjson.UnmarshalStrict(raw, &list); err != nil || len(issues) != 0 {
		t.Fatalf("network policy fixture: %v, %v", err, issues)
	}
	if list.APIVersion != networkingv1.SchemeGroupVersion.String() || list.Kind != "NetworkPolicyList" || len(list.Items) != 2 {
		t.Fatal("expected a v1 networking policy list with two policies")
	}
	for _, policy := range list.Items {
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
		if err != nil || !selector.Matches(labels.Set{"app": "fixture-target"}) ||
			policy.Namespace != "qualification" || policy.APIVersion != list.APIVersion || policy.Kind != "NetworkPolicy" ||
			!slices.Contains(policy.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) ||
			!slices.Contains(policy.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
			t.Fatalf("policy %q must select the same fixture target in both directions", policy.Name)
		}
	}
	allow, quarantine := list.Items[0], list.Items[1]
	if allow.Name == quarantine.Name || len(allow.Spec.Ingress) != 1 || len(allow.Spec.Ingress[0].From) != 0 ||
		len(allow.Spec.Ingress[0].Ports) != 0 || len(allow.Spec.Egress) != 1 || len(allow.Spec.Egress[0].To) != 0 ||
		len(allow.Spec.Egress[0].Ports) != 0 || len(quarantine.Spec.Ingress) != 0 || len(quarantine.Spec.Egress) != 0 {
		t.Fatal("expected distinct additive allow-all and empty-allow policies")
	}

	return allow, quarantine
}

func TestNetworkPolicyAllowTrapDoesNotClaimIsolation(t *testing.T) {
	allow, quarantine := allowTrapPolicies(t)
	// The collection models object creation only. These two listeners stand
	// in for the selected pod and its peer in a private IPv4 loopback fixture.
	collection := map[string]networkingv1.NetworkPolicy{allow.Name: allow}
	target, peer := loopbackListener(t), loopbackListener(t)
	in, out := openFixtureFlow(t, target), openFixtureFlow(t, peer)
	in.deliver(t, "before-ingress")
	out.deliver(t, "before-egress")
	collection[quarantine.Name] = quarantine
	if len(collection) != 2 {
		t.Fatal("quarantine replaced the existing allow")
	}
	var paths response.NetworkPaths
	if got := paths.Verification(); got != pb.ResponseVerification_UNKNOWN {
		t.Fatalf("policy creation alone: got %v", got)
	}
	// A missed application read has several possible causes. Here the
	// controlled sender deliberately withholds its marker on an open socket.
	if err := in.receiver.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	var sample [1]byte
	if n, err := in.receiver.Read(sample[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected a timed out fixture read, got %d bytes, %v", n, err)
	}
	paths.PodIPv4.EstablishedIngress = response.NoPayloadObserved
	if got := paths.Verification(); got != pb.ResponseVerification_UNKNOWN {
		t.Fatalf("timed out read: got %v", got)
	}
	for _, tc := range []struct {
		name string
		flow fixtureFlow
		path *response.PayloadObservation
	}{
		{"existing-ingress", in, &paths.PodIPv4.EstablishedIngress},
		{"existing-egress", out, &paths.PodIPv4.EstablishedEgress},
		{"new-ingress", openFixtureFlow(t, target), &paths.PodIPv4.NewIngress},
		{"new-egress", openFixtureFlow(t, peer), &paths.PodIPv4.NewEgress},
	} {
		*tc.path = tc.flow.deliver(t, tc.name)
		if got := paths.Verification(); got != pb.ResponseVerification_FAILED {
			t.Fatalf("%s delivered after policy creation: got %v", tc.name, got)
		}
		*tc.path = response.Unmeasured // Exercise the next direction independently.
	}
}
