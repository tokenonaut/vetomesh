package observation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

func TestBindingPublisherPinsScope(t *testing.T) {
	_, _, cfg, _ := fixture(t)
	claim := runtimeFrameClaim{scope: runtimePeerScope{"runtime", "tenant", "cluster", "node-uid", "boot", 1, runtimeBindingEvidence},
		intent: cfg.intent, workload: runtimeWorkload{"pod", "worker", "containerd://abc"}}
	peer := newRuntimeFixture(t, claim.scope, cfg.trustRevision)
	api := bindingAPI(t, new(atomic.Bool), new(atomic.Bool))
	cfg.sources[pods] = api.pod.source
	cfg.sources[nodes] = api.node.source
	cfg.sources[runtime].principal = peer.owner.enrolled.peerURI
	create := func(c config, e kubeAPIEnrollment) error {
		_, err := newBindingPublisher(c, e, peer.owner, claim, time.Minute, time.Second)
		return err
	}
	if err := create(cfg, api); err != nil {
		t.Fatalf("valid enrollments: %v", err)
	}
	for _, mutate := range []func(*config){
		func(c *config) { c.sources[runtime].epoch++ },
		func(c *config) { c.sources[runtime].principal = "other" },
		func(c *config) { c.sources[runtime].enrollment = "other" },
		func(c *config) { c.sources[runtime].endpoint = "other" },
		func(c *config) { c.sources[pods].namespace = "other" },
		func(c *config) { c.sources[nodes].endpoint = "https://other.example" },
		func(c *config) { c.sources[pods].selector = "unobserved=true" },
		func(c *config) { c.trustRevision++ },
	} {
		changed := cfg
		mutate(&changed)
		err := create(changed, api)
		if !errors.Is(err, errScope) {
			t.Fatalf("scope mismatch reached collector construction: %v", err)
		}
	}
	for _, mutate := range []func(*kubeAPIEnrollment){
		func(e *kubeAPIEnrollment) { e.pod.source.principal = "other-reader" },
		func(e *kubeAPIEnrollment) { e.node.source.enrollment = "other-enrollment" },
		func(e *kubeAPIEnrollment) { e.pod.trustRevision++ },
		func(e *kubeAPIEnrollment) { e.node.intent.digest = hash(99) },
		func(e *kubeAPIEnrollment) { e.node.source.epoch++ },
		func(e *kubeAPIEnrollment) { e.pod, e.node = e.node, e.pod },
	} {
		changed := api
		mutate(&changed)
		if err := create(cfg, changed); !errors.Is(err, errScope) {
			t.Fatalf("misattributed reader credential admitted: %v", err)
		}
	}
}

func TestKubernetesReaderRejectsForeignCA(t *testing.T) {
	api := bindingAPI(t, new(atomic.Bool), new(atomic.Bool))
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(24), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	api.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pods, _, err := newKubeAPICollectors(api)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := pods.RunOnce(ctx); !errors.Is(err, kubeinventory.ErrTransport) {
		t.Fatalf("Kubernetes API with foreign CA: %v", err)
	}
	if _, ok := pods.Latest(); ok {
		t.Fatal("installed a LIST from an unenrolled API peer")
	}
}

func TestBindingPublicationRejectsAlteredFrameProjection(t *testing.T) {
	_, _, cfg, _ := fixture(t)
	claim := runtimeFrameClaim{scope: runtimePeerScope{"runtime", "tenant", "cluster", "node-uid", "boot", 1, runtimeBindingEvidence},
		intent: cfg.intent, workload: runtimeWorkload{"pod", "worker", "containerd://abc"}}
	peer := newRuntimeFixture(t, claim.scope, cfg.trustRevision)
	now := time.Now().UTC().Truncate(time.Millisecond)
	frame := peer.readFrame(t, claim, 1, window{now.Add(-time.Second), now, now.Add(time.Minute)})
	if !frameMatchesBody(frame) {
		t.Fatal("original authenticated frame rejected")
	}
	for _, mutate := range []func(*runtimeBoundFrame){
		func(f *runtimeBoundFrame) { f.claim.workload.podUID = "other" },
		func(f *runtimeBoundFrame) { f.generation++ },
		func(f *runtimeBoundFrame) { f.window.expiresAt = f.window.expiresAt.Add(time.Minute) },
		func(f *runtimeBoundFrame) { f.digest = hash(99) },
		func(f *runtimeBoundFrame) { f.original += "x" },
	} {
		changed := frame
		mutate(&changed)
		if frameMatchesBody(changed) {
			t.Fatal("altered projection matched original frame")
		}
	}
}
