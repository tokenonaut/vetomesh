package observation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

type runtimeFixture struct {
	owner          *runtimeEnrollmentOwner
	server, client *tls.Config
}

func newRuntimeFixture(t *testing.T, scope runtimePeerScope, revision uint64) *runtimeFixture {
	return newNamedRuntimeFixture(t, scope, revision, "runtime")
}

func newNamedRuntimeFixture(t *testing.T, scope runtimePeerScope, revision uint64, name string) *runtimeFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	uri := &url.URL{Scheme: "spiffe", Host: "lab.test", Path: "/" + name}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"lab.test"}, URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	certs := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
	owner, err := newRuntimeEnrollmentOwner(runtimePeerEnrollment{scope: scope, trustRevision: revision, enrollmentID: name + "-enrollment", endpointID: name,
		expiresAt: now.Add(2 * time.Hour), leafSHA256: sha256.Sum256(der), peerURI: uri.String()})
	if err != nil {
		t.Fatal(err)
	}
	return &runtimeFixture{owner: owner,
		server: &tls.Config{Certificates: certs, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
		client: &tls.Config{Certificates: certs, RootCAs: pool, ServerName: "lab.test"}}
}

func frameBody(c runtimeFrameClaim, gen uint64, w window, version string) []byte {
	be := binary.BigEndian
	body := append([]byte(version), byte(c.scope.kind))
	body = be.AppendUint64(body, c.scope.sourceEpoch)
	body = be.AppendUint64(body, c.intent.revision)
	body = append(body, c.intent.digest[:]...)
	if version == "VMR2" {
		body = be.AppendUint64(body, gen)
		for _, instant := range []time.Time{w.startedAt, w.observedAt, w.expiresAt} {
			body = be.AppendUint64(body, uint64(instant.UnixMilli()))
		}
	}
	for _, s := range []string{c.scope.source, c.scope.tenant, c.scope.clusterUID, c.scope.nodeUID, c.scope.bootID, c.workload.podUID, c.workload.containerSlot, c.workload.containerID} {
		body = be.AppendUint16(body, uint16(len(s)))
		body = append(body, s...)
	}
	return body
}

func (f *runtimeFixture) receive(t *testing.T, expected runtimeFrameClaim, body []byte) (runtimeBoundFrame, error) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := left.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := right.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	server, client := tls.Server(left, f.server), tls.Client(right, f.client)
	done := make(chan error, 1)
	go func() {
		wire := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		_, err := client.Write(append(wire, body...))
		done <- err
	}()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	s, err := bindRuntimePeer(server, f.owner)
	if err != nil {
		return runtimeBoundFrame{}, err
	}
	frame, err := s.readBindingFrame(expected)
	if writeErr := <-done; writeErr != nil {
		t.Fatal(writeErr)
	}
	return frame, err
}

func (f *runtimeFixture) readFrame(t *testing.T, c runtimeFrameClaim, gen uint64, w window) runtimeBoundFrame {
	t.Helper()
	frame, err := f.receive(t, c, frameBody(c, gen, w, "VMR2"))
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestRuntimeFrameOriginalEvidenceAndEnrollment(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	c := runtimeFrameClaim{runtimePeerScope{"source", "tenant", "cluster", "node", "boot", 1, runtimeBindingEvidence},
		intent{revision: 2, digest: hash(1)}, runtimeWorkload{"pod", "slot", "containerd://id"}}
	w := window{now.Add(-2 * time.Second), now.Add(-time.Second), now.Add(time.Minute)}
	f := newRuntimeFixture(t, c.scope, 3)
	body := frameBody(c, 27, w, "VMR2")
	frame := f.readFrame(t, c, 27, w)
	if frame.generation != 27 || frame.window != w || frame.original != string(body) || frame.digest != sha256.Sum256(body) {
		t.Fatal("original evidence changed at intake")
	}
	var until time.Time
	err := frame.withCurrentEnrollment(func(expiry peerValidity) error { until = expiry.utc; return nil })
	if err != nil || !until.Equal(f.server.Certificates[0].Leaf.NotAfter) {
		t.Fatalf("certificate limit: %s (%v)", until, err)
	}
	legacy, err := f.receive(t, c, frameBody(c, 0, window{}, "VMR1"))
	if err != nil {
		t.Fatal(err)
	}
	unreachable := func(peerValidity) error { t.Fatal("ineligible evidence reached commit"); return nil }
	if err = legacy.withCurrentEnrollment(unreachable); !errors.Is(err, errRuntimeFrame) {
		t.Fatalf("untimed frame: %v", err)
	}
	f.owner.revoke()
	if err := frame.withCurrentEnrollment(unreachable); !errors.Is(err, errRuntimePeer) {
		t.Fatalf("revoked receipt: %v", err)
	}
}

func TestRuntimeFrameRejectsInvalidSourceWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	c := runtimeFrameClaim{runtimePeerScope{"source", "tenant", "cluster", "node", "boot", 1, runtimeBindingEvidence},
		intent{revision: 2, digest: hash(1)}, runtimeWorkload{"pod", "slot", "containerd://id"}}
	f := newRuntimeFixture(t, c.scope, 3)
	for _, tc := range []struct {
		name string
		gen  uint64
		w    window
		err  error
	}{
		{"expired", 1, window{now.Add(-time.Minute), now.Add(-time.Second), now}, errTime},
		{"future", 1, window{now, now.Add(time.Minute), now.Add(time.Hour)}, errTime},
		{"inverted", 1, window{now, now.Add(-time.Second), now.Add(time.Hour)}, errRuntimeFrame},
		{"empty", 1, window{now, now, now}, errRuntimeFrame},
		{"missing generation", 0, window{now, now, now.Add(time.Hour)}, errRuntimeFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.receive(t, c, frameBody(c, tc.gen, tc.w, "VMR2"))
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
		})
	}
}

func TestRuntimeFrameNewerReceiptAndEquivocationFencePendingEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	c := runtimeFrameClaim{runtimePeerScope{"source", "tenant", "cluster", "node", "boot", 1, runtimeBindingEvidence},
		intent{revision: 2, digest: hash(1)}, runtimeWorkload{"pod", "slot", "containerd://id"}}
	f := newRuntimeFixture(t, c.scope, 3)
	w := window{now.Add(-4 * time.Second), now.Add(-3 * time.Second), now.Add(time.Minute)}
	first := f.readFrame(t, c, 1, w)
	w.startedAt = w.startedAt.Add(time.Second)
	w.observedAt = w.observedAt.Add(time.Second)
	second := f.readFrame(t, c, 2, w)
	deny := func(peerValidity) error { t.Fatal("superseded evidence reached commit"); return nil }
	if err := first.withCurrentEnrollment(deny); !errors.Is(err, errStale) {
		t.Fatalf("older receipt: %v", err)
	}
	w.expiresAt = w.expiresAt.Add(time.Second)
	if _, err := f.receive(t, c, frameBody(c, 2, w, "VMR2")); !errors.Is(err, errConflict) {
		t.Fatalf("conflicting receipt: %v", err)
	}
	if err := second.withCurrentEnrollment(deny); !errors.Is(err, errStale) {
		t.Fatalf("equivocation: %v", err)
	}
}

func TestRuntimeFrameRejectsWrongLeafPin(t *testing.T) {
	c := runtimeFrameClaim{runtimePeerScope{"source", "tenant", "cluster", "node", "boot", 1, runtimeBindingEvidence},
		intent{revision: 2, digest: hash(1)}, runtimeWorkload{"pod", "slot", "containerd://id"}}
	f := newRuntimeFixture(t, c.scope, 3)
	enrollment := f.owner.enrolled
	enrollment.leafSHA256[0] ^= 0xff
	var err error
	f.owner, err = newRuntimeEnrollmentOwner(enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.receive(t, c, frameBody(c, 0, window{}, "VMR1")); !errors.Is(err, errRuntimePeer) {
		t.Fatalf("unmatched enrolled certificate: %v", err)
	}
}
