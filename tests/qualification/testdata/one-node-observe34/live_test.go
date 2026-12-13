package observation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

// Linked into a fixed copy of the observation package by a test-only overlay.
// The externally enrolled CRI process connects from the disposable guest.
func TestVM34GuestBinding(t *testing.T) {
	dir := os.Getenv("VM34_CONSUMER")
	if dir == "" {
		t.Skip("requires the assigned vm34 guest")
	}
	if os.Geteuid() == 0 {
		t.Fatal("the receiver must run without root")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	val := func(name string) string { return strings.TrimSpace(string(read(name))) }
	rtURI := "spiffe://vm34.local/node/observer"
	var pin digest
	raw, err := hex.DecodeString(val("pin"))
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid administrator pin")
	}
	copy(pin[:], raw)
	tenant, cluster, ns := "vm34", val("cluster"), "vm34"
	node, boot, pod, cid := val("node"), val("boot"), val("pod"), val("cid")
	expected := runtimeFrameClaim{
		scope:    runtimePeerScope{"node-cri", tenant, cluster, node, boot, 1, runtimeBindingEvidence},
		intent:   intent{1, sha256.Sum256([]byte("vm34/observe/v1"))},
		workload: runtimeWorkload{pod, "target", cid},
	}
	const origin = "https://127.0.0.1:6443"
	cred := func(kind slot, source, namespace, principal, token string) kubeReaderEnrollment {
		return kubeReaderEnrollment{source: binding{kind: kind, source: source, tenant: tenant, cluster: cluster,
			principal: principal, enrollment: "k3s-admin-reader", endpoint: origin, namespace: namespace, epoch: 1},
			intent: expected.intent, trustRevision: 1, token: val(token)}
	}
	api := kubeAPIEnrollment{origin: origin, namespace: ns, caPEM: read("kube-ca.pem"),
		pod:  cred(pods, "kube-pods", ns, "system:serviceaccount:vm34:vm34-pod-reader", "pod-token"),
		node: cred(nodes, "kube-nodes", "", "system:serviceaccount:vm34:vm34-node-reader", "node-token")}
	rt := binding{kind: runtime, source: "node-cri", tenant: tenant, cluster: cluster, principal: rtURI,
		enrollment: "vm34-guest-administrator", endpoint: "vm34-loopback", namespace: ns, epoch: 1}
	until, err := time.Parse(time.RFC3339, val("expires"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := newRuntimeEnrollmentOwner(runtimePeerEnrollment{expected.scope, rtURI, rt.enrollment, rt.endpoint, pin, 1, until})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{intent: expected.intent, trustRevision: 1, dependencyUntil: until, sources: [slotCount]binding{api.pod.source, api.node.source, rt}}
	pub, err := newBindingPublisher(cfg, api, owner, expected, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(read("ca.pem")) {
		t.Fatal("invalid ephemeral CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	// Both collectors use the pinned API and verify the actual list and watch.
	start := func(c *kubeinventory.Collector) func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		var runErr error
		go func() { defer close(done); runErr = c.RunOnce(ctx) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		for i := 0; i < 2000; i++ {
			if s, ok := c.Latest(); ok && s.Live {
				return stop
			}
			select {
			case <-done:
				t.Fatalf("collector stopped before accepted watch: %v", runErr)
			default:
				time.Sleep(5 * time.Millisecond)
			}
		}
		t.Fatal("no accepted watch")
		return stop
	}
	stopPod := start(pub.pods)
	start(pub.nodes)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41334})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	recv := func() (runtimeBoundFrame, error) {
		ln.SetDeadline(time.Now().Add(14 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			return runtimeBoundFrame{}, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		server := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{cert}, ClientCAs: pool})
		if err := server.Handshake(); err != nil {
			return runtimeBoundFrame{}, err
		}
		sess, err := bindRuntimePeer(server, owner)
		if err != nil {
			return runtimeBoundFrame{}, err
		}
		return sess.readBindingFrame(expected)
	}
	for _, neg := range []struct {
		name string
		want error
	}{{"unregistered-leaf", errRuntimePeer}, {"expired", errTime}, {"missing-slot", errRuntimeFrame}, {"mismatched-pod", errRuntimeFrame}} {
		if _, err := recv(); !errors.Is(err, neg.want) {
			t.Fatalf("%s negative got %v; expected %v", neg.name, err, neg.want)
		}
		if _, ok := pub.store.current(); ok {
			t.Fatalf("negative %s produced a current publication", neg.name)
		}
	}
	frame, err := recv()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := pub.prepare(frame)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := pub.store.publish(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if observation.target != expected || observation.vectors[runtime].digest != frame.digest {
		t.Fatal("published tuple or original frame differs")
	}
	if cur, ok := pub.store.current(); !ok || cur != observation {
		t.Fatal("current publication unavailable")
	}
	var markerWindow []string
	if os.Getenv("VM34_LIVE_MARKER") == "1" {
		done := filepath.Join(filepath.Dir(dir), "marker", "observe-done")
		if _, err := os.Lstat(done); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("marker completion must be absent before publication check")
		}
		start := time.Now()
		fmt.Println("VM34_CURRENT_READY")
		for {
			if time.Since(start) >= 9*time.Second {
				t.Fatal("operator marker completion timed out")
			}
			info, err := os.Lstat(done)
			if err == nil && info.Mode().IsRegular() {
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected operator marker completion file")
			}
			time.Sleep(10 * time.Millisecond)
		}
		finish := time.Now()
		if cur, ok := pub.store.current(); !ok || cur != observation {
			t.Fatal("original publication expired or changed during the marker")
		}
		markerWindow = []string{start.UTC().Format(time.RFC3339Nano), finish.UTC().Format(time.RFC3339Nano)}
	}
	stopPod()
	if _, ok := pub.store.current(); ok || pub.store.history() != observation {
		t.Fatal("invalidated watch preserved current state or lost history")
	}
	type evidence struct{ Source, Start, Finish, Expires, Digest string }
	rows := []evidence{}
	for _, v := range observation.vectors {
		rows = append(rows, evidence{v.source.source, v.window.startedAt.UTC().Format(time.RFC3339Nano),
			v.window.observedAt.UTC().Format(time.RFC3339Nano), v.window.expiresAt.UTC().Format(time.RFC3339Nano), fmt.Sprintf("%x", v.digest)})
	}
	b, _ := json.Marshal(map[string]any{"result": "PASS", "sources": rows, "publicationRevision": observation.revision,
		"operatorMarkerWindowUTC": markerWindow,
		"kubeNodeUIDMatched":      true, "guestBootMatched": true, "podUIDMatched": true, "declaredSlotMatched": true, "fullContainerIDMatched": true,
		"nodeUIDHash": fmt.Sprintf("%x", sha256.Sum256([]byte(node))), "podUIDHash": fmt.Sprintf("%x", sha256.Sum256([]byte(pod))),
		"containerIDHash": fmt.Sprintf("%x", sha256.Sum256([]byte(cid))), "negativeControls": []string{"foreign-leaf", "expired-frame", "missing-slot", "mismatched-pod", "watch-ended"}})
	fmt.Println(string(b))
}
