package observation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"
)

// BindingReaderEnrollment is installed by the central process administrator.
// The source identity, boot, epoch and certificate pin are independent of
// Kubernetes data and the runtime frame.
type BindingReaderEnrollment struct {
	SourceID      string    `json:"sourceID"`
	TenantID      string    `json:"tenantID"`
	ClusterUID    string    `json:"clusterUID"`
	NodeUID       string    `json:"nodeUID"`
	BootID        string    `json:"bootID"`
	SourceEpoch   uint64    `json:"sourceEpoch"`
	EnrollmentID  string    `json:"enrollmentID"`
	EndpointID    string    `json:"endpointID"`
	PeerURI       string    `json:"peerURI"`
	LeafDigest    string    `json:"leafDigest"`
	TrustRevision uint64    `json:"trustRevision"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Slot          string    `json:"slot"`
}

// BindingReadConfig installs the exact attempt and the separate API readers.
// Providing these values does not issue a RosterView. Fresh reads and
// independently authenticated runtime bytes must agree first.
type BindingReadConfig struct {
	Enrollment                             BindingReaderEnrollment
	Origin, Namespace, PodToken, NodeToken string
	KubernetesCA                           []byte
	Listen                                 string
	RuntimeCA                              []byte
	ServerCertificate                      tls.Certificate
	IntentRevision                         uint64
	IntentDigest                           [32]byte
	PodUID, AssignedNode, ContainerID      string
	ValidUntil                             time.Time
	apiServerKey                           string
}

type BindingReadChallenge struct {
	Address   string    `json:"address"`
	NotBefore time.Time `json:"notBefore"`
}

// ReadEnrolledBinding receives one VMR2 frame over its own TLS connection.
// The caller must keep ctx alive while using any resulting view. Canceling
// ctx retires the two inventory watches and the runtime enrollment.
func ReadEnrolledBinding(ctx context.Context, c BindingReadConfig, ready func(BindingReadChallenge) error) (RosterView, error) {
	e := c.Enrollment
	pin, err := hex.DecodeString(strings.TrimPrefix(e.LeafDigest, "sha256:"))
	if err != nil || len(pin) != 32 || e.LeafDigest != "sha256:"+hex.EncodeToString(pin) ||
		ready == nil || c.Listen == "" || len(c.ServerCertificate.Certificate) == 0 || c.ServerCertificate.PrivateKey == nil {
		return RosterView{}, errRuntimePeer
	}
	roots, err := enrolledAPIRoots(c.RuntimeCA)
	if err != nil {
		return RosterView{}, errRuntimePeer
	}
	scope := runtimePeerScope{e.SourceID, e.TenantID, e.ClusterUID, e.NodeUID, e.BootID, e.SourceEpoch, runtimeBindingEvidence}
	owner, err := newRuntimeEnrollmentOwner(runtimePeerEnrollment{
		scope: scope, peerURI: e.PeerURI, enrollmentID: e.EnrollmentID, endpointID: e.EndpointID,
		leafSHA256: digest(pin), trustRevision: e.TrustRevision, expiresAt: e.ExpiresAt,
	})
	if err != nil {
		return RosterView{}, err
	}
	now := time.Now()
	maxWait := min(10*time.Second, c.ValidUntil.Sub(now), e.ExpiresAt.Sub(now))
	if maxWait <= 0 {
		return RosterView{}, errTime
	}
	attempt, retire := context.WithTimeout(ctx, maxWait)
	stop := context.AfterFunc(attempt, owner.revoke)
	published := false
	defer func() {
		if !published {
			retire()
			stop()
			owner.revoke()
		}
	}()
	i := intent{c.IntentRevision, c.IntentDigest}
	pod := binding{kind: pods, source: "kubernetes-pods", tenant: e.TenantID, cluster: e.ClusterUID,
		enrollment: "pod-reader", principal: "pod-reader", endpoint: c.Origin, namespace: c.Namespace, epoch: e.TrustRevision}
	node := binding{kind: nodes, source: "kubernetes-nodes", tenant: e.TenantID, cluster: e.ClusterUID,
		enrollment: "node-reader", principal: "node-reader", endpoint: c.Origin, epoch: e.TrustRevision}
	rt := binding{kind: runtime, source: e.SourceID, tenant: e.TenantID, cluster: e.ClusterUID, enrollment: e.EnrollmentID,
		principal: e.PeerURI, endpoint: e.EndpointID, namespace: c.Namespace, epoch: e.SourceEpoch}
	cfg := config{intent: i, trustRevision: e.TrustRevision, dependencyUntil: c.ValidUntil, sources: [slotCount]binding{pod, node, rt}}
	api := kubeAPIEnrollment{origin: c.Origin, namespace: c.Namespace, caPEM: c.KubernetesCA, serverKeyDigest: c.apiServerKey,
		pod: kubeReaderEnrollment{pod, i, e.TrustRevision, c.PodToken}, node: kubeReaderEnrollment{node, i, e.TrustRevision, c.NodeToken}}
	expected := runtimeFrameClaim{scope, i, runtimeWorkload{c.PodUID, e.Slot, c.ContainerID}}
	p, err := newBindingPublisher(cfg, api, owner, expected, 10*time.Second, 5*time.Second)
	if err != nil {
		return RosterView{}, err
	}
	listErrors := make(chan error, 2)
	go func() { listErrors <- p.pods.RunOnce(attempt) }()
	go func() { listErrors <- p.nodes.RunOnce(attempt) }()
	if err := p.awaitOriginalLists(attempt, listErrors, c.AssignedNode); err != nil {
		return RosterView{}, err
	}
	var frame runtimeBoundFrame
	err = readRuntimeConnection(attempt, c.Listen, c.ServerCertificate, roots, ready, func(tlsConn *tls.Conn, notBefore time.Time) error {
		session, err := bindRuntimePeer(tlsConn, owner)
		if err != nil {
			return err
		}
		frame, err = session.readBindingFrame(expected)
		if err != nil || frame.window.startedAt.Before(notBefore) || attempt.Err() != nil {
			return errRuntimeFrame
		}
		return nil
	})
	if err != nil {
		return RosterView{}, err
	}
	prepared, err := p.prepare(frame)
	if err != nil {
		return RosterView{}, err
	}
	accepted, err := p.store.publish(prepared)
	if err != nil {
		return RosterView{}, err
	}
	view, err := p.rosterView(accepted)
	published = err == nil
	return view, err
}

func (p *bindingPublisher) awaitOriginalLists(ctx context.Context, failures <-chan error, assignedNode string) error {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		want := p.expected
		pl, nodeName, container, podFound := p.pods.OriginalPodSlot(want.workload.podUID, want.workload.containerSlot)
		nl, node, nodeFound := p.nodes.OriginalNode(assignedNode)
		if pl.Generation != 0 && nl.Generation != 0 {
			if !podFound || nodeName != assignedNode || container != want.workload.containerID ||
				!nodeFound || node.UID != want.scope.nodeUID || node.BootID != want.scope.bootID {
				return errIncomplete
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-failures:
			return err
		case <-tick.C:
		}
	}
}

// The frame reader and TLS peer verification use the same one-shot connection.
func readRuntimeConnection(attempt context.Context, listen string, cert tls.Certificate, roots *x509.CertPool, ready func(BindingReadChallenge) error, receive func(*tls.Conn, time.Time) error) error {
	listener, err := (&net.ListenConfig{}).Listen(attempt, "tcp", listen)
	if err != nil {
		return errors.New("cannot open enrolled runtime listener")
	}
	defer listener.Close()
	stopListener := context.AfterFunc(attempt, func() { listener.Close() })
	defer stopListener()
	notBefore := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	if err := ready(BindingReadChallenge{listener.Addr().String(), notBefore}); err != nil {
		return err
	}
	conn, err := listener.Accept()
	if err != nil {
		return errRuntimePeer
	}
	listener.Close()
	defer conn.Close()
	stopConn := context.AfterFunc(attempt, func() { conn.Close() })
	defer stopConn()
	tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
	handshake, cancel := context.WithTimeout(attempt, runtimeFrameTimeout)
	err = tlsConn.HandshakeContext(handshake)
	cancel()
	if err != nil {
		return errRuntimePeer
	}
	return receive(tlsConn, notBefore)
}
