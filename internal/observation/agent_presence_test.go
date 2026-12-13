package observation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestAgentPresenceAuthenticatedWindow(t *testing.T) {
	reader, agent, _ := presenceCredentials(t)
	expiry := time.Now().Add(2 * time.Second)
	reader.Enrollment.ExpiresAt, agent.Enrollment.ExpiresAt = expiry, expiry
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	v, err := ReadAgentPresence(ctx, reader, func(address string) error {
		agent.Address = address
		run, err := NewAgentPresenceProducer(agent, func() string { return agent.Enrollment.BootID })
		if err != nil {
			return err
		}
		go func() {
			defer close(stopped)
			run(ctx)
		}()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if report, current := v.Current(reader.Enrollment.AgentIdentity); !current || report.ObservedAt.IsZero() || report.ValidUntil.After(expiry) {
		t.Fatal("missing or unbounded authenticated presence", report, current)
	}
	other := reader.Enrollment.AgentIdentity
	other.BootID = "0ec8e70f-6a91-4bd3-99e9-e094ca0f24c7"
	if _, current := v.Current(other); current {
		t.Fatal("presence transferred to a replaced boot")
	}
	other = reader.Enrollment.AgentIdentity
	other.Epoch++
	if _, current := v.Current(other); current {
		t.Fatal("presence transferred to a new source epoch")
	}
	cancel()
	<-stopped
	time.Sleep(time.Until(expiry) + 10*time.Millisecond)
	if _, current := v.Current(reader.Enrollment.AgentIdentity); current {
		t.Fatal("stopped producer's evidence remained current after expiry")
	}
}

func TestAgentPresenceRejectsWrongScopeAndReplay(t *testing.T) {
	reader, agent, foreign := presenceCredentials(t)
	var captured [64]byte
	// Independent wire expectation for this enrolled fixture identity.
	scope := sha256.Sum256([]byte(`{"agentID":"agent","tenantID":"tenant","clusterUID":"cluster","nodeUID":"node","bootID":"182f9cc9-7d6d-4962-9bcb-7c734e0447ec","epoch":2}`))
	oldScope := sha256.Sum256([]byte(`{"agentID":"agent","tenantID":"tenant","clusterUID":"cluster","nodeUID":"node","bootID":"182f9cc9-7d6d-4962-9bcb-7c734e0447ec","epoch":1}`))
	for _, mode := range []string{"accept", "replay", "different node", "cross-purpose credential", "old epoch"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			clientErr := make(chan error, 1)
			v, err := ReadAgentPresence(ctx, reader, func(address string) error {
				agent.Address = address
				cfg, err := agent.transport(false)
				if err != nil {
					return err
				}
				if mode == "cross-purpose credential" {
					cfg.tls.Certificates = []tls.Certificate{foreign}
				}
				go func() {
					clientErr <- func() error {
						conn, err := (&tls.Dialer{Config: cfg.tls}).DialContext(ctx, "tcp", address)
						if err != nil {
							return err
						}
						defer conn.Close()
						var request [32]byte
						if _, err := io.ReadFull(conn, request[:]); err != nil {
							return err
						}
						var response [64]byte
						copy(response[:32], request[:])
						copy(response[32:], scope[:])
						switch mode {
						case "accept":
							captured = response
						case "replay":
							response = captured
						case "different node":
							response[63] ^= 1
						case "old epoch":
							copy(response[32:], oldScope[:])
						}
						if _, err := conn.Write(response[:]); err != nil {
							return err
						}
						var ack [1]byte
						_, err = io.ReadFull(conn, ack[:])
						if err == nil && ack[0] != 1 {
							return errors.New("unexpected presence acknowledgement")
						}
						return err
					}()
				}()
				return nil
			})
			var client error
			select {
			case client = <-clientErr:
			case <-time.After(time.Second):
				t.Fatalf("no client result: %v (reader %v)", ctx.Err(), err)
			}
			_, current := v.Current(reader.Enrollment.AgentIdentity)
			if mode == "accept" {
				if err != nil || client != nil || !current {
					t.Fatal(err, client, current)
				}
			} else if !errors.Is(err, ErrAgentPresenceUnavailable) || client == nil || current {
				t.Fatal("foreign or replayed response created evidence", err, client, current)
			}
		})
	}
}

func TestAgentPresenceContinuesAfterUnauthenticatedConnection(t *testing.T) {
	reader, agent, _ := presenceCredentials(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var stalled net.Conn
	defer func() {
		if stalled != nil {
			stalled.Close()
		}
	}()
	v, err := ReadAgentPresence(ctx, reader, func(address string) error {
		var err error
		stalled, err = (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err != nil {
			return err
		}
		agent.Address = address
		producer, err := NewAgentPresenceProducer(agent, func() string { return agent.Enrollment.BootID })
		if err != nil {
			return err
		}
		go producer(ctx)
		return nil
	})
	if _, current := v.Current(reader.Enrollment.AgentIdentity); err != nil || !current {
		t.Fatal("first unauthenticated connection prevented valid presence", err)
	}
}

func TestAgentPresenceRejectsReaderExpiredDuringChallenge(t *testing.T) {
	until := time.Now().Add(2 * time.Second).Truncate(time.Second)
	reader, agent, _ := presenceCredentialsUntil(t, until)
	server, err := reader.transport(true)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", server.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	agent.Address = listener.Addr().String()
	producer, err := NewAgentPresenceProducer(agent, func() string { return agent.Enrollment.BootID })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go producer(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*tls.Conn).HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(until) + 10*time.Millisecond)
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(challenge[:]); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [64]byte
	if n, err := io.ReadFull(conn, response[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("producer answered a challenge after the reader certificate expired", n, err)
	}
}

func TestAgentPresenceStartupAndCredentials(t *testing.T) {
	reader, agent, _ := presenceCredentials(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	v, err := ReadAgentPresence(ctx, reader, nil)
	if _, current := v.Current(reader.Enrollment.AgentIdentity); !errors.Is(err, ErrAgentPresenceUnavailable) || current {
		t.Fatal("absence confirmed an agent", err, current)
	}
	agent.Address = "127.0.0.1:1234"
	if _, err := NewAgentPresenceProducer(agent, func() string { return "replaced-boot" }); err == nil {
		t.Fatal("replaced boot started a producer")
	}
	agent.Key = nil
	if _, err := NewAgentPresenceProducer(agent, func() string { return agent.Enrollment.BootID }); err == nil {
		t.Fatal("missing credentials started a producer")
	}
}

func presenceCredentials(t *testing.T) (reader, agent AgentPresenceConfig, foreign tls.Certificate) {
	return presenceCredentialsUntil(t, time.Time{})
}

func presenceCredentialsUntil(t *testing.T, readerUntil time.Time) (reader, agent AgentPresenceConfig, foreign tls.Certificate) {
	t.Helper()
	now := time.Now()
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	makeLeaf := func(serial int64, uri string, usage x509.ExtKeyUsage) ([]byte, []byte, string) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := url.Parse(uri)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), URIs: []*url.URL{id}, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if usage == x509.ExtKeyUsageServerAuth && !readerUntil.IsZero() {
			leaf.NotAfter = readerUntil
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, pub, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), fmt.Sprintf("sha256:%x", sha256.Sum256(der))
	}
	e := presenceEnrollment{AgentIdentity: AgentIdentity{"agent", "tenant", "cluster", "node", "182f9cc9-7d6d-4962-9bcb-7c734e0447ec", 2},
		AgentURI: "spiffe://lab.test/vetomesh/presence/agent/agent", ReaderURI: "spiffe://lab.test/vetomesh/presence/reader", ExpiresAt: now.Add(time.Minute)}
	reader.Certificate, reader.Key, e.ReaderLeafDigest = makeLeaf(2, e.ReaderURI, x509.ExtKeyUsageServerAuth)
	agent.Certificate, agent.Key, e.AgentLeafDigest = makeLeaf(3, e.AgentURI, x509.ExtKeyUsageClientAuth)
	bad, badKey, _ := makeLeaf(4, "spiffe://lab.test/vetomesh/binding/agent", x509.ExtKeyUsageClientAuth)
	foreign, err = tls.X509KeyPair(bad, badKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []*AgentPresenceConfig{&reader, &agent} {
		cfg.Enrollment = e
		cfg.Version, cfg.Address, cfg.ServerName = "v1alpha1", "127.0.0.1:0", "127.0.0.1"
		cfg.Roots = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	}
	return
}
