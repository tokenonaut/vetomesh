package observation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"time"

	kjson "sigs.k8s.io/json"
)

const (
	presenceProtocol  = "vetomesh-agent-presence-v1"
	presenceAttempt   = 4 * time.Second
	presencePeerLimit = time.Second
	presenceWindow    = 5 * time.Second
	MaxPresenceConfig = 256 << 10
)

var (
	ErrAgentPresenceUnavailable = errors.New("authenticated agent presence unavailable")
	errAgentPresenceConfig      = errors.New("invalid agent presence enrollment or credentials")
	presenceID                  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	presenceBoot                = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
)

type AgentIdentity struct {
	AgentID    string `json:"agentID"`
	TenantID   string `json:"tenantID"`
	ClusterUID string `json:"clusterUID"`
	NodeUID    string `json:"nodeUID"`
	BootID     string `json:"bootID"`
	Epoch      uint64 `json:"epoch"`
}

type presenceEnrollment struct {
	AgentIdentity
	AgentURI         string    `json:"agentURI"`
	AgentLeafDigest  string    `json:"agentLeafDigest"`
	ReaderURI        string    `json:"readerURI"`
	ReaderLeafDigest string    `json:"readerLeafDigest"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

// AgentPresenceConfig is an administrator-enrolled transport. The local
// certificate is admitted for a specific side when the role starts.
type AgentPresenceConfig struct {
	Enrollment  presenceEnrollment `json:"enrollment"`
	Version     string             `json:"version"`
	Address     string             `json:"address"`
	ServerName  string             `json:"serverName"`
	Roots       []byte             `json:"roots"`
	Certificate []byte             `json:"certificate"`
	Key         []byte             `json:"key"`
}

func DecodeAgentPresenceConfig(raw []byte) (AgentPresenceConfig, error) {
	var c AgentPresenceConfig
	if len(raw) > MaxPresenceConfig {
		return c, errAgentPresenceConfig
	}
	issues, err := kjson.UnmarshalStrict(raw, &c)
	if err != nil || len(issues) != 0 {
		return AgentPresenceConfig{}, errAgentPresenceConfig
	}
	return c, nil
}

// AgentPresenceInputCurrent reopens the protected path before evidence use.
func AgentPresenceInputCurrent(path string, original []byte) bool {
	raw, err := ReadAgentPresenceInput(path)
	return err == nil && bytes.Equal(raw, original)
}

type presenceTransport struct {
	identity  AgentIdentity
	address   string
	until     time.Time
	tls       *tls.Config
	peerUntil func(tls.ConnectionState, time.Time) time.Time
}

func (c AgentPresenceConfig) transport(reader bool) (presenceTransport, error) {
	e := c.Enrollment
	ids := []string{e.AgentID, e.TenantID, e.ClusterUID, e.NodeUID}
	for _, id := range ids {
		if !presenceID.MatchString(id) {
			return presenceTransport{}, errAgentPresenceConfig
		}
	}
	host, port, addressErr := net.SplitHostPort(c.Address)
	portNum, portErr := strconv.ParseUint(port, 10, 16)
	if c.Version != "v1alpha1" || addressErr != nil || host == "" || portErr != nil || (!reader && (portNum == 0 || c.ServerName == "")) ||
		!presenceBoot.MatchString(e.BootID) || e.Epoch == 0 || !time.Now().Before(e.ExpiresAt) ||
		!purposeURI(e.AgentURI, "/vetomesh/presence/agent/"+e.AgentID) || !purposeURI(e.ReaderURI, "/vetomesh/presence/reader") ||
		e.AgentLeafDigest == e.ReaderLeafDigest {
		return presenceTransport{}, errAgentPresenceConfig
	}
	agentPin, agentOK := presenceDigest(e.AgentLeafDigest)
	readerPin, readerOK := presenceDigest(e.ReaderLeafDigest)
	if !agentOK || !readerOK {
		return presenceTransport{}, errAgentPresenceConfig
	}
	localPin, remotePin := agentPin, readerPin
	localURI, remoteURI := e.AgentURI, e.ReaderURI
	localUsage, remoteUsage := x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth
	if reader {
		localPin, remotePin = readerPin, agentPin
		localURI, remoteURI = e.ReaderURI, e.AgentURI
		localUsage, remoteUsage = x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	}
	cert, err := tls.X509KeyPair(c.Certificate, c.Key)
	if err != nil || !presenceLeaf(cert.Leaf, localURI, localPin, localUsage) {
		return presenceTransport{}, errAgentPresenceConfig
	}
	roots, err := enrolledAPIRoots(c.Roots)
	if err != nil {
		return presenceTransport{}, errAgentPresenceConfig
	}
	now := time.Now()
	until := earlier(e.ExpiresAt, cert.Leaf.NotAfter)
	if now.Before(cert.Leaf.NotBefore) || !now.Before(until) {
		return presenceTransport{}, errAgentPresenceConfig
	}
	peerUntil := func(state tls.ConnectionState, at time.Time) time.Time {
		until := presencePeerUntil(state, remoteURI, remotePin, remoteUsage, at)
		if !until.IsZero() && bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo, state.PeerCertificates[0].RawSubjectPublicKeyInfo) {
			return time.Time{}
		}
		return until
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{presenceProtocol}, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if peerUntil(s, time.Now()).IsZero() {
				return ErrAgentPresenceUnavailable
			}
			return nil
		}}
	if reader {
		config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, roots
	} else {
		config.ServerName, config.RootCAs = c.ServerName, roots
	}
	return presenceTransport{e.AgentIdentity, c.Address, until, config, peerUntil}, nil
}

func purposeURI(s, expectedPath string) bool {
	if !validRuntimePeerURI(s) {
		return false
	}
	u, _ := url.Parse(s)
	return u.Path == expectedPath
}

func presenceDigest(s string) ([32]byte, bool) {
	if len(s) != len("sha256:")+hex.EncodedLen(sha256.Size) {
		return [32]byte{}, false
	}
	pin, err := hex.DecodeString(s[len("sha256:"):])
	if err != nil || s != "sha256:"+hex.EncodeToString(pin) {
		return [32]byte{}, false
	}
	return [32]byte(pin), true
}

func presenceLeaf(leaf *x509.Certificate, uri string, pin [32]byte, use x509.ExtKeyUsage) bool {
	return leaf != nil && !leaf.IsCA && sha256.Sum256(leaf.Raw) == pin && len(leaf.URIs) == 1 &&
		leaf.URIs[0] != nil && leaf.URIs[0].String() == uri && len(leaf.ExtKeyUsage) == 1 && leaf.ExtKeyUsage[0] == use
}

func presencePeerUntil(s tls.ConnectionState, uri string, pin [32]byte, use x509.ExtKeyUsage, now time.Time) time.Time {
	if s.DidResume || s.NegotiatedProtocol != presenceProtocol || len(s.PeerCertificates) == 0 || !presenceLeaf(s.PeerCertificates[0], uri, pin, use) {
		return time.Time{}
	}
	for _, chain := range s.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(s.PeerCertificates[0]) {
			continue
		}
		until := chain[0].NotAfter
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				until = time.Time{}
				break
			}
			until = earlier(until, cert.NotAfter)
		}
		if !until.IsZero() {
			return until
		}
	}
	return time.Time{}
}

// AgentPresence is process-local, time-bounded diagnostic evidence.
type AgentPresence struct {
	identity                    AgentIdentity
	observed, until, localUntil time.Time
}

type AgentPresenceReport struct {
	AgentIdentity
	ObservedAt time.Time `json:"observedAt"`
	ValidUntil time.Time `json:"validUntil"`
}

func (p AgentPresence) Current(want AgentIdentity) (AgentPresenceReport, bool) {
	now := time.Now()
	if p.identity != want || wall(now).Before(p.observed) || !now.Before(p.localUntil) || !wall(now).Before(p.until) {
		return AgentPresenceReport{}, false
	}
	return AgentPresenceReport{p.identity, p.observed, earlier(p.until, wall(now.Add(p.localUntil.Sub(now))))}, true
}

const presenceFrameSize = 2 * sha256.Size

func identityDigest(identity AgentIdentity) [32]byte {
	data, _ := json.Marshal(identity)
	return sha256.Sum256(data)
}

func ReadAgentPresence(ctx context.Context, c AgentPresenceConfig, ready func(string) error) (AgentPresence, error) {
	t, err := c.transport(true)
	if err != nil {
		return AgentPresence{}, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, min(presenceAttempt, t.until.Sub(wall(start))))
	defer cancel()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", t.address)
	if err != nil {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	defer l.Close()
	stopListener := context.AfterFunc(ctx, func() { l.Close() })
	defer stopListener()
	if ready != nil {
		if err := ready(l.Addr().String()); err != nil {
			return AgentPresence{}, err
		}
	}
	for ctx.Err() == nil {
		conn, err := l.Accept()
		if err != nil {
			break
		}
		attempt, stop := context.WithTimeout(ctx, presencePeerLimit)
		view, err := t.receive(attempt, conn, start)
		stop()
		if err == nil {
			return view, nil
		}
	}
	return AgentPresence{}, ErrAgentPresenceUnavailable
}

func (t presenceTransport) receive(ctx context.Context, conn net.Conn, start time.Time) (AgentPresence, error) {
	defer conn.Close()
	stopConn := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopConn()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	peer := tls.Server(conn, t.tls)
	if peer.HandshakeContext(ctx) != nil {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	var challenge [sha256.Size]byte
	var response [presenceFrameSize]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	scope := identityDigest(t.identity)
	issued := time.Now()
	if n, err := peer.Write(challenge[:]); err != nil || n != len(challenge) {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	if _, err := io.ReadFull(peer, response[:]); err != nil || subtle.ConstantTimeCompare(challenge[:], response[:sha256.Size]) != 1 ||
		subtle.ConstantTimeCompare(scope[:], response[sha256.Size:]) != 1 {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	now := time.Now()
	until := earlier(t.until, t.peerUntil(peer.ConnectionState(), now))
	localUntil := earlier(issued.Add(presenceWindow), start.Add(until.Sub(wall(start))))
	if ctx.Err() != nil || wall(issued).Before(wall(start)) || wall(now).Before(wall(issued)) || !now.Before(localUntil) || !wall(now).Before(until) {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	if n, err := peer.Write([]byte{1}); n != 1 || err != nil {
		return AgentPresence{}, ErrAgentPresenceUnavailable
	}
	return AgentPresence{t.identity, wall(now), earlier(wall(localUntil), until), localUntil}, nil
}

// NewAgentPresenceProducer starts no goroutines. The caller must bind the run
// function to the lifetime of the installed agent it identifies.
func NewAgentPresenceProducer(c AgentPresenceConfig, currentBoot func() string) (func(context.Context), error) {
	t, err := c.transport(false)
	if err != nil || currentBoot == nil || currentBoot() != t.identity.BootID {
		return nil, errAgentPresenceConfig
	}
	localUntil := time.Now().Add(time.Until(t.until))
	return func(ctx context.Context) {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for ctx.Err() == nil && time.Now().Before(localUntil) && time.Now().Before(t.until) && currentBoot() == t.identity.BootID {
			t.respond(ctx, currentBoot)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}, nil
}

func (t presenceTransport) respond(ctx context.Context, currentBoot func() string) {
	ctx, cancel := context.WithTimeout(ctx, min(presenceAttempt, time.Until(t.until)))
	defer cancel()
	conn, err := (&tls.Dialer{Config: t.tls}).DialContext(ctx, "tcp", t.address)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	var response [presenceFrameSize]byte
	scope := identityDigest(t.identity)
	if _, err := io.ReadFull(conn, response[:sha256.Size]); err != nil || currentBoot() != t.identity.BootID {
		return
	}
	copy(response[sha256.Size:], scope[:])
	now := time.Now()
	if ctx.Err() != nil || !now.Before(t.until) || t.peerUntil(conn.(*tls.Conn).ConnectionState(), now).IsZero() {
		return
	}
	if n, err := conn.Write(response[:]); err != nil || n != len(response) {
		return
	}
	var acknowledged [1]byte
	_, _ = io.ReadFull(conn, acknowledged[:])
}
