package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	kjson "sigs.k8s.io/json"
)

type vectorDestination struct {
	StoreID   string `json:"storeID"`
	TenantID  string `json:"tenantID"`
	ProfileID string `json:"profileID"`
	Endpoint  string `json:"endpoint"`
	CAFile    string `json:"caFile"`
	CertFile  string `json:"certFile"`
	KeyFile   string `json:"keyFile"`
}

func deliverVector(ctx context.Context, policy *collector.ReexportPolicy, request collector.ReexportRequest, config string, out io.Writer) error {
	data, err := collector.ReadAdminFile(config, 64<<10)
	if err != nil {
		return errors.New("could not load Vector destination")
	}
	var dst vectorDestination
	problems, err := kjson.UnmarshalStrict(data, &dst)
	if err != nil || len(problems) != 0 {
		return errors.New("invalid Vector destination")
	}
	payload, err := policy.ExportVector(request, dst.StoreID, dst.TenantID, dst.ProfileID)
	if err != nil {
		return err
	}
	if err := dst.post(ctx, payload); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"stage": "VECTOR_ACCEPTED", "eventID": request.EventID, "profileID": request.ProfileID})
}

func (d vectorDestination) post(ctx context.Context, payload []byte) error {
	u, err := url.Parse(d.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.EscapedPath() != "/v1/events" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("Vector requires an HTTPS /v1/events endpoint")
	}
	ca, err := collector.ReadAdminFile(d.CAFile, 1<<20)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid Vector server CA")
	}
	cert, err := collector.ReadAdminFile(d.CertFile, 1<<20)
	if err != nil {
		return errors.New("could not read Vector client certificate")
	}
	key, err := collector.ReadAdminFile(d.KeyFile, 1<<20)
	if err != nil {
		return errors.New("could not read Vector client key")
	}
	identity, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return errors.New("invalid Vector client identity")
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext:         vectorDialTLS(roots, identity),
			MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
		},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return errors.New("invalid Vector request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Vector acceptance unconfirmed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("Vector acceptance unconfirmed (HTTP %d)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1))
	if err != nil || len(body) != 0 {
		return errors.New("invalid Vector acknowledgement")
	}
	return nil
}

// Check the completed handshake before giving HTTP a connection for event bytes.
func vectorDialTLS(roots *x509.CertPool, identity tls.Certificate) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		presented := false
		dialer := tls.Dialer{Config: &tls.Config{
			RootCAs: roots, MinVersion: tls.VersionTLS12,
			// The pinned Vector receiver supports TLS 1.2. Limit that version to ECDHE and AEAD.
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := request.SupportsCertificate(&identity); err != nil {
					return nil, err
				}
				presented = true
				return &identity, nil
			},
		}}
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if !presented {
			conn.Close()
			return nil, errors.New("Vector did not request the enrolled client certificate")
		}
		return conn, nil
	}
}
