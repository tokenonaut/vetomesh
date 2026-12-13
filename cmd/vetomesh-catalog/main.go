// Command vetomesh-catalog publishes and serves release discovery snapshots.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

func validateListener(addr, cert, key string) error {
	if (cert == "") != (key == "") {
		return errors.New("provide both TLS certificate and key")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if cert == "" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() {
			return errors.New("cleartext listener requires a numeric loopback address")
		}
	}
	return nil
}

func run() error {
	path := flag.String("index", "", "path to the release index in NDJSON format")
	postgres := flag.Bool("postgres", false, "serve from the database configured by VETOMESH_CATALOG_DSN")
	publish := flag.String("publish", "", "publish an NDJSON snapshot to the database configured by VETOMESH_CATALOG_DSN")
	publishChannel := flag.String("publish-channel", "", "publish one signed channel envelope to PostgreSQL")
	channelPolicy := flag.String("channel-policy", "", "administrator-pinned channel trust policy JSON")
	publishEvidencePath := flag.String("publish-evidence", "", "publish verified detached release evidence to PostgreSQL")
	evidencePolicy := flag.String("evidence-policy", "", "local T02 verification policy for evidence publication")
	evidenceLayout := flag.String("evidence-layout", "", "local OCI layout for evidence publication; defaults to remote registry")
	serveEvidence := flag.Bool("release-evidence", false, "serve immutable release evidence from the PostgreSQL evidence schema")
	addr := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	cert := flag.String("tls-cert", "", "PEM server certificate")
	key := flag.String("tls-key", "", "PEM server private key")
	flag.Parse()
	if flag.NArg() != 0 || !validMode(*path, *postgres, *publish, *publishChannel, *publishEvidencePath) {
		return errors.New("choose exactly one of -index FILE, -postgres, -publish FILE, -publish-channel FILE or -publish-evidence FILE")
	}
	if (*publishChannel != "" && *channelPolicy == "") || (*channelPolicy != "" && !*postgres && *publishChannel == "") {
		return errors.New("provide -channel-policy with -publish-channel or optionally with -postgres")
	}
	if (*publishEvidencePath != "") != (*evidencePolicy != "") || (*evidenceLayout != "" && *publishEvidencePath == "") ||
		(*serveEvidence && !*postgres) {
		return errors.New("provide -evidence-policy with -publish-evidence, and use -release-evidence with -postgres")
	}
	if *publishEvidencePath != "" {
		return publishEvidence(*publishEvidencePath, *evidencePolicy, *evidenceLayout)
	}
	var policy *signatures.ChannelPolicy
	if *channelPolicy != "" {
		var err error
		policy, err = loadChannelPolicy(*channelPolicy)
		if err != nil {
			return err
		}
	}
	if *publishChannel != "" {
		return publishSnapshot(*publishChannel, policy)
	}
	if *publish != "" {
		return publishSnapshot(*publish, nil)
	}
	if err := validateListener(*addr, *cert, *key); err != nil {
		return err
	}
	var handler http.Handler
	if *postgres {
		db, err := openDatabase()
		if err != nil {
			return err
		}
		defer db.Close()
		handler = db
		if policy != nil {
			handler = db.WithChannels(policy)
		}
		if *serveEvidence {
			handler = db.WithEvidence(handler)
		}
	} else {
		index, err := loadIndex(*path)
		if err != nil {
			return err
		}
		handler = index
	}
	server := &http.Server{
		Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if *cert != "" {
		return server.ListenAndServeTLS(*cert, *key)
	}
	return server.ListenAndServe()
}

func validMode(path string, postgres bool, publish, publishChannel, evidence string) bool {
	if evidence != "" {
		return path == "" && !postgres && publish == "" && publishChannel == ""
	}
	if postgres {
		return path == "" && publish == "" && publishChannel == ""
	}
	if publishChannel != "" {
		return path == "" && publish == ""
	}
	return (path != "") != (publish != "")
}

func publishEvidence(path, policyPath, layout string) error {
	body, err := oci.ReadSidecar(path, catalog.MaxEvidenceBytes)
	if err != nil {
		return err
	}
	policy, err := oci.ReadSidecar(policyPath, signatures.MaxDocumentBytes)
	if err != nil {
		return err
	}
	db, err := openDatabase()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return db.PublishEvidence(ctx, bytes.NewReader(body), policy, layout)
}

func loadIndex(path string) (*catalog.Index, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	index, err := catalog.Load(file)
	return index, errors.Join(err, file.Close())
}

func openDatabase() (*catalog.Postgres, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return catalog.OpenPostgres(ctx, os.Getenv("VETOMESH_CATALOG_DSN"))
}

func loadChannelPolicy(path string) (*signatures.ChannelPolicy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, signatures.MaxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	return signatures.ParseChannelPolicy(raw)
}

func publishSnapshot(path string, policy *signatures.ChannelPolicy) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	db, err := openDatabase()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if policy != nil {
		return db.PublishChannel(ctx, policy, file)
	}
	return db.Publish(ctx, file)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
