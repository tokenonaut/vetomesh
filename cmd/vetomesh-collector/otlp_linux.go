package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/exporters"
)

type otlpOptions struct {
	endpoint, ca, cert, key string
	tenants                 []string
}

func (o *otlpOptions) flags() {
	flag.StringVar(&o.endpoint, "otlp-endpoint", "", "HTTPS OTLP/HTTP JSON logs endpoint")
	flag.StringVar(&o.ca, "otlp-ca", "", "trusted OTLP server CA PEM")
	flag.StringVar(&o.cert, "otlp-cert", "", "OTLP client certificate PEM")
	flag.StringVar(&o.key, "otlp-key", "", "OTLP client private key PEM")
	flag.Func("otlp-tenant", "authorize this enrolled tenant for export; repeat for each tenant", func(tenant string) error {
		if len(o.tenants) >= 4096 {
			return errors.New("too many OTLP tenant identifiers")
		}
		o.tenants = append(o.tenants, tenant)
		return nil
	})
}

func (o otlpOptions) configured() bool {
	return o.endpoint != "" || o.ca != "" || o.cert != "" || o.key != "" || len(o.tenants) != 0
}

func (o otlpOptions) open(store *collector.Store) (*collector.OTLPDelivery, error) {
	if !o.configured() {
		return nil, nil
	}
	if o.endpoint == "" || o.ca == "" || o.cert == "" || o.key == "" || len(o.tenants) == 0 {
		return nil, errors.New("provide -otlp-endpoint, -otlp-ca, -otlp-cert, -otlp-key and at least one -otlp-tenant")
	}
	ca, err := os.Open(o.ca)
	if err != nil {
		return nil, err
	}
	defer ca.Close()
	const maxCAs = 1 << 20
	pem, err := io.ReadAll(io.LimitReader(ca, maxCAs+1))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if len(pem) > maxCAs || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid or oversized OTLP CA bundle")
	}
	identity, err := tls.LoadX509KeyPair(o.cert, o.key)
	if err != nil {
		return nil, err
	}
	client, err := exporters.NewOTLPClient(o.endpoint, roots, identity)
	if err != nil {
		return nil, err
	}
	delivery, err := collector.NewOTLPDelivery(store, client, o.tenants)
	if err != nil {
		client.Close()
		return nil, err
	}
	return delivery, nil
}
