// Command vetomesh-collector serves the initial Linux file-backed HTTPS receiver.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	kjson "sigs.k8s.io/json"
)

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "enable-reexport", "reexport", "read-native", "deliver-vector":
			return runAdmin(os.Args[1:], os.Stdout)
		}
	}
	initDir := flag.Bool("init", false, "initialize an existing private empty directory and exit")
	dir := flag.String("dir", "", "durable destination directory")
	id := flag.String("id", "", "durable destination identifier")
	format := flag.String("format", "files", "storage profile: files or compact")
	compactExport := flag.Bool("compact-reexport", false, "serve local read-only compact reexport lookups")
	compactRecords := flag.Int("compact-max-records", 2000000, "maximum retained compact records")
	compactBytes := flag.Int64("compact-max-bytes", 4<<30, "maximum charged compact storage bytes")
	listen := flag.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	cert := flag.String("cert", "", "server certificate PEM")
	key := flag.String("key", "", "server private key PEM")
	clientCA := flag.String("client-ca", "", "trusted client CA bundle PEM")
	enrollments := flag.String("enrollments", "", "administrator-provisioned enrollment JSON")
	receiptReaders := flag.String("receipt-readers", "", "independently enrolled receipt reader JSON")
	var otlp otlpOptions
	otlp.flags()
	flag.Parse()
	if *dir == "" || *id == "" || flag.NArg() != 0 {
		return errors.New("provide -dir and -id with no positional arguments")
	}
	compact := *format == "compact"
	if !compact && *format != "files" {
		return errors.New("unknown collector storage format")
	}
	if *compactExport && (!compact || *initDir) {
		return errors.New("-compact-reexport requires a serving compact collector")
	}
	if compact && otlp.configured() {
		return errors.New("the compact collector profile supports ingestion without the file exporter options")
	}
	limits := collector.CompactLimits{MaxRecords: *compactRecords, MaxBytes: *compactBytes}
	if *initDir {
		if otlp.configured() {
			return errors.New("initialize the collector before configuring OTLP")
		}
		if *receiptReaders != "" {
			return errors.New("-receipt-readers requires a serving collector")
		}
		if compact {
			return collector.InitializeCompact(*dir, *id, limits)
		}
		return collector.Initialize(*dir, *id)
	}
	pem, err := os.ReadFile(*clientCA)
	if err != nil {
		return err
	}
	cas := x509.NewCertPool()
	if !cas.AppendCertsFromPEM(pem) {
		return errors.New("empty client CA pool")
	}
	config, err := readEnrollmentFile(*enrollments, false)
	if err != nil {
		return err
	}
	var peers []collector.Enrollment
	if err := decodeEnrollments(config, &peers); err != nil {
		return err
	}
	var readers []collector.ReceiptEnrollment
	if *receiptReaders != "" {
		raw, err := readEnrollmentFile(*receiptReaders, true)
		if err != nil {
			return err
		}
		if err := decodeEnrollments(raw, &readers); err != nil {
			return err
		}
	}
	var ledger *collector.CompactStore
	var legacy *collector.Store
	var store interface {
		telemetry.Store
		collector.ReceiptLookup
	}
	if compact {
		ledger, err = collector.OpenCompact(*dir, *id, limits)
		if err != nil {
			return err
		}
		defer ledger.Close()

		store = ledger
	} else {
		legacy, err = collector.Open(*dir, *id)
		if err != nil {
			return err
		}
		defer legacy.Close()
		store = legacy
	}
	c, err := telemetry.NewCollector(store, telemetry.FinalDestinationCommit, *id)
	if err != nil {
		return err
	}
	var handler http.Handler
	if *receiptReaders != "" {
		handler, err = collector.NewReceiverWithReadback(c, peers, store, *id, readers)
	} else {
		handler, err = collector.NewReceiver(c, peers)
	}
	if err != nil {
		return err
	}
	identity, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	delivery, err := otlp.open(legacy)
	if err != nil {
		return err
	}
	if *compactExport {
		if err := ledger.EnableReexport(); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if delivery != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := delivery.Run(ctx, func(err error) { log.Print(err) }); err != nil && ctx.Err() == nil {
				log.Printf("OTLP delivery stopped: %v", err)
			}
		}()
		defer func() {
			stop()
			<-done
			_ = delivery.Close()
		}()
	}
	srv := http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{identity}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas, MinVersion: tls.VersionTLS13}}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err = srv.ServeTLS(listener, "", "")
	if ctx.Err() != nil && errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func readEnrollmentFile(path string, protectReaderEnrollment bool) ([]byte, error) {
	flags := os.O_RDONLY
	if protectReaderEnrollment {
		flags |= syscall.O_NONBLOCK
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if protectReaderEnrollment {
		// Check the opened target while supporting projected Secret symlinks.
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		stat := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
			stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("unsafe receipt reader enrollment file")
		}
	}
	const maxConfig = 4 << 20
	config, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(config) > maxConfig {
		return nil, errors.New("enrollment file exceeds limit")
	}
	return config, nil
}

func decodeEnrollments[T collector.Enrollment | collector.ReceiptEnrollment](config []byte, peers *[]T) error {
	problems, err := kjson.UnmarshalStrict(config, peers)
	if err != nil {
		return err
	}
	return errors.Join(problems...)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
