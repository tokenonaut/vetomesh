// Command vetomesh-console imports approved snapshots or serves one local session.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console"
	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/sbom"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("vetomesh-console", flag.ContinueOnError)
	var recovery checkpointOptions
	recovery.register(flags)
	dir := flags.String("dir", "", "private Linux ledger directory (unless using -postgres)")
	postgres := flags.Bool("postgres", false, "use the enrolled primary via VETOMESH_CONSOLE_DSN")
	migrate := flags.String("migrate-from", "", "copy a signed file ledger into PostgreSQL and exit")
	tenant := flags.String("tenant", "", "approved tenant ID (required)")
	source := flags.String("source", "", "approved source ID (required)")
	var pin ed25519.PublicKey
	flags.Func("source-key", "pinned Ed25519 public key (64 hex characters) for signed HTTP reports", func(value string) error {
		key, err := hex.DecodeString(value)
		if pin != nil || err != nil || len(key) != ed25519.PublicKeySize {
			return errors.New("expected a single 32-byte public key in hex")
		}
		pin = key
		return nil
	})
	prepare := flags.Bool("prepare", false, "validate -import and write unsigned snapshot JSON for external signing")
	packagePlan := flags.String("package-plan", "", "approved installed package plan for -prepare with -package-list")
	packageList := flags.String("package-list", "", "approved package database TSV for -prepare with -package-plan")
	roster := flags.String("assemble-linux", "", "combine signed Linux reports from -import using an approved roster file and exit")
	path := flags.String("import", "", "read a JSON snapshot or Linux report bundle and exit (- reads stdin)")
	bom := flags.String("sbom", "", "approved flat CycloneDX JSON file to include in this import")
	host := flags.String("host", "", "snapshot host ID for the image SBOM")
	root := flags.String("root", "", "filesystem identity for the image SBOM")
	port := flags.Int("port", 8787, "loopback port, or 0 to select a free port")
	var grants console.Grants
	flags.BoolVar(&grants.Export, "export", false, "allow software JSON downloads")
	flags.BoolVar(&grants.Host, "propose-host", false, "allow local host drafts")
	flags.BoolVar(&grants.System, "propose-system", false, "allow local system drafts")
	if err := parseOptions(flags, args); err != nil {
		return err
	}
	if !recovery.parsed(args) {
		return errors.New("missing flag value before a checkpoint option")
	}
	if flags.NArg() != 0 || *tenant == "" || *source == "" {
		return errors.New("provide -tenant and -source without positional arguments")
	}
	if requestsFlag(args, "package-plan") || requestsFlag(args, "package-list") {
		if !*prepare || *packagePlan == "-" || *packageList == "-" ||
			!onlyProducerFlags(flags, args, "prepare", "tenant", "source", "import", "package-plan", "package-list") {
			return errors.New("use -prepare with only -tenant, -source, -import, -package-plan and -package-list, each once")
		}
		return preparePackages(*path, *packagePlan, *packageList, *tenant, *source, input, out)
	}
	if requestsFlag(args, "assemble-linux") {
		if *roster == "-" || !onlyProducerFlags(flags, args, "tenant", "source", "import", "assemble-linux") {
			return errors.New("use -assemble-linux with only -tenant, -source and -import, each once")
		}
		return assembleLinux(*roster, *path, *tenant, *source, input, out)
	}
	if recovery.mode != "" && (pin == nil || !recovery.valid(flags)) {
		return errors.New("checkpoint operations require one signed store without imports or migration")
	}
	if *prepare {
		if !preparationFlags(flags) {
			return errors.New("use -prepare with -tenant, -source, -import and optionally -sbom, -host and -root only")
		}
		raw, image, err := readInventory(input, *path, *bom, *host, *root)
		if err != nil {
			return err
		}
		body, err := ledger.Prepare(raw, image, *tenant, *source, time.Now().UTC())
		if err != nil {
			return err
		}
		return writePrepared(out, body)
	}
	if *postgres == (*dir != "") || *port < 0 || *port > 65535 {
		return errors.New("provide either -dir or -postgres and a valid port. See -help")
	}
	if *postgres {
		if pin == nil || *path != "" || *bom != "" || *root != "" || *host != "" {
			return errors.New("PostgreSQL requires -source-key and signed reports only")
		}
		dsn := os.Getenv("VETOMESH_CONSOLE_DSN")
		if dsn == "" {
			return errors.New("set VETOMESH_CONSOLE_DSN for the enrolled login")
		}
		pool, err := sql.Open("postgres", dsn)
		if err != nil {
			return errors.New("invalid console database configuration")
		}
		defer pool.Close()
		startup, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		store, err := ledger.OpenPostgres(startup, pool, *tenant, *source, pin)
		if err != nil {
			return err
		}
		if *migrate != "" {
			if err := store.Migrate(startup, *migrate); err != nil {
				return err
			}
			fmt.Fprintln(out, "Signed history copied. No runtime changes.")
			return nil
		}
		cancel()
		if recovery.mode != "" {
			if _, err := recovery.check(store, out); err != nil || recovery.mode != "require-checkpoint" {
				return err
			}
		}
		return serve(ctx, store, *port, grants, out)
	}
	if *migrate != "" {
		return errors.New("-migrate-from requires -postgres")
	}
	if (*bom != "" || *host != "" || *root != "") && (*path == "" || *bom == "" || *host == "" || *root == "") {
		return errors.New("image metadata requires -import, -sbom, -host and -root together")
	}
	var db *ledger.Store
	var err error
	if recovery.mode != "" {
		db, err = ledger.OpenExistingSigned(*dir, *tenant, *source, pin)
	} else if pin != nil {
		if *path != "" {
			return errors.New("a signed source does not accept manual imports")
		}
		db, err = ledger.OpenSigned(*dir, *tenant, *source, pin)
	} else {
		db, err = ledger.Open(*dir, *tenant, *source)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	if recovery.mode != "" {
		expected, err := recovery.check(db, out)
		if err != nil || recovery.mode != "require-checkpoint" {
			return err
		}
		if err := db.ResumeSigned(expected); err != nil {
			return err
		}
	}
	if *path != "" {
		raw, image, err := readInventory(input, *path, *bom, *host, *root)
		if err != nil {
			return err
		}
		if err = db.ImportWithImage(raw, image, time.Now().UTC()); err != nil {
			return err
		}
		fmt.Fprintln(out, "Snapshot accepted. No runtime changes.")
		return nil
	}
	return serve(ctx, db, *port, grants, out)
}

// A mixed help request must never signal success to an import, signing or
// restore pipeline. FlagSet errors can echo input paths and argument values.
func parseOptions(flags *flag.FlagSet, args []string) error {
	for _, arg := range args {
		switch arg {
		case "-help", "--help", "-h", "--h":
			if len(args) == 1 {
				return flags.Parse(args)
			}
			return errors.New("run -help separately")
		}
	}
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid console options. Run -help separately")
	}
	return nil
}

// A missing value can consume the mode as a string argument. Never fall
// through to a normal store operation in that case.
func requestsFlag(args []string, name string) bool {
	for _, arg := range args {
		key, _, _ := strings.Cut(arg, "=")
		if key == "-"+name || key == "--"+name {
			return true
		}
	}
	return false
}

func onlyProducerFlags(flags *flag.FlagSet, args []string, required ...string) bool {
	valid := flags.NFlag() == len(required)
	flags.Visit(func(f *flag.Flag) {
		if !slices.Contains(required, f.Name) || f.Value.String() == "" {
			valid = false
		}
	})
	// FlagSet only retains the last occurrence. Require explicit equals
	// syntax for literal values that look like flags. A lone - is stdin.
	count := 0
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && arg != "-" {
			count++
		}
	}
	return valid && count == len(required)
}

func readProducerInput(input io.Reader, path string, limit int64) ([]byte, error) {
	var raw []byte
	var err error
	if path == "-" {
		if input == nil {
			return nil, errors.New("missing producer input")
		}
		raw, err = io.ReadAll(io.LimitReader(input, limit+1))
	} else {
		raw, err = oci.ReadLocalArtifact(path, limit)
	}
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("cannot read producer input within the size limit")
	}
	return raw, nil
}

func writePrepared(out io.Writer, body []byte) error {
	n, err := out.Write(body)
	if err == nil && n != len(body) {
		return io.ErrShortWrite
	}
	return err
}

// Preparation never opens a ledger, connects to a database or starts HTTP.
// Reject explicitly supplied server flags even when they match their defaults.
func preparationFlags(flags *flag.FlagSet) bool {
	valid := true
	imageFlags := 0
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "prepare", "tenant", "source", "import":
		case "sbom", "host", "root":
			imageFlags++
		default:
			valid = false
		}
		if f.Value.String() == "" {
			valid = false
		}
	})
	return valid && flags.Lookup("import").Value.String() != "" && (imageFlags == 0 || imageFlags == 3)
}

func readInventory(input io.Reader, path, bom, host, root string) ([]byte, []model.Software, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		input = f
	}
	raw, err := io.ReadAll(io.LimitReader(input, ledger.MaxImportBytes+1))
	if err != nil || bom == "" {
		return raw, nil, err
	}
	f, err := os.Open(bom)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, sbom.MaxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	image, err := sbom.Components(data, host, root)
	return raw, image, err
}

func serve(ctx context.Context, db console.SourceLedger, port int, grants console.Grants, out io.Writer) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	defer listener.Close()
	token := rand.Text()
	address := listener.Addr().String()
	srv := &http.Server{Handler: console.SourceHandler(db, address, token, grants),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 8192}
	// Only the launching process receives the ephemeral token. Never put it in a URL.
	if _, err = fmt.Fprintf(out, "Local console http://%s/\nAccess token: %s\n", address, token); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
