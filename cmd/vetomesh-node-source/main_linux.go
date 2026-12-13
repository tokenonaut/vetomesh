// Command vetomesh-node-source forwards the enrolled vm37 observation export.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/nodesource"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, nodesource.InstalledEvidence); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer, evidence func(nodesource.Config) (nodesource.Evidence, error)) error {
	if len(args) == 0 || args[0] != "init" && args[0] != "run" && args[0] != "drain" && args[0] != "status" {
		return errors.New("usage: vetomesh-node-source {init|run|drain|status} --config PATH")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("config", "/etc/vetomesh/node-source.json", "trusted node source enrollment")
	presence := flags.String("presence", "", "separate agent presence enrollment for run")
	appendEvidence := flags.Bool("append-evidence", false, "write only freshly measured local append NDJSON during run")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || args[0] != "run" && (*presence != "" || *appendEvidence) {
		return errors.New("unexpected node source argument")
	}
	cfg, err := nodesource.ReadConfig(*path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if args[0] == "status" || args[0] == "drain" {
		s, err := nodesource.OpenDrain(cfg)
		if err != nil {
			return err
		}
		defer s.Close()
		if args[0] == "drain" {
			if err := s.Drain(ctx); err != nil {
				return err
			}
		}
		status, err := s.Status()
		if err != nil {
			return err
		}
		return enc.Encode(status)
	}
	proof, err := evidence(cfg)
	if err != nil {
		return err
	}
	if args[0] == "init" {
		if err := proof.VerifyCurrent(ctx); err != nil {
			return err
		}
		return nodesource.Initialize(cfg)
	}
	s, err := nodesource.Open(cfg, proof)
	if err != nil {
		return err
	}
	defer s.Close()
	if *appendEvidence {
		s.EnableAppendEvidence()
	}
	report := func(result nodesource.Result) error {
		if *appendEvidence {
			if result.AppendEvidence == nil {
				return nil
			}
			return enc.Encode(result.AppendEvidence)
		}
		return enc.Encode(struct {
			Boundary telemetry.Boundary
			Position telemetry.WALPosition
		}{telemetry.LocalWALFsync, result.Position})
	}
	if *presence != "" {
		return s.RunWithPresence(ctx, report, *presence)
	}
	return s.Run(ctx, report)
}
