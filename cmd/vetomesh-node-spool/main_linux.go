// The operator provisions this asynchronous spool outside the kernel decision path.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
	kjson "sigs.k8s.io/json"
)

func main() {
	ctx := context.Background()
	if len(os.Args) > 1 && os.Args[1] == "deliver" {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
	}
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vetomesh-node-spool {init|enqueue|recover|deliver|stats|gaps|prune} --help")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "existing private local spool directory")
	path := fs.String("config", "", "independently enrolled spool configuration JSON")
	var destination string
	var limit int
	var follow bool
	if args[0] == "deliver" {
		fs.StringVar(&destination, "destination", "", "independent collector destination JSON")
		fs.IntVar(&limit, "limit", 128, "maximum events per delivery checkpoint")
		fs.BoolVar(&follow, "follow", false, "poll and retry with bounded backoff")
	}
	if args[0] == "gaps" && !validGapArgs(args[1:]) {
		return errors.New("provide --dir and --config once each or run gaps --help separately")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *dir == "" || *path == "" || fs.NArg() != 0 {
		return errors.New("provide --dir and --config (see --help)")
	}
	switch args[0] {
	case "init", "enqueue", "recover", "deliver", "stats", "gaps", "prune":
	default:
		return errors.New("unknown node spool command")
	}
	var config telemetry.SpoolConfig
	if err := readConfig(*path, &config); err != nil {
		return err
	}
	if args[0] == "init" {
		return telemetry.InitializeSpool(*dir, config)
	}
	s, err := telemetry.OpenSpool(*dir, config)
	if err != nil {
		return err
	}
	defer s.Close()
	enc := json.NewEncoder(output)
	switch args[0] {
	case "gaps":
		window, err := s.SequenceWindow()
		if err != nil {
			return err
		}
		return writeGaps(enc, config, window)
	case "enqueue":
		return enqueue(ctx, s, config.Stream, input, enc)
	case "deliver":
		var dest telemetry.CollectorDestination
		if err := readConfig(destination, &dest); err != nil {
			return err
		}
		client, err := telemetry.NewCollectorClient(dest)
		if err != nil {
			return err
		}
		defer client.Close()
		return deliver(ctx, s, client, limit, follow, enc)
	case "prune":
		n, err := s.PruneAcknowledged()
		if err != nil {
			return err
		}
		return enc.Encode(struct{ RetiredRecords int }{n})
	default:
		stats, err := s.Stats()
		if err != nil {
			return err
		}
		return enc.Encode(stats)
	}
}

func readConfig(path string, value any) error {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("node spool configuration is unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("node spool configuration is unavailable")
	}
	defer f.Close()
	const maxConfig = 8 << 10
	raw, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(raw) > maxConfig || !decode(raw, value) {
		return errors.New("invalid or oversized node spool configuration")
	}
	return nil
}

func decode(raw []byte, value any) bool {
	problems, err := kjson.UnmarshalStrict(raw, value)
	return err == nil && len(problems) == 0
}

type sourceLine struct {
	Sequence    string                 `json:"sequence"`
	HostPID     uint32                 `json:"hostPID,omitempty"`
	StartTimeNS string                 `json:"startTimeNS,omitempty"`
	Fact        telemetry.ObservedFact `json:"fact"`
	Native      []byte                 `json:"native"`
}

func parseSequence(raw string) (uint64, error) {
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != raw {
		return 0, errors.New("invalid canonical source position")
	}
	return n, nil
}

func enqueue(ctx context.Context, s *telemetry.Spool, stream telemetry.Stream, input io.Reader, enc *json.Encoder) error {
	lines := bufio.NewScanner(input)
	lines.Buffer(make([]byte, 4096), 2*telemetry.MaxNativeBytes)
	events := make([]telemetry.Envelope, 0, telemetry.MaxSpoolBatch)
	var batchBytes int
	flush := func() error {
		if len(events) == 0 {
			return nil
		}
		positions, err := s.AppendBatch(events)
		if err != nil {
			var pressure *telemetry.WALPressure
			if errors.As(err, &pressure) {
				if outputErr := enc.Encode(pressure); outputErr != nil {
					return errors.Join(err, outputErr)
				}
			}
			return err
		}
		for i, pos := range positions {
			if err := enc.Encode(struct {
				Position telemetry.WALPosition
				EventID  string
			}{pos, events[i].ID()}); err != nil {
				return err
			}
		}
		clear(events)
		events, batchBytes = events[:0], 0
		return nil
	}
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var record sourceLine
		if !decode(lines.Bytes(), &record) {
			return errors.New("invalid source NDJSON record")
		}
		seq, err := parseSequence(record.Sequence)
		if err != nil {
			return err
		}
		process := telemetry.Process{HostPID: record.HostPID}
		if record.StartTimeNS != "" {
			process.StartTimeNS, err = parseSequence(record.StartTimeNS)
			if err != nil {
				return err
			}
		}
		e, err := telemetry.BuildEnvelope(telemetry.Observation{
			Stream: stream, Sequence: seq, Process: process, Fact: record.Fact, Native: record.Native,
		})
		if err != nil {
			return err
		}
		if len(events) == telemetry.MaxSpoolBatch || batchBytes+len(record.Native) > 4<<20 {
			if err := flush(); err != nil {
				return err
			}
		}
		batchBytes += len(record.Native)
		events = append(events, e)
	}
	if err := lines.Err(); err != nil {
		return err
	}
	return flush()
}

func deliver(ctx context.Context, s *telemetry.Spool, client *telemetry.CollectorClient, limit int, follow bool, enc *json.Encoder) error {
	const base = 250 * time.Millisecond
	delay := base
	for {
		result, err := s.Deliver(ctx, client, limit)
		if !follow || result.Attempted != 0 || err != nil {
			report := struct {
				telemetry.DeliveryResult
				Error string `json:",omitempty"`
			}{DeliveryResult: result}
			if err != nil {
				report.Error = err.Error()
			}
			if outputErr := enc.Encode(report); outputErr != nil {
				return outputErr
			}
		}
		if !follow || errors.Is(err, telemetry.ErrSpoolDestination) || errors.Is(err, telemetry.ErrWALUncertain) ||
			errors.Is(err, telemetry.ErrWALCorrupt) || errors.Is(err, telemetry.ErrSpoolBatch) {
			return err
		}
		if err == nil {
			delay = base
			if result.Verified == limit {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if err != nil {
			delay = min(2*delay, 30*time.Second)
		}
	}
}
