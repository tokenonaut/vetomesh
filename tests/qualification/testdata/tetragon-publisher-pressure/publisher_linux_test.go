// This qualification fixture is compiled only in a disposable upstream checkout.
package exporter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/lumberjack/v2"
	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/encoder"
	tetragongrpc "github.com/cilium/tetragon/pkg/grpc"
	"github.com/cilium/tetragon/pkg/metrics/eventmetrics"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/pflag"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type qaFileWriter struct {
	file    *lumberjack.Logger
	gate    chan struct{}
	entered chan struct{}
	written chan error
	once    sync.Once
}

func (w *qaFileWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	if w.gate != nil {
		<-w.gate
	}
	n, err := w.file.Write(p)
	w.written <- err
	return n, err
}

func (w *qaFileWriter) Close() error {
	return w.file.Close()
}

func (w *qaFileWriter) waitWritten(t *testing.T, ctx context.Context, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		select {
		case err := <-w.written:
			if err != nil {
				t.Fatalf("stock logger did not write: %v", err)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %d completed writes", count)
		}
	}
}

func qaID(n int) string {
	return fmt.Sprintf("qa-inert-%06d", n)
}

func qaReadIDs(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		var row struct {
			NodeName    string `json:"node_name"`
			Time        string `json:"time"`
			ProcessExec struct {
				Process struct {
					ExecID string `json:"exec_id"`
					Binary string `json:"binary"`
				} `json:"process"`
			} `json:"process_exec"`
		}
		if err := json.Unmarshal(s.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if row.NodeName != "vetomesh-offline-qa" || row.Time != "2009-02-13T23:31:30Z" ||
			row.ProcessExec.Process.Binary != "/qa-inert/echo" {
			t.Fatal("exported JSON changed the synthetic event fields")
		}
		got = append(got, row.ProcessExec.Process.ExecID)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestQAPublisherFileQueueOverflowAndRecovery(t *testing.T) {
	directory := os.Getenv("VETOMESH_PUBLISHER_PRESSURE_EVIDENCE")
	if directory == "" {
		t.Fatal("run the fixture with its isolated qualification script")
	}
	flags := pflag.NewFlagSet("tetragon-qa", pflag.ContinueOnError)
	option.AddFlags(flags)
	defaultQueue, err := flags.GetUint(option.KeyEventQueueSize)
	if err != nil || defaultQueue != 10000 {
		t.Fatalf("unexpected pinned queue default: %d %v", defaultQueue, err)
	}
	original := option.Config
	t.Cleanup(func() { option.Config = original })
	// Input is already a userspace GetEventsResponse. No source event cache,
	// Kubernetes, profiling, filters, aggregation, writer rate limit or rotation.
	option.Config.DisableProcessCache = true
	option.Config.MetricsServer = ""
	option.Config.ExportFileRotationInterval = 0
	eventmetrics.NotifyOverflowedEvents.WithLabelValues().Add(0)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(eventmetrics.NotifyOverflowedEvents, eventsExportedTotal, eventsExportFailedTotal, rateLimitDropped)
	metrics := func(t *testing.T) map[string]float64 {
		t.Helper()
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]float64)
		for _, mf := range mfs {
			rows := mf.GetMetric()
			if len(rows) != 1 || len(rows[0].GetLabel()) != 0 || rows[0].GetCounter() == nil {
				t.Fatalf("expected one unlabeled stock counter for %s", mf.GetName())
			}
			out[mf.GetName()] = rows[0].GetCounter().GetValue()
		}
		if len(out) != 4 {
			t.Fatalf("expected all four production counters, got %v", out)
		}
		return out
	}
	const overflow = "tetragon_notify_overflowed_events_total"
	const exported = "tetragon_events_exported_total"
	for _, trial := range []struct {
		label         string
		configured    uint
		limit, excess int
	}{
		{"default", defaultQueue, int(defaultQueue), 37},
		{"configured", 8, 8, 17},
	} {
		if !t.Run(trial.label, func(t *testing.T) {
			option.Config.EventQueueSize = trial.configured
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			wg := new(sync.WaitGroup)
			pm, err := tetragongrpc.NewProcessManager(ctx, wg, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			fastPath := filepath.Join(directory, trial.label+"-fast.jsonl")
			slowPath := filepath.Join(directory, trial.label+"-slow.jsonl")
			makeWriter := func(path string) *qaFileWriter {
				return &qaFileWriter{
					file:    &lumberjack.Logger{Filename: path, MaxSize: 8, MaxBackups: 1, FileMode: 0600},
					entered: make(chan struct{}), written: make(chan error, trial.limit+trial.excess+3),
				}
			}
			fast, slow := makeWriter(fastPath), makeWriter(slowPath)
			slow.gate = make(chan struct{})
			release := sync.OnceFunc(func() { close(slow.gate) })
			stop := sync.OnceValue(func() bool {
				release()
				cancel()
				done := make(chan struct{})
				go func() { wg.Wait(); close(done) }()
				select {
				case <-done:
					return true
				case <-time.After(5 * time.Second):
					return false
				}
			})
			t.Cleanup(func() {
				if !stop() {
					t.Error("stock listeners did not detach during cleanup")
				} else if err := errors.Join(fast.Close(), slow.Close()); err != nil {
					t.Error(err)
				}
			})
			start := func(file *qaFileWriter, path string) {
				t.Helper()
				option.Config.ExportFilename = path
				req := &tetragon.GetEventsRequest{}
				e, err := NewExporter(ctx, req, pm.Server, encoder.NewProtojsonEncoder(NewExportedBytesTotalWriter(file)), file, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := e.Start(); err != nil {
					t.Fatal(err)
				}
			}
			start(slow, slowPath)
			start(fast, fastPath)
			stamp := timestamppb.New(time.Unix(1234567890, 0).UTC())
			notify := func(id string) {
				pm.NotifyListener(nil, &tetragon.GetEventsResponse{
					Event: &tetragon.GetEventsResponse_ProcessExec{ProcessExec: &tetragon.ProcessExec{
						Process: &tetragon.Process{ExecId: id, Binary: "/qa-inert/echo"},
					}}, Time: stamp,
				})
			}
			input := make([]string, 0, trial.limit+trial.excess+2)
			publish := func(i int) {
				id := qaID(i)
				input = append(input, id)
				notify(id)
			}
			before := metrics(t)
			publish(0)
			select {
			case <-slow.entered:
			case <-ctx.Done():
				t.Fatal("slow consumer did not enter its blocked file write")
			}
			fast.waitWritten(t, ctx, 1)
			if _, err := os.Stat(slowPath); !os.IsNotExist(err) {
				t.Fatalf("slow file writer reached disk before release: %v", err)
			}
			for i := 1; i <= trial.limit; i++ {
				publish(i)
				fast.waitWritten(t, ctx, 1)
			}
			atLimit := metrics(t)
			if atLimit[overflow] != before[overflow] {
				t.Fatalf("dropped before the exact bound: %v", atLimit)
			}
			for i := trial.limit + 1; i <= trial.limit+trial.excess; i++ {
				publish(i)
				fast.waitWritten(t, ctx, 1)
			}
			blocked := metrics(t)
			if blocked[overflow]-before[overflow] != float64(trial.excess) {
				t.Fatalf("wrong production overflow delta: %v/%v", before, blocked)
			}
			if _, err := os.Stat(slowPath); !os.IsNotExist(err) {
				t.Fatalf("slow writer escaped its gate: %v", err)
			}
			release()
			slow.waitWritten(t, ctx, trial.limit+1)
			sentinel := trial.limit + trial.excess + 1
			publish(sentinel)
			slow.waitWritten(t, ctx, 1)
			fast.waitWritten(t, ctx, 1)
			if !stop() {
				t.Fatal("stock listeners did not drain and detach")
			}
			finished := metrics(t)
			if finished[overflow] != blocked[overflow] || finished[exported]-before[exported] != float64(2*(trial.limit+2)+trial.excess) ||
				finished["tetragon_events_export_failed_total"] != before["tetragon_events_export_failed_total"] ||
				finished["tetragon_export_ratelimit_events_dropped_total"] != before["tetragon_export_ratelimit_events_dropped_total"] {
				t.Fatalf("unexpected stock counters after drain: %v/%v", before, finished)
			}
			// Publish only to check that both stock listeners were detached.
			detachedProbe := qaID(sentinel + 1)
			notify(detachedProbe)
			if !maps.Equal(metrics(t), finished) {
				t.Fatal("a detached listener still counted an event or loss")
			}
			if len(input) != sentinel+1 {
				t.Fatalf("published %d inputs, want %d", len(input), sentinel+1)
			}
			for i, id := range input {
				if id != qaID(i) {
					t.Fatalf("input %d had the wrong synthetic identity: %s", i, id)
				}
			}
			wantSlow := append(slices.Clone(input[:trial.limit+1]), input[sentinel])
			gotFast, gotSlow := qaReadIDs(t, fastPath), qaReadIDs(t, slowPath)
			if !slices.Equal(gotFast, input) || !slices.Equal(gotSlow, wantSlow) {
				t.Fatalf("file ID order or reconciliation differs: fast %d/%d slow %d/%d", len(gotFast), len(input), len(gotSlow), len(wantSlow))
			}
			if err := os.WriteFile(filepath.Join(directory, trial.label+"-input.txt"), []byte(strings.Join(input, "\n")+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := json.MarshalIndent(map[string]any{
				"queueLimit": trial.limit, "overflowDelta": trial.excess,
				"blockingWritesInFlight": 1, "attemptedPerListener": len(input), "slowExported": len(gotSlow), "fastExported": len(gotFast),
				"before": before, "atLimit": atLimit, "blocked": blocked, "finished": finished,
				"fifoPrefixExact": true, "sentinelReachedBoth": true, "listenersDetached": true, "detachedProbeID": detachedProbe,
			}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, trial.label+"-counters.json"), report, 0600); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: queue=%d overflow=%d slow file=%d fast file=%d drain sentinel verified", trial.label, trial.limit, trial.excess, len(gotSlow), len(gotFast))
		}) {
			return
		}
	}
}
