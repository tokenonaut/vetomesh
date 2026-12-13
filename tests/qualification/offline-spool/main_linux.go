// Command offline-spool measures an isolated node spool on a local Linux volume.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
)

const offered = 500

type result struct {
	Spool                                            telemetry.SpoolConfig
	OfferedPerSecond, Group, Records, P99NativeBytes int
	NativeBytes                                      int64
	ElapsedSeconds, MaxCommitLatenessSeconds         float64
	OrderedDigest                                    string
	BeforeRestart, AfterRestart                      telemetry.SpoolStats
}

func corpus() (*pb.NativeEnvelope, telemetry.Stream, error) {
	raw, err := os.ReadFile("internal/exporters/testdata/native.json")
	if err != nil {
		return nil, telemetry.Stream{}, err
	}
	var native pb.NativeEnvelope
	if err := plugin.UnmarshalJSON(raw, &native); err != nil {
		return nil, telemetry.Stream{}, err
	}
	native.Delivery.Gaps = nil
	*native.Delivery.LossCounters.SourceLossTotal = 0
	*native.Policy.Generation = 1
	node := native.GetNode()
	return &native, telemetry.Stream{TenantID: native.GetTenantId(), ClusterUID: node.GetClusterUid(),
		NodeUID: node.GetNodeUid(), BootID: node.GetBootId(), AgentInstanceID: native.GetAgentInstanceId(), Epoch: 1}, nil
}

func event(native *pb.NativeEnvelope, stream telemetry.Stream, sequence uint64) (telemetry.Envelope, int, error) {
	source := telemetry.Observation{Stream: stream, Sequence: sequence, Fact: telemetry.Matched, Native: []byte("identity")}
	seed, err := telemetry.BuildEnvelope(source)
	if err != nil {
		return telemetry.Envelope{}, 0, err
	}
	id := seed.ID()
	native.EventId, native.Sequence = &id, &sequence
	source.Native, err = plugin.MarshalJSON(native)
	if err != nil {
		return telemetry.Envelope{}, 0, err
	}
	for len(source.Native) < 1024 {
		source.Native = append(source.Native, ' ')
	}
	e, err := telemetry.BuildEnvelope(source)
	return e, len(source.Native), err
}

func measure(dir string, duration time.Duration, group int) (result, error) {
	var out result
	if dir == "" || duration < time.Second || duration > time.Hour || duration%time.Second != 0 ||
		group < 1 || group > telemetry.MaxSpoolBatch {
		return out, fmt.Errorf("provide an empty private directory, a whole-second duration up to one hour, and a valid append group")
	}
	native, stream, err := corpus()
	if err != nil {
		return out, err
	}
	out.Spool = telemetry.SpoolConfig{ID: "offline-qa", Stream: stream, DestinationID: "offline-qa-sink",
		Boundary: telemetry.FinalDestinationCommit, MaxRecords: 2_000_000, MaxBytes: 4 << 30}
	if err := telemetry.InitializeSpool(dir, out.Spool); err != nil {
		return out, err
	}
	writer, err := telemetry.OpenSpool(dir, out.Spool)
	if err != nil {
		return out, err
	}
	defer func() {
		if writer != nil {
			_ = writer.Close()
		}
	}()
	out.Group, out.OfferedPerSecond = group, offered
	total := int(duration/time.Second) * offered
	sourceHash := sha256.New()
	sizes := make(map[int]int)
	start := time.Now()
	for out.Records < total {
		count := min(group, total-out.Records)
		input := make([]telemetry.Envelope, count)
		lengths := make([]int, count)
		for i := range input {
			sequence := out.Records + i + 1
			item, size, err := event(native, stream, uint64(sequence))
			if err != nil {
				return out, err
			}
			input[i], lengths[i] = item, size
		}
		due := start.Add(time.Second * time.Duration(out.Records+count) / offered)
		time.Sleep(time.Until(due))
		positions, err := writer.AppendBatch(input)
		if err != nil {
			return out, err
		}
		if len(positions) != count {
			return out, fmt.Errorf("incomplete durable group at sequence %d", out.Records+1)
		}
		for i, pos := range positions {
			if int(pos) != out.Records+i+1 {
				return out, fmt.Errorf("unexpected durable position %d", pos)
			}
			d := input[i].Digest()
			sourceHash.Write(d[:])
			out.NativeBytes += int64(lengths[i])
			sizes[lengths[i]]++
		}
		out.Records += count
		out.MaxCommitLatenessSeconds = max(out.MaxCommitLatenessSeconds, time.Since(due).Seconds())
	}
	out.ElapsedSeconds = time.Since(start).Seconds()
	out.BeforeRestart, err = writer.Stats()
	if err != nil {
		return out, err
	}
	if err := writer.Close(); err != nil {
		return out, err
	}
	writer = nil
	reader, err := telemetry.OpenSpool(dir, out.Spool)
	if err != nil {
		return out, err
	}
	defer reader.Close()
	ordered := hex.EncodeToString(sourceHash.Sum(nil))
	if err := verifyReplay(reader, total, ordered); err != nil {
		return out, err
	}
	out.OrderedDigest = ordered
	keys := make([]int, 0, len(sizes))
	for size := range sizes {
		keys = append(keys, size)
	}
	sort.Ints(keys)
	seen := 0
	for _, size := range keys {
		seen += sizes[size]
		if seen*100 >= total*99 {
			out.P99NativeBytes = size
			break
		}
	}
	out.AfterRestart, err = reader.Stats()
	return out, err
}

func main() {
	dir := flag.String("dir", "", "empty private Linux spool directory, or stopped compact store for verification")
	sourceReport := flag.String("verify-source", "", "verify the reopened destination against this source result")
	spoolDir := flag.String("verify-spool", "", "also verify this stopped sender's checkpoint with -verify-source")
	duration := flag.Duration("duration", time.Hour, "collector offline interval")
	group := flag.Int("group", 50, "records per fsync group")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if (f.Name == "verify-spool" || f.Name == "verify-source") && f.Value.String() == "" {
			log.Fatalf("-%s requires a nonempty path", f.Name)
		}
	})
	if *sourceReport != "" {
		if err := verifySink(*dir, *sourceReport, *spoolDir, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *spoolDir != "" {
		log.Fatal("-verify-spool requires -verify-source")
	}
	out, err := measure(*dir, *duration, *group)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(out); encodeErr != nil {
		log.Fatal(encodeErr)
	}
	if err != nil {
		log.Fatal(err)
	}
}
