package qualification

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

// ReadCases reads a private, prepared evidence directory. Slot names are
// fixed by the validation register. Missing pairs remain visible in the index.
// An incomplete pair or an unexpected file fails the whole import.
func ReadCases(directory string) ([]TestCase, error) {
	dir, err := os.Open(directory)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	maxEntries := (len(cases)*2 + 3 + len(operationFiles())) * len(phases)
	entries, err := dir.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxEntries {
		return nil, errors.New("too many qualification evidence directory entries")
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		present[entry.Name()] = true
	}
	var inputs []TestCase
	totalBytes := 0
	for _, phase := range phases {
		for _, c := range cases {
			prefix := c.id + "." + string(phase)
			statement, report := prefix+".dsse.json", prefix+".report"
			if !present[statement] && !present[report] {
				continue
			}
			if !present[statement] || !present[report] {
				return nil, fmt.Errorf("qualification evidence pair is incomplete for %s", prefix)
			}
			signed, err := oci.ReadSidecar(filepath.Join(directory, statement), MaxCaseBytes)
			if err != nil {
				return nil, err
			}
			evidence, err := oci.ReadSidecar(filepath.Join(directory, report), MaxReportBytes)
			if err != nil {
				return nil, err
			}
			totalBytes += len(signed) + len(evidence)
			input := TestCase{Statement: signed, Report: evidence, expected: slot{c.id, phase}}
			if c.id == "G5-BENCHMARK" {
				profile, windows, resources := prefix+".profile.json", prefix+".windows.json", prefix+".resources.json"
				if present[profile] || present[windows] || present[resources] {
					input.Benchmark, err = ReadBenchmark(directory, prefix+".")
					if err != nil {
						return nil, err
					}
					totalBytes += len(input.Benchmark.Profile) + len(input.Benchmark.Resources)
					delete(present, profile)
					delete(present, windows)
					delete(present, resources)
				}
			}
			if c.id == "G5-OPERATIONS" {
				var hasOperations bool
				for _, name := range operationFiles() {
					hasOperations = hasOperations || present[prefix+"."+name]
				}
				if hasOperations {
					input.Operations, err = ReadOperations(directory, prefix+".")
					if err != nil {
						return nil, err
					}
					for i, data := range input.Operations.files() {
						totalBytes += len(*data)
						delete(present, prefix+"."+operationFiles()[i])
					}
				}
			}
			if totalBytes > 32<<20 {
				return nil, errors.New("qualification evidence directory exceeds 32 MiB")
			}
			inputs = append(inputs, input)
			delete(present, statement)
			delete(present, report)
		}
	}
	if len(present) != 0 {
		return nil, errors.New("unexpected file in qualification evidence directory")
	}
	return inputs, nil
}

func operationFiles() [7]string {
	return [7]string{"plan.json", "timings.ndjson", "roster.json", "intervals.ndjson", "appends.ndjson", "sink.ndjson", "sink.sig"}
}

func (b *OperationsEvidence) files() [7]*[]byte {
	return [7]*[]byte{&b.Plan, &b.Timings, &b.Roster, &b.Intervals, &b.Appends, &b.Sink, &b.SinkSignature}
}

// ReadOperations loads the independently enrolled plan and original evidence.
// Prefix is empty for standalone case import.
func ReadOperations(directory, prefix string) (*OperationsEvidence, error) {
	if filepath.Base(prefix) != prefix && prefix != "" {
		return nil, errors.New("invalid operations evidence file prefix")
	}
	var b OperationsEvidence
	for i, name := range operationFiles() {
		data, err := readOperationFile(directory, prefix, name)
		if err != nil {
			return nil, err
		}
		*b.files()[i] = data
	}
	return &b, nil
}

// ReadDelivery loads only the four original files required for delivery replay.
func ReadDelivery(directory string) (DeliveryEvidence, error) {
	var b DeliveryEvidence
	for _, file := range []struct {
		name string
		data *[]byte
	}{
		{"plan.json", &b.Plan}, {"appends.ndjson", &b.Appends}, {"sink.ndjson", &b.Sink}, {"sink.sig", &b.SinkSignature},
	} {
		data, err := readOperationFile(directory, "", file.name)
		if err != nil {
			return DeliveryEvidence{}, err
		}
		*file.data = data
	}
	return b, nil
}

func readOperationFile(directory, prefix, name string) ([]byte, error) {
	path := filepath.Join(directory, prefix+name)
	var data []byte
	var err error
	switch name {
	case "plan.json", "roster.json":
		data, err = oci.ReadSidecar(path, MaxReportBytes)
	case "sink.sig":
		data, err = oci.ReadSidecar(path, 64)
	default:
		data, err = oci.ReadLocalArtifact(path, maxOperationsTrace)
	}
	if err != nil {
		return nil, fmt.Errorf("operations %s: %w", name, err)
	}
	return data, nil
}

// ReadBenchmark loads the bounded original comparison inputs and resource
// measurements. Prefix is empty for standalone case import.
func ReadBenchmark(directory, prefix string) (*BenchmarkEvidence, error) {
	if filepath.Base(prefix) != prefix && prefix != "" {
		return nil, errors.New("invalid benchmark evidence file prefix")
	}
	var b BenchmarkEvidence
	for _, file := range []struct {
		name  string
		limit int64
		data  *[]byte
	}{
		{"profile.json", MaxReportBytes, &b.Profile},
		{"resources.json", MaxCaseBytes, &b.Resources},
	} {
		value, err := oci.ReadSidecar(filepath.Join(directory, prefix+file.name), file.limit)
		if err != nil {
			return nil, fmt.Errorf("benchmark %s: %w", file.name, err)
		}
		*file.data = value
	}
	windows, err := oci.ReadLocalArtifact(filepath.Join(directory, prefix+"windows.json"), maxBenchmarkWindowsBytes)
	if err != nil {
		return nil, fmt.Errorf("benchmark windows.json: %w", err)
	}
	b.Windows = windows
	return &b, nil
}
