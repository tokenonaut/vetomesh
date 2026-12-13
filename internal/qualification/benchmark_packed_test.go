package qualification

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPackedLatencyGoldenWindows(t *testing.T) {
	raw, err := os.ReadFile("../../tests/qualification/testdata/benchmark-packed.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name      string
		Wire      *string
		Repeat    int
		Completed uint64
		P99       *uint64
		AlsoArray bool `json:"also_array"`
		AlsoNull  bool `json:"also_null"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	const step = uint64(360e9)
	profile := strings.Repeat("3", 64)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var rows []map[string]any
			for pair := 0; pair <= 5; pair++ {
				modes := []string{"baseline", "enforce"}
				if pair == 0 {
					modes = []string{"audit"}
				}
				for _, mode := range modes {
					for _, kind := range []string{"latency", "throughput"} {
						start := uint64(len(rows)) * step
						r := map[string]any{"profile_sha256": profile, "pair": pair, "mode": mode, "kind": kind, "warmup_start_ns": start, "sample_start_ns": start + 60e9, "sample_end_ns": start + step, "completed": 100000}
						if kind == "latency" {
							r["offered_per_second"] = 500
							r["latency_ns_counts"] = [][2]int{{100, 100000}}
						} else {
							r["concurrency"] = 16
						}
						rows = append(rows, r)
					}
				}
			}
			audit := rows[0]
			delete(audit, "latency_ns_counts")
			audit["completed"], audit["latency_ns_counts_uvarint_v1"] = tc.Completed, tc.Wire
			if tc.AlsoArray {
				audit["latency_ns_counts"] = [][2]int{{100, 100000}}
			}
			if tc.AlsoNull {
				audit["latency_ns_counts"] = nil
			}
			if tc.Repeat > 0 {
				block, err := base64.StdEncoding.DecodeString(*tc.Wire)
				if err != nil {
					t.Fatal(err)
				}
				audit["latency_ns_counts_uvarint_v1"] = base64.StdEncoding.EncodeToString(bytes.Repeat(block, tc.Repeat))
			}
			raw, err := json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			got, err := replayBenchmark(raw, nil, profile, strings.Repeat("a", 64))
			if tc.P99 == nil {
				if err == nil {
					t.Fatal("accepted invalid compact representation")
				}
			} else if err != nil || got.AuditP99 != *tc.P99 || !got.Within {
				t.Fatalf("got p99=%d error=%v", got.AuditP99, err)
			}
		})
	}
}
