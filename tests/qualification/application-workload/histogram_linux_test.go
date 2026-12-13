package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestLosslessOutputPreservesSmallArraysAndFitsHighCardinality(t *testing.T) {
	for _, tc := range []struct {
		name    string
		n, rows int
		compact bool
	}{
		{"small", 3, 1, false},
		{"single array overflow", 125731, 1, true},
		{"total JSON nodes overflow", 32000, 11, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var windows []window
			for j := 0; j < tc.rows; j++ {
				w := window{plan: plan{Kind: "latency"}, Completed: tc.n}
				for i := 1; i <= tc.n; i++ {
					w.Histogram = append(w.Histogram, [2]int64{int64(i), 1})
				}
				windows = append(windows, w)
			}
			var out bytes.Buffer
			if err := writeSeries(&out, windows); err != nil {
				t.Fatal(err)
			}
			var result []map[string]json.RawMessage
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result) != tc.rows {
				t.Fatal(err)
			}
			for _, r := range result {
				wire, packed := r["latency_ns_counts_uvarint_v1"]
				_, array := r["latency_ns_counts"]
				if packed != tc.compact || array == packed {
					t.Fatal("unexpected output representation")
				}
				if packed {
					var b64 string
					if err := json.Unmarshal(wire, &b64); err != nil || b64 != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1, 1}, tc.n)) {
						t.Fatal("changed original nanoseconds or frequencies")
					}
				}
			}
		})
	}
	if b, err := packBins([][2]int64{{80, 98999}, {100, 1}, {300, 1000}}); err != nil || b != "ULeFBhQByAHoBw==" {
		t.Fatal(b, err)
	}
}
