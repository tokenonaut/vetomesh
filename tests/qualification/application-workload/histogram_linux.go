package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/tokenonaut/vetomesh/internal/scenario"
)

const maxPackedBins = 600000
const maxPackedBytes = 4 << 20

func packBins(bins [][2]int64) (string, error) {
	if len(bins) == 0 || len(bins) > maxPackedBins {
		return "", errors.New("invalid compact latency bin count")
	}
	raw := make([]byte, 0, 2*len(bins))
	var last int64
	for _, b := range bins {
		if b[0] <= last || b[1] <= 0 {
			return "", errors.New("invalid exact latency bin")
		}
		raw = binary.AppendUvarint(raw, uint64(b[0]-last))
		raw = binary.AppendUvarint(raw, uint64(b[1]))
		if len(raw) > maxPackedBytes {
			return "", errors.New("compact histogram exceeds 4 MiB")
		}
		last = b[0]
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func seriesJSON(rows any) ([]byte, error) {
	raw, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	_, err = scenario.ReadExactJSON(raw, scenario.JSONLimits{Bytes: maxSeriesBytes, CollectionItems: maxWindowBins, Nodes: maxSeriesNodes})
	return raw, err
}

func writeSeries(out io.Writer, windows []window) error {
	// Preserve the array representation when it fits the original contract.
	total := 0
	fits := true
	for _, w := range windows {
		total += len(w.Histogram)
		if len(w.Histogram) > maxWindowBins || total > maxSeriesNodes/3 {
			fits = false
			break
		}
	}
	if fits {
		if raw, err := seriesJSON(windows); err == nil {
			_, err = out.Write(raw)
			return err
		}
	}
	type packedWindow struct {
		window
		Packed string `json:"latency_ns_counts_uvarint_v1,omitempty"`
	}
	rows := make([]packedWindow, 0, len(windows))
	size := 0
	for _, w := range windows {
		row := packedWindow{window: w}
		if w.Kind == "latency" {
			var err error
			row.Packed, err = packBins(w.Histogram)
			if err != nil {
				return err
			}
			row.Histogram = nil
			size += len(row.Packed)
			if size > maxSeriesBytes {
				return errors.New("compact measurement series exceeds 16 MiB")
			}
		}
		rows = append(rows, row)
	}
	raw, err := seriesJSON(rows)
	if err != nil {
		return err
	}
	_, err = out.Write(raw)
	return err
}
