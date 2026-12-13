package main

import (
	"encoding/json"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// Keep the enrollment unambiguous. Use --dir=-name for paths starting with a dash.
func validGapArgs(args []string) bool {
	var dirs, configs int
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-dir", "--dir":
			dirs++
		case "-config", "--config":
			configs++
		case "-h", "--h", "-help", "--help":
			return len(args) == 1 && name == arg
		default:
			return false
		}
	}
	return dirs == 1 && configs == 1
}

type gapStream struct {
	TenantID        string `json:"tenantId"`
	ClusterUID      string `json:"clusterUid"`
	NodeUID         string `json:"nodeUid"`
	BootID          string `json:"bootId"`
	AgentInstanceID string `json:"agentInstanceId"`
	Epoch           uint64 `json:"epoch,string"`
}

type gapHeader struct {
	Schema          string    `json:"schema"`
	SpoolID         string    `json:"spoolId"`
	Stream          gapStream `json:"stream"`
	RetiredSequence uint64    `json:"retiredSequence,string"`
	TailSequence    uint64    `json:"tailSequence,string"`
	SequenceGaps    uint64    `json:"sequenceGaps,string"`
	RetiredGaps     uint64    `json:"retiredGaps,string"`
	RangeCount      uint64    `json:"rangeCount,string"`
}

type gapRange struct {
	First uint64 `json:"first,string"`
	Last  uint64 `json:"last,string"`
}

func writeGaps(enc *json.Encoder, cfg telemetry.SpoolConfig, w telemetry.SequenceWindow) error {
	s := cfg.Stream
	header := gapHeader{
		Schema:  "vetomesh.spool.gaps.v1",
		SpoolID: cfg.ID,
		Stream: gapStream{
			TenantID: s.TenantID, ClusterUID: s.ClusterUID, NodeUID: s.NodeUID,
			BootID: s.BootID, AgentInstanceID: s.AgentInstanceID, Epoch: s.Epoch,
		},
		RetiredSequence: w.RetiredSequence, TailSequence: w.TailSequence,
		SequenceGaps: w.SequenceGaps, RetiredGaps: w.RetiredGaps,
	}
	for range w.Gaps() {
		header.RangeCount++
	}
	if err := enc.Encode(header); err != nil {
		return err
	}
	for first, last := range w.Gaps() {
		if err := enc.Encode(gapRange{First: first, Last: last}); err != nil {
			return err
		}
	}
	return nil
}
