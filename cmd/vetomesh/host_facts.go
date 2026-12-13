package main

import (
	"encoding/json"
	"io"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
)

func runHostFacts(args []string, out io.Writer) int {
	if len(args) != 0 {
		_ = json.NewEncoder(out).Encode(struct {
			Scope  string `json:"scope"`
			Reason string `json:"reason"`
			Usage  string `json:"usage"`
		}{"LOCAL_HOST_FACTS", "INVALID_ARGUMENT", "vetomesh host-facts"})
		return 2
	}
	h := capabilities.LocalHostFacts()
	if err := json.NewEncoder(out).Encode(h); err != nil {
		return 2
	}
	if h.Status == "REJECTED" {
		return 1
	}
	return 0
}
