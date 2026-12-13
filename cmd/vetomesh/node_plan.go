package main

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
)

func runNodePlan(args []string, out io.Writer) int {
	enc := json.NewEncoder(out)
	if len(args) != 0 {
		_ = enc.Encode(map[string]string{"reason": "INVALID_ARGUMENT", "usage": "vetomesh node-plan"})
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	decision := planner.PlanNodeDecision(ctx, func(c observation.NodeChallenge) error { return enc.Encode(c) })
	rejected := decision.Rejection
	if rejected == "" {
		var data planner.NodePlanData
		err := decision.Plan.WithCurrent(func(current planner.NodePlanData) error { data = current; return nil })
		if err == nil {
			if enc.Encode(struct {
				Plan                 planner.NodePlanData `json:"plan"`
				ActivationAuthorized bool                 `json:"activationAuthorized"`
			}{Plan: data}) != nil {
				return 2
			}
			return 0
		}
		rejected = planner.Rejection(err.Error())
	}
	return writeNodeRejection(enc, rejected, decision.Compatibility, decision.ProbeGap)
}

func writeNodeRejection(enc *json.Encoder, rejected planner.Rejection, detail *capabilities.CompatibilityResult, gap *observation.ProbeGap) int {
	_ = enc.Encode(struct {
		Rejection            planner.Rejection                 `json:"rejection"`
		ProbeGap             *observation.ProbeGap             `json:"probeGap,omitempty"`
		Compatibility        *capabilities.CompatibilityResult `json:"compatibility,omitempty"`
		ActivationAuthorized bool                              `json:"activationAuthorized"`
	}{Rejection: rejected, Compatibility: detail, ProbeGap: gap})
	return 1
}
