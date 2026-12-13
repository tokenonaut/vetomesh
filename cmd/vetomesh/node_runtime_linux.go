package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/noderuntime"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/sensorproof"
)

func runNodeRuntime(args []string, out io.Writer) int {
	if len(args) != 1 && (len(args) != 2 || args[0] != "binding-approval-supply") {
		fmt.Fprintln(out, "usage: vetomesh node-runtime init|serve|request|recovery|offline-recovery|binding-source|capability-source|canonical-grant|binding-offer|binding-submit|binding-status|binding-supervise|binding-source-serve|capability-source-serve")
		fmt.Fprintln(out, "       vetomesh node-runtime binding-approval-serve|binding-approval-supply <offer-sha256>")
		fmt.Fprintln(out, "       vetomesh node-runtime worker-guard-manifests|worker-guard-statement|worker-compile-policy < enrollment.json")
		fmt.Fprintln(out, "       vetomesh node-runtime sensor-proof-serve")
		fmt.Fprintln(out, "       vetomesh node-runtime offline-recovery-service")
		fmt.Fprintln(out, "       vetomesh node-runtime capability-subject")
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch args[0] {
	case "capability-subject":
		err = noderuntime.WriteCapabilitySubject(ctx, out)
	case "sensor-proof-serve":
		err = sensorproof.Serve(ctx)
	case "worker-guard-manifests", "worker-guard-statement", "worker-compile-policy":
		if err := writeWorkerArtifact(args[0], os.Stdin, out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "binding-approval-serve":
		err = noderuntime.ServeBindingApproval(ctx)
	case "binding-approval-supply":
		if len(args) != 2 {
			fmt.Fprintln(out, "usage: vetomesh node-runtime binding-approval-supply <offer-sha256>")
			return 2
		}
		err = noderuntime.SupplyBindingApproval(ctx, args[1])
	case "binding-supervise":
		err = noderuntime.RunBindingSupervisor(ctx, out)
	case "binding-source-serve":
		err = noderuntime.ServeBindingProducer(ctx, "VMR2")
	case "capability-source-serve":
		err = noderuntime.ServeBindingProducer(ctx, "VMC1")
	case "binding-offer", "binding-submit", "binding-status":
		if err := noderuntime.RunBindingAgent(ctx, args[0][len("binding-"):], os.Stdin, out); err != nil {
			return 1
		}
		return 0
	case "init":
		err = noderuntime.Initialize()
	case "serve":
		err = noderuntime.Serve(ctx)
	case "binding-source", "capability-source":
		kind := "VMR2"
		if args[0] == "capability-source" {
			kind = "VMC1"
		}
		var gap *observation.ProbeGap
		gap, err = observation.PublishInstalledProbe(ctx, kind, os.Stdin)
		if err == nil {
			if gap != nil {
				err = json.NewEncoder(out).Encode(gap)
			} else if kind == "VMC1" {
				err = json.NewEncoder(out).Encode(struct {
					Status               string `json:"status"`
					ActivationAuthorized bool   `json:"activationAuthorized"`
				}{Status: "VMC1_SENT"})
			} else {
				err = json.NewEncoder(out).Encode(map[string]string{"status": "VMR2_SENT"})
			}
		}
	case "canonical-grant":
		var raw, canonical []byte
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, (160<<10)+1))
		if err == nil {
			canonical, err = noderuntime.CanonicalGrant(raw)
		}
		if err == nil {
			_, err = out.Write(canonical)
		}
	case "offline-recovery":
		err = noderuntime.OfflineRecovery(ctx, os.Stdin, out)
	case "offline-recovery-service":
		status, err := noderuntime.RunWorkerOfflineRecovery(ctx)
		if err != nil || ctx.Err() != nil {
			fmt.Fprintln(out, "RECOVERY_NOT_CONFIRMED")
			return 1
		}
		if _, err := fmt.Fprintln(out, status); err != nil {
			return 1
		}
		return 0
	case "request", "recovery":
		err = noderuntime.Exchange(ctx, args[0] == "recovery", os.Stdin, out)
	default:
		fmt.Fprintln(out, "unknown node-runtime operation")
		return 2
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		if !errors.Is(err, noderuntime.ErrReply) {
			fmt.Fprintln(out, "node runtime unavailable or request rejected")
		}
		return 1
	}
	return 0
}
