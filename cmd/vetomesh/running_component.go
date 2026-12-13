package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/observation"
)

func runRunningComponent(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("running-component", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "protected local enrollment")
	var result observation.RunningComponentResult
	var err error
	if err = flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		if _, err := fmt.Fprintln(out, "usage: vetomesh running-component --config FILE"); err != nil {
			return 2
		}
		return 0
	}
	switch {
	case err != nil || flags.NArg() != 0 || *config == "":
		result = observation.UnknownRunningComponent("INVALID_ARGUMENTS")
		err = errors.New("invalid running-component arguments")
	default:
		result, err = observation.ReadRunningComponent(context.Background(), *config)
	}
	if json.NewEncoder(out).Encode(result) != nil || err != nil {
		return 2
	}
	return 0
}

func runComponentMountWitness(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("component-mount-witness", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "protected provisioner enrollment")
	imageFD := flags.Int("image-fd", -1, "inherited read-only sealed image descriptor")
	leaseFD := flags.Int("lease-fd", -1, "inherited exclusive provisioning lock descriptor")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		if _, err := fmt.Fprintln(out, "usage: vetomesh component-mount-witness --config FILE --image-fd FD --lease-fd FD"); err != nil {
			return 2
		}
		return 0
	}
	if err != nil || flags.NArg() != 0 || *config == "" || *imageFD < 3 || *leaseFD < 3 || *imageFD == *leaseFD {
		_, _ = fmt.Fprintln(out, "invalid component mount witness arguments")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := observation.ServeComponentMountWitness(ctx, *config, *imageFD, *leaseFD); err != nil {
		_, _ = fmt.Fprintln(out, "component mount witness unavailable")
		return 2
	}
	return 0
}
