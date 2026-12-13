package main

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/tokenonaut/vetomesh/internal/collector"
)

func runAdmin(args []string, out io.Writer) error {
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var request collector.ReexportRequest
	flags.StringVar(&request.Directory, "dir", "", "collector destination directory")
	flags.StringVar(&request.StoreID, "id", "", "collector destination identifier")
	var policyPath, digest, destination string
	if command != "enable-reexport" {
		flags.BoolVar(&request.Compact, "compact-reexport", false, "use the serving compact collector committed index")
		flags.StringVar(&policyPath, "policy", "", "administrator-provisioned reexport policy")
		flags.StringVar(&request.ProfileID, "profile", "", "destination profile identifier")
		flags.StringVar(&request.EventID, "event", "", "committed collector event ID")
		flags.StringVar(&request.Format, "format", "", "enrolled source format")
	}
	if command == "read-native" {
		flags.StringVar(&digest, "digest", "", "exact native SHA-256 reference")
	}
	if command == "deliver-vector" {
		flags.StringVar(&destination, "destination-config", "", "administrator-provisioned Vector destination")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if request.Directory == "" || request.StoreID == "" || flags.NArg() != 0 {
		return errors.New("provide -dir and -id with no positional arguments")
	}
	if command == "enable-reexport" {
		return collector.EnableReexport(request.Directory, request.StoreID)
	}
	if policyPath == "" || request.ProfileID == "" || request.EventID == "" || request.Format == "" {
		return errors.New("provide -policy, -profile, -event and -format")
	}
	if command == "read-native" && digest == "" {
		return errors.New("provide -digest from the mapped native reference")
	}
	policy, err := collector.LoadReexportPolicy(policyPath)
	if err != nil {
		return err
	}
	if command == "deliver-vector" {
		return deliverVector(context.Background(), policy, request, destination, out)
	}
	var data []byte
	if command == "read-native" {
		data, err = policy.Native(request, digest)
	} else {
		data, err = policy.Export(request)
		if err == nil {
			data = append(data, '\n')
		}
	}
	if err != nil {
		return err
	}
	if n, err := out.Write(data); err != nil || n != len(data) {
		return errors.New("could not write complete reexport output")
	}
	return nil
}
