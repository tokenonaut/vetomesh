package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

type checkpointOptions struct {
	mode string
	path string
}

func (c *checkpointOptions) register(flags *flag.FlagSet) {
	selectMode := func(mode, path string) error {
		if c.mode != "" || (mode != "checkpoint" && path == "") {
			return errors.New("select one checkpoint operation and provide the required path")
		}
		c.mode, c.path = mode, path
		return nil
	}
	flags.BoolFunc("checkpoint", "print a signed history checkpoint and exit", func(value string) error {
		if value != "true" {
			return errors.New("use -checkpoint without a value")
		}
		return selectMode("checkpoint", "")
	})
	flags.Func("verify-checkpoint", "compare signed history with a saved checkpoint and exit", func(path string) error {
		return selectMode("verify-checkpoint", path)
	})
	flags.Func("require-checkpoint", "require an exact checkpoint match before serving", func(path string) error {
		return selectMode("require-checkpoint", path)
	})
}

// The flag package consumes the next argument as a string even when it
// names a flag. Never let a missing value turn a checkpoint into a server
// startup. Literal values such as -dir=-checkpoint remain unambiguous.
func (c checkpointOptions) parsed(args []string) bool {
	seen := false
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-checkpoint", "--checkpoint", "-verify-checkpoint", "--verify-checkpoint",
			"-require-checkpoint", "--require-checkpoint":
			if seen || c.mode == "" {
				return false
			}
			seen = true
		}
	}
	return true
}

func (c checkpointOptions) valid(flags *flag.FlagSet) bool {
	valid := true
	stores := 0
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tenant", "source", "source-key", c.mode:
		case "dir", "postgres":
			stores++
		case "port", "export", "propose-host", "propose-system":
			valid = valid && c.mode == "require-checkpoint"
		default:
			valid = false
		}
	})
	return valid && stores == 1
}

type checkpointReader interface {
	Checkpoint() (model.Checkpoint, error)
}

// Only a successful require operation continues into the server. Compare
// canonical bytes to avoid accepting ambiguous JSON or ignoring new fields.
func (c checkpointOptions) check(store checkpointReader, out io.Writer) (model.Checkpoint, error) {
	current, err := store.Checkpoint()
	if err != nil {
		return model.Checkpoint{}, err
	}
	body, err := json.Marshal(current)
	if err != nil {
		return model.Checkpoint{}, err
	}
	if c.mode == "checkpoint" {
		n, err := out.Write(body)
		if err == nil && n != len(body) {
			err = io.ErrShortWrite
		}
		return model.Checkpoint{}, err
	}
	saved, err := oci.ReadSidecar(c.path, 1024)
	if err != nil {
		return model.Checkpoint{}, errors.New("cannot read independent checkpoint")
	}
	if !bytes.Equal(bytes.TrimSuffix(saved, []byte("\n")), body) {
		return model.Checkpoint{}, errors.New("signed history does not match the saved checkpoint")
	}
	return current, nil
}
