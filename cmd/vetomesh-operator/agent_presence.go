package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/tokenonaut/vetomesh/internal/observation"
)

type presenceDiagnostic struct {
	State    string                           `json:"state"`
	Presence *observation.AgentPresenceReport `json:"presence,omitempty"`
}

func readPresenceConfig(path string) (observation.AgentPresenceConfig, []byte, error) {
	raw, err := observation.ReadAgentPresenceInput(path)
	if err != nil {
		return observation.AgentPresenceConfig{}, nil, err
	}
	cfg, err := observation.DecodeAgentPresenceConfig(raw)
	return cfg, raw, err
}

func describePresence(view observation.AgentPresence, id observation.AgentIdentity) presenceDiagnostic {
	if report, current := view.Current(id); current {
		return presenceDiagnostic{State: "PRESENT", Presence: &report}
	}
	return presenceDiagnostic{State: "UNAVAILABLE"}
}

func agentPresence(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("agent-presence", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "administrator agent presence enrollment")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = io.WriteString(out, "usage: vetomesh-operator agent-presence --config FILE\n")
			return err
		}
		return errors.New("invalid agent-presence arguments")
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("agent-presence requires administrator enrollment")
	}
	cfg, original, err := readPresenceConfig(*path)
	if err != nil {
		return err
	}
	view, err := observation.ReadAgentPresence(ctx, cfg, nil)
	if err != nil && !errors.Is(err, observation.ErrAgentPresenceUnavailable) {
		return err
	}
	if !observation.AgentPresenceInputCurrent(*path, original) {
		return json.NewEncoder(out).Encode(presenceDiagnostic{State: "UNAVAILABLE"})
	}
	return json.NewEncoder(out).Encode(describePresence(view, cfg.Enrollment.AgentIdentity))
}
