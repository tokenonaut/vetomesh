package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/replacement"
	kjson "sigs.k8s.io/json"
)

type componentEvidenceConfig struct {
	Scope          replacement.Scope
	Phase          replacement.Kind
	ComponentPath  string
	SigningKeyPath string
	Until          time.Time
}

func runComponentEvidence(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("running-component-evidence", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "administrator-owned measurement enrollment")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(out, "usage: vetomesh running-component-evidence --config FILE")
		if err == nil {
			return 0
		}
	}
	if err != nil || flags.NArg() != 0 || *path == "" {
		fmt.Fprintln(os.Stderr, "invalid component evidence arguments")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := publishComponentEvidence(ctx, *path, out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func publishComponentEvidence(ctx context.Context, path string, out io.Writer) error {
	guard, err := observation.ProtectComponentEvidenceSource()
	if err != nil {
		return err
	}
	raw, err := observation.ReadComponentEvidenceInput(path)
	var cfg componentEvidenceConfig
	errs, decodeErr := kjson.UnmarshalStrict(raw, &cfg)
	pin, pinErr := cfg.Scope.Digest()
	now := time.Now()
	if err != nil || decodeErr != nil || len(errs) != 0 || pinErr != nil ||
		(cfg.Phase != replacement.Original && cfg.Phase != replacement.Successor) ||
		cfg.Until.Location() != time.UTC || !cfg.Until.After(now) || cfg.Until.Sub(now) > time.Hour {
		return errors.New("invalid or expired component evidence enrollment")
	}
	seed, err := observation.ReadComponentEvidenceInput(cfg.SigningKeyPath)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("protected component evidence key unavailable")
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), cfg.Scope.Image(cfg.Phase).SourceKey) {
		return errors.New("component evidence key does not match enrolled phase")
	}
	current := func() bool {
		rawNow, e := observation.ReadComponentEvidenceInput(path)
		seedNow, k := observation.ReadComponentEvidenceInput(cfg.SigningKeyPath)
		defer clear(seedNow)
		return e == nil && k == nil && bytes.Equal(raw, rawNow) && bytes.Equal(seed, seedNow) && time.Now().Before(cfg.Until)
	}
	write := func(e replacement.Evidence) (string, error) {
		if !current() {
			return "", errors.New("component evidence enrollment or key changed")
		}
		frame, err := replacement.Seal(e, key)
		if err != nil {
			return "", err
		}
		proof, err := replacement.Open(frame, cfg.Scope, e.Kind)
		if err != nil {
			return "", errors.New("acquired component does not match enrolled replacement phase")
		}
		if e.Result != nil && !time.Now().UTC().Before(*e.Result.ExpiresAt) {
			return "", replacement.ErrStale
		}
		if _, err := fmt.Fprintln(out, string(frame)); err != nil {
			return "", errors.New("could not write component evidence")
		}
		return proof.Digest(), nil
	}
	ctx, cancel := context.WithDeadline(ctx, now.Add(cfg.Until.Sub(now.UTC())))
	defer cancel()
	var original string
	exit, err := guard.ObserveComponentExecution(ctx, cfg.ComponentPath, cfg.Phase == replacement.Original, func(s observation.RunningComponentSample) error {
		var err error
		original, err = write(replacement.Evidence{Version: "v1", ScopeDigest: pin, Kind: cfg.Phase, AcquiredAt: s.AcquiredAt,
			PodName: s.PodName, RuntimeStartedAt: s.RuntimeStartedAt, StartLowerBootNS: s.StartLowerBootNS, Result: &s.Result})
		return err
	})
	if err != nil {
		return err
	}
	if cfg.Phase == replacement.Original {
		_, err = write(replacement.Evidence{Version: "v1", ScopeDigest: pin, Kind: replacement.Terminal, AcquiredAt: exit.AcquiredAt,
			OriginalDigest: original, ExitUpperBootNS: exit.UpperBootNS})
	}
	return err
}
