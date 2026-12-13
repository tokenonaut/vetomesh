package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/replacement"
	kjson "sigs.k8s.io/json"
)

type replacementOperatorConfig struct {
	Scope                                replacement.Scope
	KubeOrigin                           string
	KubeCA                               observePin
	KubeTokenPath                        string
	OriginalVendor, SuccessorVendor      observePin
	CensusSigningKeyPath, StorageKeyPath string
}

type replacementResult struct {
	State, Reason string
	Record        *fleet.ReplacementRecord `json:",omitempty"`
}

var (
	errMeasurementUnavailable = errors.New("replacement measurement unavailable")
	errTerminalUnavailable    = errors.New("replacement terminal observation unavailable")
)

func holdReplacement(out io.Writer, err error) error {
	reason := "OBSERVATION_UNAVAILABLE"
	switch {
	case errors.Is(err, errMeasurementUnavailable):
		reason = "MEASUREMENT_UNAVAILABLE"
	case errors.Is(err, errTerminalUnavailable):
		reason = "TERMINAL_OBSERVATION_UNAVAILABLE"
	case errors.Is(err, replacement.ErrStale), errors.Is(err, context.DeadlineExceeded):
		reason = "ORIGINAL_ACQUISITION_WINDOW_EXPIRED"
	case errors.Is(err, replacement.ErrCensus):
		reason = "CENSUS_UNAVAILABLE_OR_AMBIGUOUS"
	case errors.Is(err, replacement.ErrOverlap):
		reason = "OVERLAP_OR_UNORDERED_LIFETIMES"
	case errors.Is(err, replacement.ErrController):
		reason = "WORKLOAD_CONTROLLER_CHANGED"
	case errors.Is(err, replacement.ErrScope), errors.Is(err, replacement.ErrIdentity):
		reason = "REPLACEMENT_EVIDENCE_SCOPE_MISMATCH"
	case errors.Is(err, replacement.ErrAuthentication):
		reason = "EVIDENCE_AUTHENTICATION_FAILED"
	default:
		var problem *domain.Error
		if errors.As(err, &problem) {
			switch problem.Code {
			case domain.CodeConflict:
				reason = "REPLACEMENT_CONFLICT_OR_FENCE_CHANGED"
			case domain.CodePermissionDenied:
				reason = "REPLACEMENT_SCOPE_UNAUTHORIZED"
			case domain.CodeInvalidArgument:
				reason = "REPLACEMENT_EVIDENCE_SCOPE_MISMATCH"
			}
		}
	}
	return json.NewEncoder(out).Encode(replacementResult{State: "HOLD", Reason: reason})
}

func openReplacementDB(ctx context.Context) (*fleet.Store, func(), error) {
	dsn := os.Getenv("VETOMESH_FLEET_DSN")
	if dsn == "" {
		return nil, nil, errors.New("set VETOMESH_FLEET_DSN for the enrolled replacement login")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, nil, errors.New("invalid replacement database configuration")
	}
	store, err := fleet.Open(ctx, db)
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return store, func() { _ = db.Close() }, nil
}

func readReplacementFrame(path string, unavailable error) ([]byte, error) {
	if path == "-" {
		frame, err := bufio.NewReaderSize(os.Stdin, replacement.MaxFrame+2).ReadSlice('\n')
		if (err != nil && !errors.Is(err, io.EOF)) || len(frame) > replacement.MaxFrame+1 {
			return nil, replacement.ErrAuthentication
		}
		frame = bytes.TrimSpace(frame)
		if len(frame) == 0 {
			return nil, unavailable
		}
		return frame, nil
	}
	raw, err := observation.ReadAgentPresenceInput(path)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, unavailable
	}
	if len(raw) > replacement.MaxFrame+1 {
		return nil, replacement.ErrAuthentication
	}
	return bytes.TrimSpace(raw), nil
}

func readReplacementConfig(path string) (replacementOperatorConfig, []byte, string, error) {
	raw, err := observation.ReadAgentPresenceInput(path)
	var cfg replacementOperatorConfig
	fields, parseErr := kjson.UnmarshalStrict(raw, &cfg)
	pin, pinErr := cfg.Scope.Digest()
	if err != nil || parseErr != nil || len(fields) != 0 || pinErr != nil {
		return replacementOperatorConfig{}, nil, "", errors.New("invalid protected replacement enrollment")
	}
	return cfg, raw, pin, nil
}

func observeReplacement(ctx context.Context, args []string, out io.Writer) error {
	usage := "usage: vetomesh-operator observe-replacement {scope-digest|original|complete|history} --help"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "--help", "-h":
		_, err := fmt.Fprintln(out, usage)
		return err
	case "history":
		return replacementHistory(ctx, args[1:], out)
	case "original", "complete", "scope-digest":
	default:
		return errors.New(usage)
	}
	name := args[0]
	flags := flag.NewFlagSet("observe-replacement "+name, flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "", "protected operator enrollment")
	samplePath := flags.String("sample", "", "protected signed measurement path or - for the first stdin frame")
	terminalPath := flags.String("terminal", "", "protected signed original terminal frame")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *config == "" || (name == "scope-digest" && (*samplePath != "" || *terminalPath != "")) ||
		(name != "scope-digest" && *samplePath == "") || (name == "complete") != (*terminalPath != "" && *terminalPath != "-") ||
		(name != "complete" && *terminalPath != "") {
		return errors.New(usage)
	}
	cfg, raw, pin, err := readReplacementConfig(*config)
	if err != nil {
		return err
	}
	if name == "scope-digest" {
		return json.NewEncoder(out).Encode(map[string]string{"scopeDigest": pin})
	}
	sampleBytes, err := readReplacementFrame(*samplePath, errMeasurementUnavailable)
	if err != nil {
		return holdReplacement(out, err)
	}
	kind := replacement.Original
	if name == "complete" {
		kind = replacement.Successor
	}
	sample, err := replacement.Open(sampleBytes, cfg.Scope, kind)
	if err != nil {
		return holdReplacement(out, err)
	}
	var terminal replacement.Verified
	if kind == replacement.Successor {
		endBytes, err := readReplacementFrame(*terminalPath, errTerminalUnavailable)
		if err != nil {
			return holdReplacement(out, err)
		}
		terminal, err = replacement.Open(endBytes, cfg.Scope, replacement.Terminal)
		if err != nil {
			return holdReplacement(out, err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	store, close, err := openReplacementDB(ctx)
	if err != nil {
		return holdReplacement(out, err)
	}
	defer close()
	if record, found, err := store.ReplayReplacement(ctx, cfg.Scope, sample, terminal); err != nil || found {
		if err != nil {
			return holdReplacement(out, err)
		}
		return json.NewEncoder(out).Encode(replacementResult{State: "HISTORICAL_REPLAY", Record: &record})
	}
	evidence := sample.Evidence()
	skew := time.Duration(cfg.Scope.ClockSkewMillis) * time.Millisecond
	now := time.Now()
	deadline := now.Add(evidence.Result.ExpiresAt.Add(-skew).Sub(now.UTC()))
	if now.UTC().Before(evidence.AcquiredAt.Add(-skew)) || !now.Before(deadline) {
		return holdReplacement(out, replacement.ErrStale)
	}
	ctx, cancelEvidence := context.WithDeadline(ctx, deadline)
	defer cancelEvidence()
	if delay := evidence.AcquiredAt.Add(skew).Sub(now.UTC()); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return holdReplacement(out, replacement.ErrStale)
		}
	}
	var originalCut *replacement.Census
	if kind == replacement.Successor {
		records, err := store.ReplacementHistory(ctx, cfg.Scope)
		if err != nil {
			return holdReplacement(out, err)
		}
		if len(records) == 0 {
			return json.NewEncoder(out).Encode(replacementResult{State: "HOLD", Reason: "ORIGINAL_OBSERVATION_MISSING"})
		}
		original, err := replacement.Open(records[0].Measurement, cfg.Scope, replacement.Original)
		if err != nil {
			return holdReplacement(out, err)
		}
		if err := replacement.VerifyTransition(original, terminal, sample); err != nil {
			return holdReplacement(out, err)
		}
		originalCut = &records[0].Census
	}
	vendorPin := cfg.OriginalVendor
	if kind == replacement.Successor {
		vendorPin = cfg.SuccessorVendor
	}
	vendor, err := vendorPin.read()
	if err != nil || sample.VerifyVendor(vendor, cfg.Scope) != nil {
		return holdReplacement(out, replacement.ErrAuthentication)
	}
	seed, seedErr := observation.ReadAgentPresenceInput(cfg.CensusSigningKeyPath)
	secret, secretErr := observation.ReadAgentPresenceInput(cfg.StorageKeyPath)
	defer clear(seed)
	defer clear(secret)
	if seedErr != nil || secretErr != nil || len(seed) != ed25519.SeedSize || len(secret) != 32 || bytes.Equal(seed, secret) {
		return holdReplacement(out, replacement.ErrAuthentication)
	}
	signer := ed25519.NewKeyFromSeed(seed)
	defer clear(signer)
	if !bytes.Equal(signer.Public().(ed25519.PublicKey), cfg.Scope.CensusKey) {
		return holdReplacement(out, replacement.ErrAuthentication)
	}
	ca, err := cfg.KubeCA.read()
	token, tokenErr := observation.ReadAgentPresenceInput(cfg.KubeTokenPath)
	if err != nil || tokenErr != nil {
		return holdReplacement(out, replacement.ErrAuthentication)
	}
	client, err := replacement.NewCensusReader(cfg.KubeOrigin, strings.TrimSpace(string(token)), ca, cfg.Scope.APIKeyDigest)
	if err != nil {
		return holdReplacement(out, err)
	}
	defer client.Close()
	census, err := client.Collect(ctx, cfg.Scope, sample, originalCut)
	if err != nil {
		return holdReplacement(out, err)
	}
	guard := func() error {
		again, e := client.Collect(ctx, cfg.Scope, sample, originalCut)
		if e != nil {
			return e
		}
		if again.IdentityDigest != census.IdentityDigest {
			return replacement.ErrCensus
		}
		current, e := observation.ReadAgentPresenceInput(*config)
		credential, k := observation.ReadAgentPresenceInput(cfg.KubeTokenPath)
		if e != nil || k != nil || !bytes.Equal(raw, current) || !bytes.Equal(token, credential) {
			return replacement.ErrAuthentication
		}
		currentSeed, keyErr := observation.ReadAgentPresenceInput(cfg.CensusSigningKeyPath)
		currentSecret, secretErr := observation.ReadAgentPresenceInput(cfg.StorageKeyPath)
		defer clear(currentSeed)
		defer clear(currentSecret)
		if keyErr != nil || secretErr != nil || !bytes.Equal(seed, currentSeed) || !bytes.Equal(secret, currentSecret) {
			return replacement.ErrAuthentication
		}
		if _, e := cfg.KubeCA.read(); e != nil {
			return replacement.ErrAuthentication
		}
		if _, e := vendorPin.read(); e != nil {
			return replacement.ErrAuthentication
		}
		if !time.Now().Before(deadline) {
			return replacement.ErrStale
		}
		return nil
	}
	record, err := store.RecordReplacement(ctx, cfg.Scope, sample, terminal, census, secret, signer, guard)
	if err != nil {
		return holdReplacement(out, err)
	}
	state := "ORIGINAL_RECORDED"
	if kind == replacement.Successor {
		state = "REPLACEMENT_OBSERVED"
	}
	if record.Replayed {
		state = "HISTORICAL_REPLAY"
	}
	return json.NewEncoder(out).Encode(replacementResult{State: state, Record: &record})
}

func replacementHistory(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("observe-replacement history", flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "", "protected public replacement trust enrollment")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *config == "" {
		return errors.New("observe-replacement history requires --config")
	}
	cfg, _, _, err := readReplacementConfig(*config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	store, close, err := openReplacementDB(ctx)
	if err != nil {
		return err
	}
	defer close()
	records, err := store.ReplacementHistory(ctx, cfg.Scope)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(records)
}
