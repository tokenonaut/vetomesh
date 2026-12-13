package nodesource

import (
	"context"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// Run forwards from one open spool while the source continues to append.
// report receives a position only after the local spool and cursor commit.
func (s *Source) Run(ctx context.Context, report func(Result) error) error {
	return s.run(ctx, report, nil)
}

func (s *Source) RunWithPresence(ctx context.Context, report func(Result) error, path string) error {
	raw, err := observation.ReadAgentPresenceInput(path)
	if err != nil {
		return errInput
	}
	cfg, err := observation.DecodeAgentPresenceConfig(raw)
	if err != nil {
		return err
	}
	stream := s.cfg.Spool.Stream
	want := observation.AgentIdentity{AgentID: stream.AgentInstanceID, TenantID: stream.TenantID,
		ClusterUID: stream.ClusterUID, NodeUID: stream.NodeUID, BootID: stream.BootID, Epoch: stream.Epoch}
	if cfg.Enrollment.AgentIdentity != want {
		return errors.New("agent presence enrollment does not match the node source")
	}
	producer, err := observation.NewAgentPresenceProducer(cfg, func() string {
		if !observation.AgentPresenceInputCurrent(path, raw) {
			return ""
		}
		boot, err := capabilities.LocalBootID()
		if err != nil {
			return ""
		}
		return boot
	})
	if err != nil {
		return err
	}
	return s.run(ctx, report, producer)
}

func (s *Source) run(ctx context.Context, report func(Result) error, presence func(context.Context)) error {
	if s.proof.VerifyCurrent == nil {
		return errEvidence
	}
	if err := s.proof.VerifyCurrent(ctx); err != nil {
		return errors.Join(errEvidence, err)
	}
	client, err := telemetry.NewCollectorClient(s.cfg.Destination)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithCancelCause(ctx)
	if presence != nil {
		presenceDone := make(chan struct{})
		go func() {
			defer close(presenceDone)
			presence(ctx)
		}()
		defer func() {
			cancel(nil)
			<-presenceDone
		}()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.deliver(ctx, client, cancel)
	}()
	defer func() {
		cancel(nil)
		<-done
	}()
	for ctx.Err() == nil {
		result, err := s.Step(ctx)
		var pressure *telemetry.WALPressure
		if err != nil && !errors.As(err, &pressure) {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return err
		}
		if result.Position != 0 && report != nil {
			if err := report(result); err != nil {
				return err
			}
		}
		if result.Progress {
			continue
		}
		wait(ctx, 200*time.Millisecond)
	}
	return context.Cause(ctx)
}

// Drain delivers only the committed spool prefix under its original
// enrollment. It leaves reservations and source offsets untouched.
func (s *Source) Drain(ctx context.Context) error {
	stats, err := s.spool.Stats()
	if err != nil || stats.Acknowledged == stats.Tail {
		return err
	}
	client, err := telemetry.NewCollectorClient(s.cfg.Destination)
	if err != nil {
		return err
	}
	defer client.Close()
	for checkpoint := stats.Acknowledged; checkpoint < stats.Tail; {
		result, err := s.spool.Deliver(ctx, client, telemetry.MaxSpoolBatch)
		if err != nil {
			return err
		}
		if result.Checkpoint <= checkpoint {
			return errCursor
		}
		checkpoint = result.Checkpoint
	}
	return nil
}

func (s *Source) deliver(ctx context.Context, c *telemetry.CollectorClient, cancel context.CancelCauseFunc) {
	delay := 200 * time.Millisecond
	for ctx.Err() == nil {
		result, err := s.spool.Deliver(ctx, c, telemetry.MaxSpoolBatch)
		if errors.Is(err, telemetry.ErrWALUncertain) || errors.Is(err, telemetry.ErrSpoolDestination) {
			cancel(err)
			return
		}
		if err == nil {
			delay = 200 * time.Millisecond
			if result.Verified != 0 {
				continue
			}
		}
		wait(ctx, delay)
		if err != nil {
			delay = min(2*delay, 5*time.Second)
		}
	}
}

func wait(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
