package observation

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"golang.org/x/sys/unix"
)

// ReadComponentEvidenceInput opens a root-owned protected measurement input.
func ReadComponentEvidenceInput(path string) ([]byte, error) {
	return readPrivateEnrollment(path, true)
}

// ProtectComponentEvidenceSource restricts the source process before it opens
// the independent measurement credential.
func ProtectComponentEvidenceSource() (ComponentSourceGuard, error) {
	hz, err := componentClockTicks()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err != nil || !unshiftedComponentClock() || os.Geteuid() == 0 || unix.Capget(&hdr, &caps[0]) != nil ||
		caps[0] != (unix.CapUserData{}) || caps[1] != (unix.CapUserData{}) ||
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		return ComponentSourceGuard{}, errors.New("component evidence requires a protected nonroot reader and zero time namespace offsets")
	}
	return ComponentSourceGuard{hz}, nil
}

// ObserveComponentExecution publishes directly from the installed verifier. An
// original acquisition optionally keeps the same pidfd open until exit. A
// restarted source cannot reconstruct terminal evidence by re-opening a PID.
func (g ComponentSourceGuard) ObserveComponentExecution(ctx context.Context, path string, wait bool, publish func(RunningComponentSample) error) (RunningComponentExit, error) {
	var exit RunningComponentExit
	called := false
	_, err := readRunningComponent(ctx, path, func(e componentEnrollment, proc *componentProcess, cri componentCRIState, result RunningComponentResult, deadline time.Time) error {
		started, err := processStartLowerBootNS(result.Target.StartTicks, g.clockTicks)
		now := time.Now()
		if err != nil || started <= 0 || cri.startedAt <= 0 || !now.Before(deadline) || !now.UTC().Before(*result.ExpiresAt) || !proc.current() || !unshiftedComponentClock() {
			return errors.New("original component timing or identity unavailable")
		}
		if err := publish(RunningComponentSample{result, e.Pod, time.Unix(0, cri.startedAt).UTC(), now.UTC(), started}); err != nil {
			return err
		}
		called = true
		if !wait {
			return nil
		}
		exit, err = observeHeldComponentExit(ctx, proc, e.BootID)
		return err
	})
	if err == nil && !called {
		err = errors.New("live component evidence is unavailable")
	}
	return exit, err
}

func componentClockTicks() (uint64, error) {
	// Linux exposes the units of /proc/PID/stat in AT_CLKTCK. This profile
	// supports amd64 (the direct-image verifier has already confirmed it).
	f, err := os.Open("/proc/self/auxv")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var hz uint64
	var entry [16]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(f, entry[:]); err != nil {
			return 0, err
		}
		tag := binary.NativeEndian.Uint64(entry[:8])
		if tag == 0 {
			break
		}
		if tag == 17 {
			if hz != 0 {
				return 0, errors.New("ambiguous proc clock ticks")
			}
			hz = binary.NativeEndian.Uint64(entry[8:])
		}
	}
	if hz == 0 || hz > 1000000 {
		return 0, errors.New("invalid proc clock ticks")
	}
	return hz, nil
}

func processStartLowerBootNS(ticks, hz uint64) (int64, error) {
	if hz == 0 || ticks/hz >= uint64(math.MaxInt64)/uint64(time.Second) {
		return 0, errors.New("invalid proc clock ticks")
	}
	return int64(ticks/hz*uint64(time.Second) + ticks%hz*uint64(time.Second)/hz), nil
}

func unshiftedComponentClock() bool {
	raw, err := os.ReadFile("/proc/self/timens_offsets")
	if err != nil || len(raw) > 1024 {
		return false
	}
	return validComponentClockOffsets(string(raw))
}

func validComponentClockOffsets(raw string) bool {
	fields := strings.Fields(raw)
	return len(fields) == 6 && fields[0] == "monotonic" && fields[1] == "0" && fields[2] == "0" &&
		fields[3] == "boottime" && fields[4] == "0" && fields[5] == "0"
}

func observeHeldComponentExit(ctx context.Context, p *componentProcess, boot string) (RunningComponentExit, error) {
	poll := []unix.PollFd{{Fd: int32(p.pidfd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		n, err := unix.Poll(poll, 50)
		if err == unix.EINTR {
			continue
		}
		if err != nil || (n != 0 && (poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 || poll[0].Revents&unix.POLLIN == 0)) {
			return RunningComponentExit{}, errors.New("retained process handle no longer verifies exit")
		}
		if n == 0 {
			continue
		}
		var ts unix.Timespec
		if !unshiftedComponentClock() || unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil || ts.Nano() <= 0 {
			return RunningComponentExit{}, errors.New("terminal boot clock unavailable")
		}
		now := time.Now().UTC()
		current, err := capabilities.LocalBootID()
		if err != nil || current != boot || ctx.Err() != nil {
			return RunningComponentExit{}, errors.New("terminal boot identity or observation window changed")
		}
		return RunningComponentExit{now, ts.Nano()}, nil
	}
	return RunningComponentExit{}, ctx.Err()
}
