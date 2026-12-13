// Command application-workload measures one explicitly authorized loopback GET window.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

const windowCount = 22
const maxWindowBins = 100000
const maxSeriesNodes = 1000000
const maxSeriesBytes = 16 << 20

var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var runName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type workload struct {
	URL         string `json:"url"`
	BodySHA     string `json:"body_sha256"`
	Rate        int    `json:"offered_per_second"`
	Concurrency int    `json:"concurrency"`
	TimeoutMS   int    `json:"timeout_ms"`
}

func (w workload) validate() error {
	u, err := url.Parse(w.URL)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || !net.ParseIP(u.Hostname()).IsLoopback() || u.Scheme != "http" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path == "" || !digest.MatchString(w.BodySHA) ||
		w.Rate < 1 || w.Rate > 2000 || w.Concurrency < 1 || w.Concurrency > 128 || w.TimeoutMS < 1 || w.TimeoutMS > 5000 {
		return errors.New("invalid enrolled loopback GET workload")
	}
	return nil
}

type plan struct {
	Run     string `json:"run_id"`
	Profile string `json:"profile_sha256"`
	Index   int    `json:"window"`
	Kind    string `json:"kind"`
	Mode    string `json:"mode"`
	Pair    int    `json:"pair"`
}

func (p plan) validate() error {
	if !runName.MatchString(p.Run) || !digest.MatchString(p.Profile) || p.Index < 1 || p.Index > windowCount {
		return errors.New("invalid capture plan identity")
	}
	kind, mode, pair := "latency", "audit", 0
	if p.Index%2 == 0 {
		kind = "throughput"
	}
	if p.Index > 2 {
		pair = 1 + (p.Index-3)/4
		mode = "baseline"
		if (p.Index-3)%4 >= 2 {
			mode = "enforce"
		}
	}
	if p.Kind != kind || p.Mode != mode || p.Pair != pair {
		return errors.New("plan disagrees with measurement order")
	}
	return nil
}

type window struct {
	plan
	Boot        string     `json:"runner_boot_id"`
	PlanSHA     string     `json:"plan_sha256"`
	RequestsSHA string     `json:"requests_sha256"`
	Warm        int64      `json:"warmup_start_ns"`
	Start       int64      `json:"sample_start_ns"`
	End         int64      `json:"sample_end_ns"`
	Rate        int        `json:"offered_per_second,omitempty"`
	Concurrency int        `json:"concurrency,omitempty"`
	Completed   int        `json:"completed"`
	Failed      int        `json:"failed"`
	WarmFailed  int        `json:"warmup_failed"`
	Histogram   [][2]int64 `json:"latency_ns_counts,omitempty"`
	Valid       bool       `json:"capture_complete"`
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		return nil, errors.New("input exceeds capture limit")
	}
	return raw, err
}

func decode(raw []byte, target any) error {
	issues, err := kjson.UnmarshalStrict(raw, target)
	return errors.Join(append(issues, err)...)
}

func profileWorkload(raw []byte, pin string) (workload, error) {
	var fields map[string]json.RawMessage
	var spec workload
	if hash(raw) != pin || decode(raw, &fields) != nil || decode(fields["workload"], &spec) != nil || spec.validate() != nil {
		return workload{}, errors.New("invalid or unpinned workload profile")
	}
	return spec, nil
}

func slot(dir string, index int) string { return filepath.Join(dir, fmt.Sprintf("window-%02d", index)) }

func loadWindow(dir string, index int) (window, error) {
	var w window
	raw, err := readBounded(filepath.Join(slot(dir, index), "window.json"), 16<<20)
	if err == nil {
		err = decode(raw, &w)
	}
	return w, err
}

func (w window) follows(prior window) bool {
	return prior.Valid && prior.validate() == nil && prior.Index+1 == w.Index && prior.Boot == w.Boot &&
		prior.Run == w.Run && prior.Profile == w.Profile && prior.End <= w.Warm
}

type sampling struct {
	warm, sample      time.Duration
	minLatencySamples int
}

var benchmarkTiming = sampling{time.Minute, 5 * time.Minute, 100000}

func capture(ctx context.Context, profilePath, planPath, pin, dir string, timing sampling) error {
	wire, err := readBounded(planPath, 4096)
	if err != nil {
		return err
	}
	var p plan
	if hash(wire) != pin || decode(wire, &p) != nil || p.validate() != nil {
		return errors.New("invalid or unpinned one-window plan")
	}
	profile, err := readBounded(profilePath, 1<<20)
	if err != nil {
		return err
	}
	spec, err := profileWorkload(profile, p.Profile)
	if err != nil {
		return err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return err
	}
	anchor := time.Now()
	w := window{plan: p, Boot: strings.TrimSpace(string(boot)), PlanSHA: pin, Warm: ts.Nano()}
	if p.Index > 1 {
		prior, err := loadWindow(dir, p.Index-1)
		if err != nil {
			return err
		}
		if !w.follows(prior) {
			return errors.New("preceding window is invalid, incomparable or incomplete")
		}
	}
	path := slot(dir, p.Index)
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(path, "plan.json"), wire, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(path, "profile.json"), profile, 0600); err != nil {
		return err
	}
	raw, err := os.OpenFile(filepath.Join(path, "requests.csv"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	captureErr := measure(ctx, &w, spec, io.MultiWriter(raw, h), anchor, ts.Nano(), timing.warm, timing.sample)
	if err := errors.Join(raw.Sync(), raw.Close()); err != nil {
		return err
	}
	w.RequestsSHA = fmt.Sprintf("%x", h.Sum(nil))
	w.Valid = captureErr == nil && w.Failed == 0 && w.WarmFailed == 0 && w.Completed > 0 && (w.Kind != "latency" || w.Completed >= timing.minLatencySamples)
	encoded, err := json.Marshal(w)
	if err != nil {
		return err
	}
	// Readers open the completed window only after all request records are written.
	temp := filepath.Join(path, "window.tmp")
	if err := os.WriteFile(temp, encoded, 0600); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(path, "window.json")); err != nil {
		return err
	}
	if !w.Valid {
		return errors.Join(errors.New("window incomplete; inspect requests.csv and window.json"), captureErr)
	}
	return nil
}

func assemble(dir string, out io.Writer, timing sampling) error {
	windows := make([]window, 0, windowCount)
	for i := 1; i <= windowCount; i++ {
		w, err := loadWindow(dir, i)
		if err != nil {
			return err
		}
		if w.validate() != nil || w.Index != i || !w.Valid || w.End <= w.Start || w.Start <= w.Warm {
			return errors.New("invalid capture window")
		}
		if i > 1 && !w.follows(windows[i-2]) {
			return errors.New("incomparable measurement windows")
		}
		if err := verifyOriginals(slot(dir, i), w, timing); err != nil {
			return fmt.Errorf("window %d: %w", i, err)
		}
		windows = append(windows, w)
	}
	return writeSeries(out, windows)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch {
	case len(os.Args) == 6 && os.Args[1] == "capture":
		err = capture(ctx, os.Args[2], os.Args[3], os.Args[4], os.Args[5], benchmarkTiming)
	case len(os.Args) == 3 && os.Args[1] == "assemble":
		err = assemble(os.Args[2], os.Stdout, benchmarkTiming)
	default:
		err = errors.New("usage: application-workload capture PROFILE PLAN PLAN_SHA256 RUN_DIR | assemble RUN_DIR")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
