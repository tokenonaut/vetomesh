package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

type result struct {
	planned, started, finished time.Time
	status                     int
	outcome                    string
}

const requestHeader = "phase,planned_ns,start_ns,end_ns,http_status,outcome"

func phaseBoundary(log io.Writer, phase string, at int64, kind string) error {
	_, err := fmt.Fprintf(log, "%s,%d,%d,%d,0,%s\n", phase, at, at, at, kind)
	return err
}

type observations struct {
	completed, failed, warmFailed int
	bins                          map[int64]int64
}

func (s *observations) add(phase, outcome string, latency int64) {
	if outcome != "ok" {
		if phase == "warmup" {
			s.warmFailed++
		} else {
			s.failed++
		}
	} else if phase == "sample" {
		s.completed++
		if s.bins != nil {
			s.bins[latency]++
		}
	}
}

func (s observations) histogram() [][2]int64 {
	var bins [][2]int64
	for duration, count := range s.bins {
		bins = append(bins, [2]int64{duration, count})
	}
	slices.SortFunc(bins, func(a, b [2]int64) int { return int(a[0] - b[0]) })
	return bins
}

func failure(err error) string {
	var timed net.Error
	if errors.As(err, &timed) && timed.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return "transport"
}

func fetch(ctx context.Context, c *http.Client, spec workload, planned time.Time) result {
	r := result{planned: planned, started: time.Now()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		r.outcome = "invalid_request"
	} else {
		resp, err := c.Do(req)
		if err != nil {
			r.outcome = failure(err)
		} else {
			r.status = resp.StatusCode
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
			closeErr := resp.Body.Close()
			switch {
			case readErr != nil:
				r.outcome = failure(readErr)
			case closeErr != nil:
				r.outcome = "body_close"
			case r.status != http.StatusOK:
				r.outcome = "status"
			case len(body) > 64<<10 || hash(body) != spec.BodySHA:
				r.outcome = "body"
			default:
				r.outcome = "ok"
			}
		}
	}
	r.finished = time.Now()
	return r
}

func waitUntil(ctx context.Context, deadline time.Time) bool {
	wait := time.Until(deadline)
	if wait <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func drive(ctx context.Context, client *http.Client, spec workload, kind string, start time.Time, duration time.Duration, record func(result)) {
	var workers sync.WaitGroup
	defer workers.Wait()
	end := start.Add(duration)
	if kind == "throughput" {
		for i := 0; i < spec.Concurrency; i++ {
			workers.Go(func() {
				for now := time.Now(); now.Before(end) && ctx.Err() == nil; now = time.Now() {
					record(fetch(ctx, client, spec, now))
				}
			})
		}
		return
	}
	// Each arrival has its original deadline. Preserve a missed slot without
	// sending a burst of catch-up requests when the scheduler resumes.
	inflight := make(chan struct{}, spec.Concurrency)
	for n := int64(0); ; n++ {
		due := start.Add(time.Duration(n * int64(time.Second) / int64(spec.Rate)))
		if !due.Before(end) || !waitUntil(ctx, due) {
			break
		}
		now := time.Now()
		if now.Sub(due) >= time.Second/time.Duration(spec.Rate) {
			record(result{planned: due, finished: now, outcome: "missed_schedule"})
			continue
		}
		select {
		case inflight <- struct{}{}:
			workers.Go(func() {
				defer func() { <-inflight }()
				record(fetch(ctx, client, spec, due))
			})
		default:
			record(result{planned: due, finished: now, outcome: "concurrency_limit"})
		}
	}
	waitUntil(ctx, end)
}

func measure(ctx context.Context, w *window, spec workload, out io.Writer, anchor time.Time, anchorNS int64, warm, sample time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stamp := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return anchorNS + t.Sub(anchor).Nanoseconds()
	}
	transport := &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: spec.Concurrency, MaxConnsPerHost: spec.Concurrency}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Duration(spec.TimeoutMS) * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	log := bufio.NewWriterSize(out, 64<<10)
	if _, err := fmt.Fprintln(log, requestHeader); err != nil {
		return err
	}
	var mu sync.Mutex
	var writeErr error
	var totals observations
	if w.Kind == "latency" {
		w.Rate = spec.Rate
		totals.bins = make(map[int64]int64)
	} else {
		w.Concurrency = spec.Concurrency
	}
	for _, phase := range []string{"warmup", "sample"} {
		start := time.Now()
		duration := warm
		if phase == "warmup" {
			w.Warm = stamp(start)
		} else {
			w.Start = stamp(start)
			duration = sample
		}
		if err := phaseBoundary(log, phase, stamp(start), "begin"); err != nil {
			return err
		}
		drive(ctx, client, spec, w.Kind, start, duration, func(r result) {
			mu.Lock()
			defer mu.Unlock()
			if writeErr != nil {
				return
			}
			_, writeErr = fmt.Fprintf(log, "%s,%d,%d,%d,%d,%s\n", phase, stamp(r.planned), stamp(r.started), stamp(r.finished), r.status, r.outcome)
			if writeErr != nil {
				cancel()
				return
			}
			totals.add(phase, r.outcome, r.finished.Sub(r.planned).Nanoseconds())
		})
		w.End = stamp(time.Now())
		if err := phaseBoundary(log, phase, w.End, "end"); err != nil {
			return err
		}
		if ctx.Err() != nil {
			break
		}
	}
	w.Completed, w.Failed, w.WarmFailed = totals.completed, totals.failed, totals.warmFailed
	w.Histogram = totals.histogram()
	return errors.Join(ctx.Err(), writeErr, log.Flush())
}
