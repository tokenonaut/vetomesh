package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyOriginals(path string, w window, timing sampling) error {
	var original plan
	body, err := readBounded(filepath.Join(path, "plan.json"), 4096)
	if err != nil || decode(body, &original) != nil || original != w.plan || hash(body) != w.PlanSHA {
		return errors.New("original operator plan differs")
	}
	profile, err := readBounded(filepath.Join(path, "profile.json"), 1<<20)
	if err != nil {
		return err
	}
	work, err := profileWorkload(profile, w.Profile)
	if err != nil {
		return err
	}
	if w.Kind == "latency" && (w.Rate != work.Rate || w.Concurrency != 0) || w.Kind == "throughput" && (w.Concurrency != work.Concurrency || w.Rate != 0) {
		return errors.New("load setting differs from original profile")
	}
	f, err := os.Open(filepath.Join(path, "requests.csv"))
	if err != nil {
		return err
	}
	defer f.Close()
	digest := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(f, digest), 256)
	line, err := reader.ReadSlice('\n')
	if err != nil || string(line) != requestHeader+"\n" {
		return errors.New("invalid request trace header")
	}
	var totals observations
	if w.Kind == "latency" {
		totals.bins = make(map[int64]int64)
	}
	warmRows := 0
	boundaries := [...]string{"warmup/begin", "warmup/end", "sample/begin", "sample/end"}
	nextBoundary := 0
	var latestEnd, warmEnd int64
	for {
		line, err = reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return errors.New("oversized or truncated request trace row")
		}
		r := strings.Split(string(line[:len(line)-1]), ",")
		if len(r) != 6 {
			return errors.New("invalid request trace row")
		}
		low, high := w.Start, w.End
		switch r[0] {
		case "warmup":
			low, high = w.Warm, w.Start
		case "sample":
		default:
			return errors.New("invalid request phase")
		}
		planned, e1 := strconv.ParseInt(r[1], 10, 64)
		start, e2 := strconv.ParseInt(r[2], 10, 64)
		end, e3 := strconv.ParseInt(r[3], 10, 64)
		status, e4 := strconv.Atoi(r[4])
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || planned < low || end > high || end < planned || status < 0 || status > 599 {
			return errors.New("invalid request timing or HTTP status")
		}
		if r[5] == "begin" || r[5] == "end" {
			if nextBoundary == len(boundaries) || boundaries[nextBoundary] != r[0]+"/"+r[5] ||
				start != planned || end != planned || status != 0 || end < latestEnd {
				return errors.New("invalid trace phase boundary")
			}
			switch nextBoundary {
			case 0:
				if end != w.Warm {
					return errors.New("warmup start differs from original trace")
				}
			case 1:
				warmEnd = end
			case 2:
				if end != w.Start {
					return errors.New("sample start differs from original trace")
				}
			case 3:
				if end != w.End {
					return errors.New("sample end differs from original trace")
				}
			}
			latestEnd = end
			nextBoundary++
			continue
		}
		if r[0] == "warmup" && nextBoundary != 1 || r[0] == "sample" && nextBoundary != 3 {
			return errors.New("request outside original phase")
		}
		if r[0] == "warmup" {
			warmRows++
		}
		latestEnd = max(latestEnd, end)
		switch r[5] {
		case "missed_schedule", "concurrency_limit":
			if start != 0 || status != 0 {
				return errors.New("unsent request has a start or response")
			}
		case "ok", "timeout", "transport", "canceled", "status", "body", "body_close", "invalid_request":
			if start < planned || end < start || r[5] == "ok" && (status != 200 || end == planned) {
				return errors.New("invalid request outcome")
			}
		default:
			return errors.New("unrecognized request outcome")
		}
		totals.add(r[0], r[5], end-planned)
		if len(totals.bins) > maxPackedBins {
			return errors.New("latency histogram exceeds compact comparator capacity")
		}
	}
	if nextBoundary != len(boundaries) || warmEnd-w.Warm < int64(timing.warm) || w.End-w.Start < int64(timing.sample) ||
		w.Kind == "latency" && totals.completed < timing.minLatencySamples || warmRows == 0 || totals.completed == 0 || totals.failed != 0 || totals.warmFailed != 0 ||
		totals.completed != w.Completed || totals.failed != w.Failed || totals.warmFailed != w.WarmFailed ||
		!slices.Equal(totals.histogram(), w.Histogram) || fmt.Sprintf("%x", digest.Sum(nil)) != w.RequestsSHA {
		return errors.New("original request outcomes, counts, histogram or digest differ")
	}
	return nil
}
