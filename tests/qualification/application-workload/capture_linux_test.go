package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoopbackCaptureRequiresTheEnrolledResponseAndTheNextWindow(t *testing.T) {
	var calls atomic.Int64
	var redirect atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/fixture" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if redirect.Load() {
			http.Redirect(w, r, "/other", 302)
			return
		}
		w.Write([]byte("benign fixture"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	profile, _ := json.Marshal(map[string]any{"hardware": "QA fixture", "workload": workload{URL: srv.URL + "/fixture", BodySHA: hash([]byte("benign fixture")), Rate: 60, Concurrency: 2, TimeoutMS: 100}})
	profileName := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profileName, profile, 0600); err != nil {
		t.Fatal(err)
	}
	issue := func(index int, kind, mode string, pair int) (string, string) {
		t.Helper()
		wire, _ := json.Marshal(plan{Run: "qa-run", Profile: hash(profile), Index: index, Kind: kind, Mode: mode, Pair: pair})
		path := filepath.Join(dir, "plan.json")
		if err := os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		return path, hash(wire)
	}
	path, pin := issue(1, "latency", "audit", 0)
	run := func(pin string) error {
		return capture(t.Context(), profileName, path, pin, dir, sampling{40 * time.Millisecond, 80 * time.Millisecond, 1})
	}
	if err := run(strings.Repeat("0", 64)); err == nil || calls.Load() != 0 {
		t.Fatal("unapproved plan reached workload")
	}
	if err := run(pin); err != nil {
		t.Fatal(err)
	}
	first, err := loadWindow(dir, 1)
	if err != nil || !first.Valid || first.Completed == 0 || first.Start <= first.Warm || first.End-first.Start < int64(80*time.Millisecond) {
		t.Fatal(first, err)
	}
	count := calls.Load()
	if err := run(pin); err == nil || calls.Load() != count {
		t.Fatal("replayed window took new measurements")
	}
	path, pin = issue(3, "latency", "baseline", 1)
	if err := run(pin); err == nil || calls.Load() != count {
		t.Fatal("skipped preceding authorization")
	}
	path, pin = issue(2, "throughput", "audit", 0)
	redirect.Store(true)
	if err := run(pin); err == nil {
		t.Fatal("redirect counted as completed work")
	}
	bad, err := loadWindow(dir, 2)
	if err != nil || bad.Valid || bad.Completed != 0 || bad.Failed == 0 {
		t.Fatal(bad, err)
	}
	raw, err := os.ReadFile(filepath.Join(slot(dir, 2), "requests.csv"))
	if err != nil || !bytes.Contains(raw, []byte("status")) || !bytes.Contains(raw, []byte("302")) {
		t.Fatal("lost raw failure", err)
	}
	if err := assemble(dir, &bytes.Buffer{}, benchmarkTiming); err == nil {
		t.Fatal("incomplete series produced comparison input")
	}
}

func TestAssembleCompleteSequenceFromControlledGETs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer server.Close()
	dir := t.TempDir()
	profile, _ := json.Marshal(map[string]any{"workload": workload{URL: server.URL + "/fixture", BodySHA: hash([]byte("ok")), Rate: 1, Concurrency: 1, TimeoutMS: 1000}})
	profileName := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profileName, profile, 0600); err != nil {
		t.Fatal(err)
	}
	index := 0
	short := sampling{3 * time.Millisecond, 5 * time.Millisecond, 1}
	for pair := 0; pair <= 5; pair++ {
		modes := []string{"baseline", "enforce"}
		if pair == 0 {
			modes = []string{"audit"}
		}
		for _, mode := range modes {
			for _, kind := range []string{"latency", "throughput"} {
				index++
				wire, _ := json.Marshal(plan{Run: "short-local-fixture", Profile: hash(profile), Index: index, Kind: kind, Mode: mode, Pair: pair})
				planName := filepath.Join(dir, "plan.json")
				if err := os.WriteFile(planName, wire, 0600); err != nil {
					t.Fatal(err)
				}
				if err := capture(t.Context(), profileName, planName, hash(wire), dir, short); err != nil {
					t.Fatal(index, err)
				}
			}
		}
	}
	var out bytes.Buffer
	if err := assemble(dir, &out, benchmarkTiming); err == nil || out.Len() != 0 {
		t.Fatal("shortened local windows accepted as a production measurement")
	}
	if err := assemble(dir, &out, short); err != nil {
		t.Fatal(err)
	}
	var rows []window
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 22 {
		t.Fatal(len(rows), err)
	}
	for _, w := range rows {
		f, err := os.Open(filepath.Join(slot(dir, w.Index), "requests.csv"))
		if err != nil {
			t.Fatal(err)
		}
		records, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		hist := map[int64]int64{}
		for _, r := range records[1:] {
			if r[0] != "sample" || r[5] == "begin" || r[5] == "end" {
				continue
			}
			if r[4] != "200" || r[5] != "ok" {
				t.Fatal(r)
			}
			start, e1 := strconv.ParseInt(r[1], 10, 64)
			end, e2 := strconv.ParseInt(r[3], 10, 64)
			if e1 != nil || e2 != nil || start < w.Start || end > w.End {
				t.Fatal(r, e1, e2)
			}
			hist[end-start]++
			count++
		}
		if count != w.Completed {
			t.Fatalf("window %d counted %d, original has %d", w.Index, w.Completed, count)
		}
		if w.Kind == "latency" {
			for _, bin := range w.Histogram {
				if hist[bin[0]] != bin[1] {
					t.Fatalf("latency bin %v differs from originals", bin)
				}
				delete(hist, bin[0])
			}
			if len(hist) != 0 {
				t.Fatal("missing recorded latency")
			}
		}
	}
	summaryFile := filepath.Join(slot(dir, 1), "window.json")
	traceFile := filepath.Join(slot(dir, 1), "requests.csv")
	original, err := os.ReadFile(summaryFile)
	if err != nil {
		t.Fatal(err)
	}
	trace, err := os.ReadFile(traceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"count", "histogram", "oversized histogram", "failures", "cut final newline", "drop end marker", "drop final sample", "extended duration", "wrong rate"} {
		t.Run(bad, func(t *testing.T) {
			var edited window
			if err := json.Unmarshal(original, &edited); err != nil {
				t.Fatal(err)
			}
			raw := trace
			switch bad {
			case "count":
				edited.Completed++
			case "histogram":
				edited.Histogram[0][0]++
			case "oversized histogram":
				edited.Histogram = make([][2]int64, maxWindowBins+1)
			case "failures":
				edited.WarmFailed++
			case "cut final newline":
				raw = raw[:len(raw)-1]
			case "drop end marker":
				raw = raw[:bytes.LastIndexByte(raw[:len(raw)-1], '\n')+1]
			case "drop final sample":
				lines := bytes.Split(raw, []byte("\n"))
				lines = append(lines[:len(lines)-3], lines[len(lines)-2:]...)
				raw = bytes.Join(lines, []byte("\n"))
			case "extended duration":
				edited.End++
			case "wrong rate":
				edited.Rate++
			}
			edited.RequestsSHA = hash(raw)
			body, _ := json.Marshal(edited)
			if err := os.WriteFile(summaryFile, body, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(traceFile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if err := assemble(dir, &out, short); err == nil || out.Len() != 0 {
				t.Fatal("emitted uncorroborated summary", err)
			}
		})
	}
	if err := os.WriteFile(summaryFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(traceFile, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := assemble(dir, &out, short); err == nil || out.Len() != 0 {
		t.Fatal("emitted a modified series", err)
	}
}

func TestRequestOutcomesRetainTimeoutAndBodyMismatch(t *testing.T) {
	for _, cause := range []string{"timeout", "body"} {
		t.Run(cause, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if cause == "timeout" {
					<-r.Context().Done()
					return
				}
				w.Write([]byte("changed"))
			}))
			defer s.Close()
			spec := workload{URL: s.URL + "/ordinary", BodySHA: hash([]byte("expected"))}
			out := fetch(t.Context(), &http.Client{Timeout: 50 * time.Millisecond}, spec, time.Now())
			if out.outcome != cause || out.finished.Before(out.started) {
				t.Fatal(out)
			}
		})
	}
}

func TestWorkloadRejectsUnenrolledDestinations(t *testing.T) {
	for _, host := range []string{"http://example.test/fixture", "http://localhost:8000/fixture", "http://user@127.0.0.1:8000/fixture", "http://127.0.0.1:8000/fixture?other=1", "https://127.0.0.1:8000/fixture"} {
		w := workload{URL: host, BodySHA: hash(nil), Rate: 100, Concurrency: 2, TimeoutMS: 100}
		if err := w.validate(); err == nil {
			t.Fatal(host)
		}
	}
}
