package qualification

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/scenario"
)

// Only the original measurement windows use these larger data limits.
const maxBenchmarkWindowsBytes = 16 << 20

const (
	maxCompactHistogramBytes = 4 << 20
	maxCompactHistogramPairs = 600_000

	// The production application-workload driver stops offering requests after 300 seconds.
	nativeBenchmarkSampleSeconds = 300
)

var (
	benchmarkRunID          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	benchmarkBootID         = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	benchmarkCaptureMarkers = [...]string{"plan_sha256", "requests_sha256", "capture_complete"}
	benchmarkCaptureCounts  = [...]string{"failed", "warmup_failed"}
)

// BenchmarkEvidence holds the original #88 profile and windows files and a
// separate resource measurement bound to the same run. Report holds the
// original comparison.json produced by scripts/compare_benchmark.py.
type BenchmarkEvidence struct {
	Profile, Windows, Resources []byte
}

type benchmarkDigests struct {
	Profile   string `json:"profile"`
	Windows   string `json:"windows"`
	Resources string `json:"resources"`
}

type benchmarkWindow struct {
	Pair, WarmupStart, SampleStart, SampleEnd, Completed uint64
	Kind, Mode, Profile                                  string
	Setting                                              uint64
	Histogram                                            []any
	CompactHistogram                                     []byte
	Capture                                              benchmarkCapture
}

// A zero capture identifies a window without native capture markers.
type benchmarkCapture struct{ run, boot string }

type benchmarkPair struct {
	Pair            uint64  `json:"pair"`
	BaselineP99     uint64  `json:"baseline_p99_ns"`
	EnforceP99      uint64  `json:"enforce_p99_ns"`
	BaselineRate    float64 `json:"baseline_ops_per_second"`
	EnforceRate     float64 `json:"enforce_ops_per_second"`
	LatencyOverhead float64 `json:"latency_overhead_pct"`
	ThroughputLoss  float64 `json:"throughput_loss_pct"`
	Within          bool    `json:"within_limits"`
}

type benchmarkComparison struct {
	ProfileSHA256 string          `json:"profile_sha256"`
	Pairs         []benchmarkPair `json:"pairs"`
	AuditP99      uint64          `json:"audit_p99_ns"`
	AuditRate     float64         `json:"audit_ops_per_second"`
	Within        bool            `json:"all_pairs_within_limits"`
	WindowsSHA256 string          `json:"windows_sha256"`
}

type benchmarkResources struct {
	ProfileSHA256 string `json:"profile_sha256"`
	WindowsSHA256 string `json:"windows_sha256"`
	CPUMillicores uint64 `json:"steady_state_cpu_millicores"`
	PeakRSSBytes  uint64 `json:"peak_combined_rss_bytes"`
}

func checkBenchmark(pin string, input *BenchmarkEvidence, report []byte) (benchmarkDigests, bool, error) {
	if input == nil || !validDigest(pin) || len(input.Profile) == 0 || len(input.Profile) > MaxReportBytes ||
		len(input.Windows) == 0 || len(input.Windows) > maxBenchmarkWindowsBytes ||
		len(input.Resources) == 0 || len(input.Resources) > MaxCaseBytes {
		return benchmarkDigests{}, false, errors.New("benchmark requires the pinned original profile, windows, comparison and resource files")
	}
	digests := benchmarkDigests{digest(input.Profile), digest(input.Windows), digest(input.Resources)}
	if digests.Profile != pin {
		return benchmarkDigests{}, false, errors.New("benchmark profile differs from independent pin")
	}
	profile, windows := strings.TrimPrefix(digests.Profile, "sha256:"), strings.TrimPrefix(digests.Windows, "sha256:")
	measured, err := replayBenchmark(input.Windows, input.Profile, profile, windows)
	if err != nil {
		return benchmarkDigests{}, false, err
	}
	review, err := decodeExact[benchmarkComparison](report)
	if err != nil || !reflect.DeepEqual(measured, review) {
		return benchmarkDigests{}, false, errors.New("benchmark comparison differs from recomputed original measurement windows")
	}
	resources, err := decodeExact[benchmarkResources](input.Resources)
	if err != nil || resources.ProfileSHA256 != profile || resources.WindowsSHA256 != windows || resources.CPUMillicores == 0 || resources.PeakRSSBytes == 0 {
		return benchmarkDigests{}, false, errors.New("resource measurements do not identify the original benchmark run")
	}
	return digests, measured.Within && resources.CPUMillicores <= 1_000 && resources.PeakRSSBytes <= 1<<30, nil
}

// Reproduce #88's window contract and pairwise decisions locally. Comparison
// uses exact fractions. Float conversion is only for matching its JSON output.
func replayBenchmark(raw, profileRaw []byte, profile, windows string) (benchmarkComparison, error) {
	data, err := scenario.ReadExactJSON(raw, scenario.JSONLimits{
		Bytes: maxBenchmarkWindowsBytes, CollectionItems: 100_000, Nodes: 1_000_000,
	})
	if err != nil {
		return benchmarkComparison{}, fmt.Errorf("invalid benchmark windows: %w", err)
	}
	rows, ok := data.([]any)
	if !ok || len(rows) != 22 {
		return benchmarkComparison{}, errors.New("expected the 22 original benchmark windows")
	}
	type position struct {
		pair       uint64
		mode, kind string
	}
	type sample struct {
		p99  uint64
		rate *big.Rat
	}
	measurements := make(map[position]sample, 22)
	work := make(map[string]uint64, 2)
	order := make(map[string]uint64, 2)
	var end uint64
	var capture benchmarkCapture
	var pinnedWorkload benchmarkWorkload
	for i, row := range rows {
		w, err := readBenchmarkWindow(row, i+1)
		if err != nil {
			return benchmarkComparison{}, err
		}
		if i == 0 {
			capture = w.Capture
			pinnedWorkload, err = readBenchmarkWorkload(profileRaw)
			if capture == (benchmarkCapture{}) {
				if pinnedWorkload.nativeProfile {
					return benchmarkComparison{}, errors.New("benchmark capture metadata is required by the original workload profile")
				}
			} else if err != nil {
				return benchmarkComparison{}, err
			}
		}
		if w.Capture != capture {
			return benchmarkComparison{}, errors.New("benchmark capture format, run or runner boot changed")
		}
		if w.Profile != profile || w.Pair > 5 || w.WarmupStart < end || w.SampleStart < w.WarmupStart ||
			w.SampleStart-w.WarmupStart < 60_000_000_000 || w.SampleEnd < w.SampleStart ||
			w.SampleEnd-w.SampleStart < 300_000_000_000 {
			return benchmarkComparison{}, errors.New("benchmark profile, warmup or sampling interval is invalid")
		}
		end = w.SampleEnd
		if capture != (benchmarkCapture{}) {
			if err := pinnedWorkload.check(w); err != nil {
				return benchmarkComparison{}, err
			}
		}
		if w.Pair == 0 {
			if w.Mode != "audit" {
				return benchmarkComparison{}, errors.New("benchmark pair zero must be audit")
			}
		} else {
			wantMode := "baseline"
			if order[w.Kind]%2 == 1 {
				wantMode = "enforce"
			}
			if w.Mode != wantMode || w.Pair != 1+order[w.Kind]/2 {
				return benchmarkComparison{}, errors.New("benchmark pairs must alternate baseline and enforce")
			}
			order[w.Kind]++
		}
		key := position{w.Pair, w.Mode, w.Kind}
		if _, ok := measurements[key]; ok {
			return benchmarkComparison{}, errors.New("duplicate benchmark window")
		}
		var m sample
		switch w.Kind {
		case "latency":
			m.p99, err = percentile(w.Histogram, w.CompactHistogram, w.Completed)
			if err != nil {
				return benchmarkComparison{}, err
			}
		case "throughput":
			if w.Mode == "baseline" && w.Completed == 0 {
				return benchmarkComparison{}, errors.New("throughput window requires fixed concurrency and a nonzero baseline")
			}
			numerator := new(big.Int).Mul(new(big.Int).SetUint64(w.Completed), big.NewInt(1_000_000_000))
			m.rate = new(big.Rat).SetFrac(numerator, new(big.Int).SetUint64(w.SampleEnd-w.SampleStart))
		default:
			return benchmarkComparison{}, errors.New("unknown benchmark window kind")
		}
		if w.Setting == 0 || (work[w.Kind] != 0 && work[w.Kind] != w.Setting) {
			return benchmarkComparison{}, errors.New("benchmark load or concurrency changed")
		}
		work[w.Kind], measurements[key] = w.Setting, m
	}
	audit, auditOK := measurements[position{0, "audit", "throughput"}]
	if !auditOK || measurements[position{0, "audit", "latency"}].p99 == 0 || order["latency"] != 10 || order["throughput"] != 10 {
		return benchmarkComparison{}, errors.New("benchmark requires five complete pairs and both audit windows")
	}
	out := benchmarkComparison{ProfileSHA256: profile, WindowsSHA256: windows, Within: true, AuditP99: measurements[position{0, "audit", "latency"}].p99}
	out.AuditRate, _ = audit.rate.Float64()
	limit := big.NewRat(1, 20)
	for pair := uint64(1); pair <= 5; pair++ {
		base := measurements[position{pair, "baseline", "latency"}].p99
		enforce := measurements[position{pair, "enforce", "latency"}].p99
		baseRate := measurements[position{pair, "baseline", "throughput"}].rate
		enforceRate := measurements[position{pair, "enforce", "throughput"}].rate
		latency := new(big.Rat).SetFrac(new(big.Int).SetUint64(enforce), new(big.Int).SetUint64(base))
		latency.Sub(latency, big.NewRat(1, 1))
		loss := new(big.Rat).Quo(enforceRate, baseRate)
		loss.Sub(big.NewRat(1, 1), loss)
		within := latency.Cmp(limit) <= 0 && loss.Cmp(limit) <= 0
		r := benchmarkPair{Pair: pair, BaselineP99: base, EnforceP99: enforce, Within: within}
		r.BaselineRate, _ = baseRate.Float64()
		r.EnforceRate, _ = enforceRate.Float64()
		r.LatencyOverhead, _ = latency.Mul(latency, big.NewRat(100, 1)).Float64()
		r.ThroughputLoss, _ = loss.Mul(loss, big.NewRat(100, 1)).Float64()
		out.Pairs = append(out.Pairs, r)
		out.Within = out.Within && within
	}
	return out, nil
}

// Read the fields consumed by the T13 comparator. Other metadata and fields
// belonging to the other measurement kind keep their original interpretation.
func readBenchmarkWindow(row any, index int) (benchmarkWindow, error) {
	object, ok := row.(map[string]any)
	if !ok {
		return benchmarkWindow{}, errors.New("benchmark window must be an object")
	}
	var w benchmarkWindow
	w.Kind, _ = object["kind"].(string)
	w.Mode, _ = object["mode"].(string)
	w.Profile, _ = object["profile_sha256"].(string)
	var setting string
	switch w.Kind {
	case "latency":
		setting = "offered_per_second"
		array, hasArray := object["latency_ns_counts"]
		compact, hasCompact := object["latency_ns_counts_uvarint_v1"]
		if hasArray == hasCompact {
			return benchmarkWindow{}, errors.New("benchmark requires one latency histogram representation")
		}
		if hasArray {
			w.Histogram, _ = array.([]any)
		} else {
			var err error
			w.CompactHistogram, err = decodeCompactHistogram(compact)
			if err != nil {
				return benchmarkWindow{}, err
			}
		}
	case "throughput":
		setting = "concurrency"
	default:
		return benchmarkWindow{}, errors.New("unknown benchmark window kind")
	}
	for _, field := range []struct {
		name string
		out  *uint64
	}{
		{"pair", &w.Pair}, {"warmup_start_ns", &w.WarmupStart}, {"sample_start_ns", &w.SampleStart},
		{"sample_end_ns", &w.SampleEnd}, {"completed", &w.Completed}, {setting, &w.Setting},
	} {
		value, ok := benchmarkUint(object[field.name])
		if !ok {
			return benchmarkWindow{}, fmt.Errorf("benchmark window requires uint64 %s", field.name)
		}
		*field.out = value
	}
	capture, err := readBenchmarkCapture(object, w, index)
	if err != nil {
		return benchmarkWindow{}, err
	}
	w.Capture = capture
	return w, nil
}

func readBenchmarkCapture(object map[string]any, w benchmarkWindow, index int) (benchmarkCapture, error) {
	var capture benchmarkCapture
	counters := 0
	for _, field := range benchmarkCaptureCounts {
		if value, present := object[field]; present {
			count, ok := benchmarkUint(value)
			if !ok || count != 0 {
				return capture, fmt.Errorf("benchmark capture requires integer zero for %s", field)
			}
			counters++
		}
	}
	fields := 0
	for _, field := range benchmarkCaptureMarkers {
		if _, ok := object[field]; ok {
			fields++
		}
	}
	if fields == 0 {
		return capture, nil
	}
	if fields != len(benchmarkCaptureMarkers) || counters != len(benchmarkCaptureCounts) {
		return capture, errors.New("benchmark capture metadata is incomplete")
	}
	capture.run, _ = object["run_id"].(string)
	capture.boot, _ = object["runner_boot_id"].(string)
	plan, _ := object["plan_sha256"].(string)
	requests, _ := object["requests_sha256"].(string)
	if !benchmarkRunID.MatchString(capture.run) || !benchmarkBootID.MatchString(capture.boot) ||
		!validDigest("sha256:"+plan) || !validDigest("sha256:"+requests) {
		return capture, errors.New("benchmark capture identity or source digest is invalid")
	}
	if complete, _ := object["capture_complete"].(bool); !complete || w.Completed == 0 {
		return capture, errors.New("benchmark capture requires completion without failed requests")
	}
	slot, ok := benchmarkUint(object["window"])
	kind, mode, pair := "latency", "audit", uint64(0)
	if index%2 == 0 {
		kind = "throughput"
	}
	if index > 2 {
		pair = uint64(1 + (index-3)/4)
		mode = "baseline"
		if (index-3)%4 >= 2 {
			mode = "enforce"
		}
	}
	if !ok || slot != uint64(index) || w.Kind != kind || w.Mode != mode || w.Pair != pair {
		return capture, errors.New("benchmark capture disagrees with the original window order")
	}
	return capture, nil
}

type benchmarkWorkload struct {
	rate, concurrency uint64
	nativeProfile     bool
}

func readBenchmarkWorkload(raw []byte) (benchmarkWorkload, error) {
	data, err := scenario.ReadExactJSON(raw, scenario.JSONLimits{
		Bytes: MaxReportBytes, CollectionItems: 100_000, Nodes: 1_000_000,
	})
	if err != nil {
		return benchmarkWorkload{}, fmt.Errorf("benchmark capture has an invalid original workload profile: %w", err)
	}
	profile, _ := data.(map[string]any)
	workload, _ := profile["workload"].(map[string]any)
	// Only the driver's full documented shape identifies a profile independently of the windows.
	native := len(workload) == 5
	for _, key := range [...]string{"url", "body_sha256", "offered_per_second", "concurrency", "timeout_ms"} {
		if _, ok := workload[key]; !ok {
			native = false
			break
		}
	}
	rate, rateOK := benchmarkUint(workload["offered_per_second"])
	concurrency, concurrencyOK := benchmarkUint(workload["concurrency"])
	result := benchmarkWorkload{rate: rate, concurrency: concurrency, nativeProfile: native}
	if !rateOK || rate < 1 || rate > 2_000 || !concurrencyOK || concurrency < 1 || concurrency > 128 {
		return result, errors.New("benchmark capture requires valid load settings in the original workload profile")
	}
	return result, nil
}

func (work benchmarkWorkload) check(w benchmarkWindow) error {
	if (w.Kind == "latency" && w.Setting != work.rate) || (w.Kind == "throughput" && w.Setting != work.concurrency) {
		return errors.New("benchmark capture differs from the original workload setting")
	}
	if w.Kind == "latency" && w.Completed != nativeBenchmarkSampleSeconds*work.rate {
		return errors.New("benchmark capture completion count differs from the original latency schedule")
	}
	return nil
}

func benchmarkUint(value any) (uint64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	if n == "-0" {
		return 0, true // Python decodes integer -0 as zero.
	}
	u, err := strconv.ParseUint(string(n), 10, 64)
	return u, err == nil
}

func decodeCompactHistogram(value any) ([]byte, error) {
	raw, ok := value.(string)
	if !ok || raw == "" || len(raw) > base64.StdEncoding.EncodedLen(maxCompactHistogramBytes) {
		return nil, errors.New("invalid or oversized compact latency histogram")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) > maxCompactHistogramBytes || base64.StdEncoding.EncodeToString(decoded) != raw {
		return nil, errors.New("compact latency histogram requires canonical padded base64")
	}
	return decoded, nil
}

func positiveUvarint(data []byte) (uint64, []byte, bool) {
	value, size := binary.Uvarint(data)
	if value == 0 || size <= 0 || size != (bits.Len64(value)+6)/7 {
		return 0, nil, false
	}
	return value, data[size:], true
}

func percentile(histogram []any, compact []byte, completed uint64) (uint64, error) {
	if completed < 100_000 {
		return 0, errors.New("benchmark latency window has fewer than 100,000 completions")
	}
	var prior, total, p99 uint64
	rank := completed - completed/100
	for i := 0; i < len(histogram) || len(compact) != 0; i++ {
		var ns, count uint64
		var nsOK, countOK bool
		if len(compact) != 0 {
			var delta uint64
			delta, compact, nsOK = positiveUvarint(compact)
			count, compact, countOK = positiveUvarint(compact)
			if i >= maxCompactHistogramPairs || delta > ^uint64(0)-prior {
				return 0, errors.New("oversized or overflowing compact latency histogram")
			}
			ns = prior + delta
		} else {
			pair, ok := histogram[i].([]any)
			if !ok || len(pair) != 2 {
				return 0, errors.New("invalid benchmark latency histogram")
			}
			ns, nsOK = benchmarkUint(pair[0])
			count, countOK = benchmarkUint(pair[1])
		}
		if !nsOK || !countOK || ns <= prior || count == 0 || count > completed-total {
			return 0, errors.New("invalid benchmark latency histogram")
		}
		prior, total = ns, total+count
		if p99 == 0 && total >= rank {
			p99 = prior
		}
	}
	if total != completed || p99 == 0 {
		return 0, fmt.Errorf("benchmark histogram covers %d of %d completions", total, completed)
	}
	return p99, nil
}
