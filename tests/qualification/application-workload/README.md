# Capture an application benchmark window

This Linux qualification tool sends GET requests to one enrolled application path on a literal loopback IP and explicit port. The workload owner designates a benign read-only route with a stable 200 response. The driver validates the original response bytes against a SHA-256 digest. It sends no credentials, follows no redirects and uses no proxy. An independently operated loopback endpoint can provide access to the named workload. Pin and account for that endpoint in every measurement mode.

Build from the repository root with its pinned Go toolchain.

```sh
go build -o application-workload ./tests/qualification/application-workload
mkdir -m 700 run
```

In the original benchmark `profile.json`, include a `workload` object alongside the hardware, workload mix, policy and build manifest. This example expects the two response bytes `ok`.

```json
{
  "workload": {
    "url": "http://127.0.0.1:8080/fixture",
    "body_sha256": "2689367b205c16ce32ed4200942b8b8b1e262dfc70d9bc9fbc77c49699a4f1df",
    "offered_per_second": 500,
    "concurrency": 8,
    "timeout_ms": 1000
  }
}
```

The driver accepts up to 2,000 scheduled GETs/s, 128 concurrent requests, 5,000 ms per request and 64 KiB of response bytes. The offered application request rate is independent of the native event rate.

The operator prepares one plan for the next window. Obtain its SHA-256 through the operator's independent channel. The plan binds the SHA-256 of the original profile bytes, a run name and the exact slot. Supply lowercase hexadecimal digests without a prefix. A plan authorizes measurement of the stated mode. Keep the separately acquired evidence of the actual installed mode with the run.

```json
{"run_id":"application-a","profile_sha256":"<64 hex digits>","window":1,"kind":"latency","mode":"audit","pair":0}
```

```sh
./application-workload capture profile.json plan.json "$operator_plan_sha256" run
```

Use the same private directory, Linux clock namespace and boot for all 22 slots. Slots 1 and 2 measure audit latency and throughput. For each of pairs 1 through 5, measure baseline latency, baseline throughput, enforce latency and enforce throughput. Each slot warms the route for at least 60 seconds and measures it for at least 300 seconds. A new process reads the preceding completed window before sending requests. An interrupted or failed slot retains its original files. Use a fresh run directory and new operator plans when starting over.

Latency uses a fixed arrival schedule. The driver measures from the scheduled arrival through complete response validation. Late scheduler slots and exhausted concurrency create failure rows. Throughput keeps the configured number of workers issuing requests. Each phase stops offering new work at its deadline and drains already issued requests. The timestamps use the actual elapsed interval, including that drain. The CSV records each phase, scheduled arrival, actual start, completion, HTTP status and outcome. A zero start denotes an unsent arrival. Outcomes include timeout, transport failure, HTTP status mismatch and body mismatch. Failed warmup or sample requests withhold the window. A latency sample requires 100,000 validated completions.

Each slot retains its profile, plan, `requests.csv` and `window.json`. The CSV includes a monotonic `begin` and `end` record for each phase. The summary contains exact nanosecond latency counts and the source digests. Assemble streams the original traces, recounts the validated completions and failures, reconstructs the exact latency histogram and checks the enrolled plan, settings, phase boundaries and minimum sampling interval. A changed summary, truncated row or wrong source digest stops assembly before output. Preserve the private run directory, raw traces and digests acquired independently. The operator owns the integrity of this directory.

```sh
./application-workload assemble run > windows.json
python3 scripts/compare_benchmark.py profile.json windows.json > comparison.json
```

Assemble retains the array representation for series within the [comparator's JSON limits](../README.md#compare-measured-application-performance). For higher cardinality it uses the exact compact representation for all latency windows. The local slot files retain the original arrays. Compact windows support up to 600,000 distinct durations and 4 MiB of decoded pairs each. The 22-window file retains its 16 MiB total limit. Keep the original data if this capacity is exceeded. Collect the required node CPU, RSS, BPF map memory, page cache, I/O, event rate and mode evidence separately. The [qualification importer](../../../docs/development/qualification-evidence.md) uses the original profile, windows, resources and comparison report. Local test fixtures cover the capture and readback behavior only.
