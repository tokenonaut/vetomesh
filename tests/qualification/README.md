# Offline qualification harness inputs

The default Go tests exercise inventory, capabilities, Kubernetes collection, telemetry and network response. They use prepared inputs, a temporary Linux file collector and private IPv4 loopback sockets. Physical runtime and dataplane qualification requires separate evidence.

| Fixture | What it checks | What it cannot prove |
|---|---|---|
| Mixed exact-effect accounting | Literal A/U/E/F counts and ratios, weaker or partial effect rejection, offline membership, and loss of protection after the independent observation-age limit. | Provenance of prepared evidence, enforced runtime behavior, or live heartbeat ingestion. |
| Interrupted collection and replacement identity | A complete paginated attempt supersedes an interrupted attempt; the collector ignores a replacement cursor from HTTP 410; the old UID's deletion does not remove its same-name replacement; the retained snapshot is diagnostic after WATCH closes. | API server behavior, authentication, cluster authorization, cross-resource consistency, or a link between inventory and protection. |
| NetworkPolicy allow composition (P0-13 negative case) | Two Kubernetes NetworkPolicy objects select the same simulated workload. An existing policy allows ingress and egress. The new policy has empty allow lists. In a separate loopback fixture, application bytes still arrive on new and established flows in both directions. Each delivery makes the isolation check return `FAILED`. Object creation and a timed-out read each leave it `UNKNOWN`. | CNI behavior, cluster isolation, IPv6 connectivity and host traffic. IPv6 and host outcomes use synthetic inputs only. The optional Cilium explicit-deny and Falco Talon adapters report `UNSUPPORTED` in this build. |
| Receipt and coverage separation (Linux) | A temporary file collector delivers a typed receipt and preserves each input fact. Failed persistence, a wrong commit digest, and a mismatched peer yield no receipt. Prior operation evidence loses coverage across workload replacement, boot change, and lease expiry. The startup member remains in the denominator. | Peer authentication, live roster acquisition, runtime denial, filesystem crash survivability, or ordered recovery. |
| Exact hook capability and attachment | An exact fixture build passes with both required hooks. Unsupported or absent hooks fail the denial capability check even with observation support. A partial attachment remains outside denial coverage. | Probe authenticity, kernel hook behavior, safe partial rollback, or backend availability. |
| [P0-18 collector capacity](../../internal/telemetry/batch_pressure_linux_test.go) | With one slot left, a two-event batch receives HTTP 503. The sender retains both events. After both stores reopen, a one-event retry advances the checkpoint and the final event stays pending. | Physical disk exhaustion, power loss or live sensor delivery. |
| [P0-19 ownership](../../internal/adapters/tetragon/ownership_conformance_linux_test.go) | The durable journal and Tetragon adapter reject a foreign policy before admission. After reopening, the original create receipt survives a same-name replacement and the replacement remains untouched. | Live competing controllers, Kubernetes write behavior and sensor observation. |
| [P0-20 startup and heartbeat](../../internal/fleet/heartbeat_conformance_test.go) | The fleet assessor retains two eligible members through startup and silence. An observation counts up to its original freshness boundary. Changing a boot requires a new cohort and matching operation evidence. | Live agent heartbeat acquisition, real node reboot and runtime effects. |

## Run

From the repository root with the pinned Go toolchain:

```sh
go test -mod=readonly ./tests/qualification -count=1
go vet -mod=readonly ./tests/qualification
go test -mod=readonly -race ./tests/qualification -count=1
go test -mod=readonly -race ./internal/telemetry -run '^TestCompactBatch' -count=1
go test -mod=readonly -race ./internal/adapters/tetragon ./internal/fleet -run '^TestP0(19|20)' -count=1
GOMAXPROCS=1 go test -mod=readonly ./tests/qualification -run '^$' -bench '^BenchmarkOffline' -benchmem -benchtime=100x -count=3
```

- `BenchmarkOfflineCoverage` evaluates a prebuilt immutable roster and prebuilt synthetic evidence at 10, 100, and 1,000 targets. It includes grouping and result construction, not fixture generation or input verification.
- `BenchmarkOfflinePodList` decodes one static in-process 100-row JSON LIST followed by an empty WATCH, then copies and sorts the retained diagnostics. It includes the local collector setup, synthetic request handling, and response parsing, not network, TLS, a real Kubernetes server, or telemetry ingestion. Its byte rate describes the serialized fixture only.

Retain the full revision, toolchain, hardware, process concurrency, command, repetitions, timing ranges, and allocation counts with any snapshot of results. These are local Go microbenchmarks, not end-to-end latency or throughput measurements, and must not be compared to the production SLOs. Full T12 conformance, T13 benchmark and pilot, and all live qualification gates remain separate.

The [optional Tetragon publisher fixture](testdata/tetragon-publisher-pressure/README.md) measures P0-18 userspace queue overflow and recovery with a pinned upstream process publisher and two file exporters.

The [offline spool fixture](offline-spool/README.md) measures append and drain time separately. After delivery stops, it reopens both stores to compare the sender checkpoint and final receipt with the committed events.

## Compare measured application performance

The [Linux application workload driver](application-workload/README.md) captures one operator-approved GET window at a time and assembles the original measurements for the comparator.

Use the workload runner's original profile manifest and measurement windows. Keep both files with the result. The manifest pins hardware, kernel, runtime, application, sensor builds, workload mix and the 20 policy digests. The runner must record a common monotonic clock across windows. The [Linux resource sampler](resource-sampling.md) captures process and cgroup readings for a fixed sensor cohort. [VALIDATION](../../docs/spec/VALIDATION.md) defines the remaining resource and pilot evidence.

```sh
python3 scripts/compare_benchmark.py profile.json windows.json > comparison.json
```

`windows.json` is an ordered JSON array. Include an audit measurement of each kind with `pair: 0`. Record five pairs numbered 1 through 5, each with a baseline and an enforce measurement of each kind. Use separate intervals for latency and throughput. Start each interval with at least one minute of warmup and collect at least five minutes of measurements. Every row includes the SHA-256 of the original profile file as 64 lowercase hex characters.

The comparator and the qualification importer accept up to 16 MiB of UTF-8 window JSON, 100,000 items per collection, one million JSON nodes including member names, and 64 container levels. Numeric literals may contain at most 128 characters. Both tools read the measurement fields for each kind and validate the native capture metadata when used. Other metadata remains in the original file and its digest.

The presence of `plan_sha256`, `requests_sha256`, or `capture_complete` in any window requires native capture metadata on every window. Both digests must use 64 lowercase hex characters. Every native capture must have `capture_complete: true`, include `failed` and `warmup_failed`, and have at least one completion. All 22 windows must share the same driver `run_id` and Linux `runner_boot_id` and follow the driver's numbered slot order in `window`. These checks apply to both histogram representations.

The original profile also identifies the native capture format when it is a duplicate-free UTF-8 JSON object within the JSON limits above and the driver's 1 MiB profile limit, with a `workload` object containing exactly `url`, `body_sha256`, `offered_per_second`, `concurrency`, and `timeout_ms`. Extra top-level profile metadata is allowed. A profile with this workload shape requires native capture metadata on every window.

For native captures, the original profile must declare integer `workload.offered_per_second` from 1 to 2,000 and integer `workload.concurrency` from 1 to 128. Each window must match the setting for its measurement kind. A successful latency window records exactly 300 times the offered rate because the driver schedules arrivals for 300 seconds and requires every request to succeed. Drain time can extend the measured duration without adding scheduled arrivals. Throughput uses the pinned concurrency with its measured duration.

Original series with no native capture markers and a different or opaque profile retain the digest-only profile contract. The comparator streams the SHA-256 over all original profile bytes and retains at most 1 MiB for native format detection and load settings. Wherever `failed` or `warmup_failed` appears, its value must be integer zero.

| Field | Measurement |
|---|---|
| `kind`, `mode`, `pair` | `latency` or `throughput`, run mode, integer pair number |
| `profile_sha256` | SHA-256 of the profile bytes used for this window |
| `warmup_start_ns`, `sample_start_ns`, `sample_end_ns` | Monotonic nanoseconds on the runner clock |
| `completed` | Completed operations in the measured interval |
| `offered_per_second`, `latency_ns_counts` | For latency, fixed offered load and sorted pairs of exact latency in nanoseconds and count. Include every completion. The comparator uses nearest-rank p99. |
| `latency_ns_counts_uvarint_v1` | Alternative exact latency histogram. Canonical padded base64 encodes alternating positive minimal unsigned LEB128 latency deltas and counts. The first delta is from zero. Use only one representation. The compact stream is limited to 4 MiB decoded and 600,000 pairs per window. |
| `concurrency` | For throughput, the fixed number of concurrent operations |

Exit code 0 means every measured pair stayed within both 5% limits. Exit code 1 reports a threshold failure and retains all five comparisons. Exit code 2 reports invalid inputs. The result covers the two application performance thresholds. The harness relies on the workload runner for the origin of the samples and the actual installed configuration.

## Linux observation restart fixtures

```sh
go test -mod=readonly -race -count=3 ./internal/noderuntime ./internal/adapters/tetragon ./internal/journal
```

The adapter reads independent simulated CRD and sensor states during a restart. A missing source, an overlap with an older registration or conflicting fields in the sensor response leave the observation unconfirmed. The reader also accepts the additional metadata in a [recorded sensor response](../../docs/evidence/observation-owner.ndjson).

The broker tests use signed OBSERVE grants, Unix sockets, an inert backend and a durable journal. They reopen the journal after the original 30-minute lease expires during a status read. Status and exact retries preserve the cutoff through a UTC rollback. A separate recovery test crosses the recovery grant deadline during the inspection of an empty backend. Withdrawal after restart requires the current fencing epoch, recovery epoch and original API object UID.

These are offline cases for [P0-06 through P0-08](../../docs/spec/VALIDATION.md#p0-06-retry-and-lost-rpc-response). Qualifying P0-03 and P0-04 requires authorized observation of a benign audit operation and both protected and allowed controls on a qualified denial hook. A separate P0-05 case must show a completed synthetic side effect surviving containment and rollback. Complete P0-07 requires a multi-hook attachment and rollback test on an authorized profile. Physical persistence across backend and host restart, loss during downtime and signed fallback under P0-08 require separate evidence.
