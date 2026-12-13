# Offline qualification evidence index

The T12 index authenticates case reports and evaluates the fixed requirements in [VALIDATION](../spec/VALIDATION.md). Each index covers one OCI wrapper digest, repository, scenario, variant, effect, adaptation scope, exact build, source revision, and fixture digest. It lists evidence and gate results separately for implementation, integration, and qualification. Every verification report contains `activationAuthorized: false`.

The tool reads an existing local OCI image layout. It checks the wrapper, config, and layers against the pinned content digests and checks the selected scenario and native payload. Use the separate [T02 release verifier](trust.md) for publisher and validator trust. The evidence index uses its own DSSE media types and cannot be consumed as a T02 validation attestation.

## Set up the offline inputs

- Place the [scope JSON](../../internal/qualification/profile.go) and public enrollment JSON outside the evidence directory. Supply them independently to the signer and verifier. Use the full Git SHA for `sourceRevision` and the complete measured kernel, workload, runtime, network, compiler, adapter and backend tuple. An `OFFLINE_FIXTURE` scope admits executed implementation records only. Use `LAB_CANDIDATE` for new, independently enrolled lab evidence.
- Give each enrolled phase an explicit environment ID and a distinct Ed25519 public key. Configure a separate QA key. Use padded base64 for each raw 32-byte public key, and UTC timestamps for the enrollment window. These keys and enrollment files are dedicated to offline evidence. Store signing seeds as raw 32-byte files readable only by the assigned signer.
- Use [the fixed assertion names](../../internal/qualification/cases.go) for the case. Each executed statement supplies `MET` or `VIOLATED` for every required assertion, including `POSITIVE_CONTROL` and `ALLOWED_CONTROL`. Use the observation field to reference concrete data in the original report. Record faults, routes, protected state, the seed, repetition counts, timing, losses, and any limits in that report. A producer signs findings observed in its enrolled environment. QA reviews the original evidence before signing the index. The verifier authenticates these judgments and recomputes the quantitative benchmark and operational results from their original measurements.
- Supply `BLOCKED` or `NOT_RUN` with a reason when the case could not execute. An absent report pair produces a separate unsigned `NOT_RUN` row. Declared omissions require the same case ID, owner, and reason in both the pinned scope and the signed case record. A missing or rejected signature never supplies an omission.

## Import, sign, and verify

The following example assumes a prepared layout, `scope.json`, `pins.json`, evidence from the named phase, and the two separate signers. Place each report beside its signed case statement as `CASE.PHASE.report` and `CASE.PHASE.dsse.json`. Use uppercase phase names. Keep the final index outside that directory.

```sh
vetomesh qualification attest-case --layout layout --scope scope.json --pins pins.json \
  --claims claims.json --report cases/G0-CONTRACTS.IMPLEMENTATION.report \
  --seed /secure/source.seed > cases/G0-CONTRACTS.IMPLEMENTATION.dsse.json

vetomesh qualification run-case --layout layout --scope scope.json --pins pins.json \
  --case cases/G0-CONTRACTS.IMPLEMENTATION.dsse.json \
  --report cases/G0-CONTRACTS.IMPLEMENTATION.report

vetomesh qualification sign-index --layout layout --scope scope.json --pins pins.json \
  --evidence-dir cases --seed /secure/qa.seed > index.dsse.json

vetomesh qualification verify-index --layout layout --scope scope.json --pins pins.json \
  --evidence-dir cases --index index.dsse.json
```

Verification requires no signing key. It checks both signer roles, every report's original SHA-256, the case slots, enrollment, and the pinned OCI scope. It independently recomputes the signed index. A valid signature may accompany failed, blocked, excluded, or unrun cases. Check the returned phase and gate rows. Rejection exits nonzero. A rewritten or replaced report, renamed case pair, omitted signed record, changed scope, expired enrollment, or mismatched key invalidates verification against the old index.

The verifier samples its trusted clock around OCI reads and before returning an authenticated result. The signer also checks immediately before signing. An unavailable or backward-moving clock retires the current profile. A lab build tuple requires exact values and rejects wildcard placeholders.

## Gate evaluation

The index contains all 20 P0 rows for each phase. G0 uses the contracts evidence, G1 covers the fixed denial cases and repeated controls, G2 covers operational P0 cases, G3 adds the documented durability boundary and loss model, and G4 requires dataplane and control evidence for a claimed network adapter. For G1 and G4, absence of the corresponding claim appears as `NOT_APPLICABLE` with the case rows still visible.

G5 requires the applicable core cases and separate signed reports for paired performance trials, offline WAL and drain, operational targets, and a named canary owner. An eligible omission needs its own signed record. A throughput report cannot fill a seven-day target-minutes or recovery requirement. G6 requires an independently pinned prior profile and a different exact build. Its new-build case statements must cover the applicable core requirements and separately report the prior evidence and repeated gates. Without an expansion claim it reports `NOT_APPLICABLE`.

For `G5-BENCHMARK`, independently pin the original profile file as `benchmarkProfileDigest`. The report is the original [T13 comparison JSON](../../tests/qualification/README.md#compare-measured-application-performance) from the runner's profile and windows. Supply these original files as `profile.json` and `windows.json`, with `resources.json` containing the two lower-case hex profile and window digests (`profile_sha256` and `windows_sha256`), `steady_state_cpu_millicores`, and `peak_combined_rss_bytes` from the same run. Use `--benchmark-dir` to attest or import the case individually. For the index, name those three files with the `G5-BENCHMARK.PHASE.` prefix beside the report pair. Verification checks every window, all five pairwise comparisons and both resource limits using the original bytes.

Native capture metadata must describe complete, failure-free windows from one run and one runner boot. Both the comparator and qualification importer check the native capture fields and reject mixed series. Legacy windows may include optional integer zero failure counters. Keep the driver plans and request traces with the originals for independent review.

The benchmark `windows.json` and individual operational traces can use up to 16 MiB each. Operational evidence counts toward the 32 MiB evidence directory budget. The regular limits for signatures, profile and policy files, resource sidecars, and reports still apply.

## Import network observations

For an executed `P0-13` case, supply a JSON report of at most 4 KiB in the normal `CASE.PHASE.report` file. Set `version` to `v1alpha1` and `networkAdapter` to the exact adapter of the pinned scope. The required `paths` object accepts `podIPv4`, `podIPv6`, `hostIPv4`, and `hostIPv6`. Each group accepts `newIngress`, `newEgress`, `establishedIngress`, and `establishedEgress`. Directions are relative to the selected workload. An established flow was open before the quarantine request.

```json
{
  "version": "v1alpha1",
  "networkAdapter": "fixture-network-policy",
  "paths": {
    "podIPv4": {
      "newIngress": "NO_PAYLOAD_OBSERVED",
      "establishedEgress": "PAYLOAD_DELIVERED"
    }
  }
}
```

Use `PAYLOAD_DELIVERED` for witnessed application payload and `NO_PAYLOAD_OBSERVED` for a probe without observed delivery, including a timeout. Omit an unmeasured group or direction or use `UNMEASURED` for a direction. The importer rejects duplicate or unknown fields, null values, and unknown outcomes.

The signer and importer recompute the case from these observations. Delivered payloads and violated required assertions yield `FAIL`. An inconclusive case yields `BLOCKED`, with the adapter capability reported as `UNSUPPORTED` or `UNKNOWN` when applicable. Policies, probe timeouts, missing paths, and positive signed assertions cannot establish isolation. The signed assertions remain visible as producer findings. G4 retains the computed case status and has no passing isolation outcome in this build. A scope without a network adapter reports G4 as `NOT_APPLICABLE`.

Legacy executed `P0-13` statements with opaque reports fail import. Prepare a typed report from the original observations and sign a new statement to import those observations. Explicit `BLOCKED`, `NOT_RUN`, and approved `EXCLUDED` records retain their existing formats. Retain the original controls and traffic evidence for independent review. Live network adapter qualification requires separate dataplane evidence.

## Verify operational measurements

Set `operationsPlanDigest` on the applicable entry in `pins.json` under `sources`. Use SHA-256 of the original `plan.json`, prepared by the independent qualification owner before data collection. The plan pins the qualification profile digest, phase, environment, clock and verification window. Use the `profileDigest` from an index for the exact enrolled scope. Changes to the plan, fixed cohort, or release scope require separate enrollment and original measurements.

Keep the original [pilot-minutes report](../../tests/qualification/pilot-minutes.md) as the case `.report` file. Put `plan.json`, `timings.ndjson`, `roster.json`, `intervals.ndjson`, `appends.ndjson`, `sink.ndjson`, and `sink.sig` in the operations directory. For index verification, place all seven sidecars beside the case pair with the `G5-OPERATIONS.PHASE.` prefix.

```sh
vetomesh qualification attest-case --layout layout --scope scope.json --pins pins.json \
  --claims operations-claims.json --report minutes.report --operations-dir operations \
  --seed /secure/source.seed > operations.dsse.json

vetomesh qualification run-case --layout layout --scope scope.json --pins pins.json \
  --case operations.dsse.json --report minutes.report --operations-dir operations
```

The [plan and timing types](../../internal/qualification/operations.go) define the field names. Record `windowStart`, `windowEnd`, and all event times in UTC with a literal `Z`. The producer credential must cover the entire window. Calibrate all measurement clocks to one UTC coordinate and independently pin an upper bound on error in clock differences and comparisons with the approved UTC plan. Include any append bracket allowance in `clockUncertaintyNs`. Verification adds the plan's bound to elapsed intervals and requires the conservative end of the pilot, health and drain observations to fit the enrolled window. Each of `timings.ndjson`, `appends.ndjson`, and `sink.ndjson` starts with an object containing `version`, `profileDigest`, `planDigest`, `phase`, `environmentId`, and `clockId`. Use `v1alpha1` and the digest of the original plan bytes. Subsequent lines contain the original measurement rows with no duplicate or unknown fields. Retain the phase samplers' original timestamped start and finish observations, source identity, calibration, and evidence behind each digest for QA.

- **Drift and activation.** The plan enrolls each trial ID and `subjectDigest`. The subject digest identifies the exact intended change or prepared generation and target scope. A row records that ID and digest, `startedAt`, `finishedAt`, `startFact`, `finishFact`, `outcome`, and the `reportDigest` of the retained source report supporting the times and postcondition. Drift begins at `BENIGN_DRIFT_INJECTED_CONTROL_PLANE_AVAILABLE` and a successful observation ends at `DRIFT_OBSERVED`. Activation begins at `AUTHORIZED_PREPARED_ONLINE_ELIGIBLE` and ends at `FULL_SCOPE_VERIFIED`. Successful timing has outcome `VERIFIED`. Set both the outcome and finish fact to `TIMEOUT` or `VIOLATED` for those observations. Each group needs at least 100 complete planned observations. The verifier recomputes nearest-rank p99 against 60 and 120 seconds respectively, retaining timeouts and violations in the population.
- **Recovery.** Enroll the `INDEPENDENT_OFFLINE`, `BACKEND_RESTART`, and `HOST_REBOOT` cases separately. Include every additional drill required for the exact approved scope. Use `AUTHORIZED_RECOVERY_` followed by the case identifier as the start fact. Successful timing ends at `RECOVERY_POSTCONDITION_VERIFIED`. Retain original evidence of the condition, selected scope, epoch and stale-intent refusal. Each required case has a five-minute limit. Record an unsupported startup gate or other approved blocker as the case's `blockedReason` in the pinned plan. It remains required and yields `BLOCKED` when unmeasured. An absent observation cannot serve as a successful recovery trial.
- **Eligible target-minutes.** Pin the original `roster.json` as `rosterDigest` in the plan. Preserve the exact enrolled enforcement effect and every roster member. The original intervals need evidence for each whole minute marked current. Receipts and telemetry presence cannot make a minute current. The verifier recalculates seven consecutive days or more and compares every report value, including exact source digests and absent minutes. The integer threshold is 99.9% of the fixed denominator.
- **Delivery.** Enroll the exact stream, sequence range, healthy window, drain cutoff, destination ID, and a distinct sink readback public key. Include at least 10,000 durably accepted event observations. Use the measured post-append time in `appends.ndjson`. The independent sink reader records `FOUND` with the exact original final receipt, or `MISSING` when the measured event was absent after drain. Attach `confirmation` to a `FOUND` record when an independent sampler observed completion at the final sink after persistence. Record the observed time and digest of the original trace that ties the observation to the exact receipt and commit. A receipt's `committedAt` can precede persistence and supplies no latency bound. A replay may preserve the original timed confirmation if the exact receipt and observation are available. Otherwise, use the actual observed retry time or omit `confirmation` if only historical storage can be proved. The verifier keeps such events in the full denominator with no timely count. Use the [append and readback types](../../internal/qualification/operations_delivery.go). The last sink row contains `readback` with `healthyFrom`, `healthyThrough`, `healthReportDigest`, and `reconciledAt`. Retain the original health monitor reports and verify health at least through the end of the enrolled append window plus 30 seconds. Verify every expected event at the named final sink after the drain cutoff. Use padded base64 for the readback public key. `sink.sig` contains the 64-byte Ed25519 signature over DSSE v1 pre-authentication encoding of the exact `sink.ndjson` bytes with media type `application/vnd.vetomesh.operations-sink.v1+ndjson`. The sink key must differ from QA and every phase producer key.

### Project source append evidence

Keep the original [source timing trace](../../cmd/vetomesh-node-source/README.md#capture-local-append-timing-for-g5) and independent clock calibration. Before acquisition, set `clockUncertaintyNs` in the plan to cover both the calibrated clock error and the maximum permitted append bracket. Use the larger of the wall-clock width and the source's `elapsedNs` for each bracket. The calibrated bound must cover source-to-sink clock differences and each clock's comparison with the plan. A shared clock can eliminate the clock difference while the append interval still has a width. Apply the plan's combined uncertainty to the usual health, drain and observation windows. The verifier caps it at 366 days. Round any measured uncertainty up to whole nanoseconds. Keep the UTC timestamps as recorded.

Set `CLOCK_ERROR_BOUND_NS` to the independently calibrated whole-nanosecond bound. Pass paths in the private evidence directory and use the original pinned plan to prepare a new append trace. The tool preserves the exact completion timestamp and reports the number of unmeasured sequences. It rejects a bracket that straddles the healthy window after allowing for the clock error, or that exceeds the remaining uncertainty budget.

```sh
python3 scripts/project_append_evidence.py "$PRIVATE_DIR/plan.json" "$PRIVATE_DIR/append-capture.ndjson" \
  "$PRIVATE_DIR/appends.ndjson" --clock-error-ns "$CLOCK_ERROR_BOUND_NS"
```

Keep a recovered event without original append timing in the planned population and in the independent sink audit. A sink receipt can still prove durable delivery for that event. Leave its append row and any associated `FOUND` or `MISSING` row out of the signed G5 traces, since the verifier joins sink rows only to measured appends. The event remains unobserved in the verifier and cannot count toward timely delivery. If independent readback confirms a loss for an unmeasured sequence, retain that failure in the audit and report it alongside the verifier result. The measured subset cannot clear the confirmed loss.

Complete measurements that miss a threshold produce `FAIL`, even if the case claims `MET`. An incomplete enrolled sample or approved unexecuted recovery case can produce `BLOCKED`. Invalid scope, malformed or contradictory originals, and unsupported legacy executed operations reports fail verification. Earlier signed artifacts remain unchanged. Other cases and explicitly blocked or unrun operations records keep their existing formats. A valid quantitative fixture can exercise only its enrolled implementation phase. The verifier does not conduct the pilot or grant runtime authority.

Run the inert examples with the pinned Go toolchain:

```sh
go test -mod=readonly ./internal/qualification ./cmd/vetomesh \
  -run 'Test(SignedIndex|IndexRetainsCaseStates|QualificationCLI)' -count=1
```

The examples create ephemeral keys and a synthetic local OCI layout. They verify evidence packaging and rejection paths. Live starter profiles still require the environments, independent reviews, and runtime tests in [T12](../spec/IMPLEMENTATION_PLAN.md#t12-conformance-suite-and-five-starter-profiles).

### Replay retained delivery measurements

The delivery replay reads the original `plan.json`, `appends.ndjson`, `sink.ndjson`, and `sink.sig`. Supply the normal independently retained OCI layout, scope and public policy pins. Select the enrolled phase. Its source pin supplies the approved environment and original operations plan digest. Keep the expected `sha256:` digest of `appends.ndjson` in independent custody. Pass that retained digest from outside the evidence directory.

```sh
vetomesh qualification replay-delivery --layout layout --scope scope.json --pins pins.json \
  --phase IMPLEMENTATION --append-digest "$RETAINED_APPEND_DIGEST" --operations-dir delivery
```

The plan window must have ended on the verifier's trusted UTC clock, and the qualification enrollment must still be current. The replay verifies the separate sink signature and uses the same population, clock, receipt, health and drain checks as the full operations case. Its unsigned JSON report carries `kind: DELIVERY_REPLAY_ONLY`, the four original input digests, the delivery counts, and `activationAuthorized: false`. Use the full signed operations case and evidence index for a G5 result.

Exit code 0 means the delivery measurements were evaluated. Machine consumers must inspect `status`, which can be `PASS`, `FAIL`, or `BLOCKED`. Invalid or substituted evidence returns exit code 1 with a diagnostic and no evaluated result.
