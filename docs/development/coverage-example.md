# Calculate fleet coverage from twelve targets

Three workloads have current evidence. That gives **30% fleet coverage** and **50% eligible coverage** in the [inventory fixture](../../internal/inventory/inventory_test.go). Both figures describe the same scenario, requested effect and instant. They answer different questions.

The fixture supplies synthetic `DENY_OPERATION` records to test accounting. It runs without a cluster or a kernel hook. The installed [observation profile](../architecture.md) cannot provide these denial records. All candidate CVE scenarios remain `UNTESTED`.

## Reconstruct the roster

Start with the expected workloads in `fixture()`. Each [workload key](../../internal/inventory/snapshot.go) contains the cluster UID, Node UID, boot ID, Pod UID and container ID. The table abbreviates each key to its Pod UID.

| Pod UID | Applicability | Eligible | Confirmed | Evidence or gap |
| --- | --- | ---: | ---: | --- |
| `pod-0` to `pod-2` | Affected | 3 | 3 | Online agents and current operation records match the expected plan and hooks. |
| `pod-3` | Affected | 1 | 0 | `OFFLINE`. The capability remains current, but the agent lacks confirmed presence. |
| `pod-4` and `pod-5` | Affected | 2 | 0 | `MISSING_OPERATION`. Each has a valid expectation and capability. |
| `pod-6` and `pod-7` | Affected | 0 | 0 | `MISSING_EXPECTATION`. Evaluation stops before the capability check. |
| `pod-8` and `pod-9` | Unknown | 0 | 0 | No applicability records. Both stay in the fleet denominator. |
| `pod-10` and `pod-11` | Unaffected | 0 | 0 | Current negative evidence excludes both from the denominator. |

Eight targets are affected (`A`). Two have unknown applicability (`U`). Six of the eight affected targets are eligible (`E`). Three of those six have fresh confirmation (`F`).

| Question | Field in `CoverageSnapshot` | Calculation |
| --- | --- | --- |
| How much of the affected or unresolved fleet has confirmation? | `Conservative` | `F / (A + U) = 3 / 10 = 30%` |
| How many technically eligible targets have confirmation? | `Qualified` | `F / E = 3 / 6 = 50%` |

The [calculator](../../internal/inventory/coverage.go) returns a numerator and denominator for each ratio. A zero denominator yields `nil`. Display it as **N/A**. The field `Protected` holds the set `F` for the requested effect only. For an `OBSERVE` assessment it cannot establish prevention.

## Follow the evidence joins

1. [BuildSnapshot](../../internal/inventory/snapshot.go) checks the supplied roster for completeness and consistency. The caller supplies membership independently of agent presence.
2. [EvaluateApplicability](../../internal/inventory/applicability.go) matches the target, snapshot source digest and scenario digest. Missing, stale or conflicting evidence yields `UNKNOWN`. A `FIXED` result also requires the recorded running build to match.
3. [ComputeCoverage](../../internal/inventory/coverage.go) looks for one expectation for the current intent and one verified, current capability for its scope. Both must match the requested effect. An affected target can reach `Eligible` while offline.
4. Confirmation requires an online agent and one valid operation record. The plan digest, scope, generation, recovery epoch and complete hook set must agree. The observation and its authorization must both be current.

The fixture calls the calculator directly. At the [release trust boundary](../../internal/inventory/verified.go), `ComputeVerifiedCoverage` also requires a current verifier receipt for the exact scenario digest. The caller still authenticates fleet inputs. A [collector receipt](event-delivery.md) does not supply an operation status.

## Change one fact

Read each row as an independent change to the original fixture.

| Change | Result | Why |
| --- | --- | --- |
| Change only the operation on `pod-0` to `CONTAIN`. | Fleet `2/10`, eligible `2/6` | The effect filter excludes that record. Its original expectation and capability still match. |
| Replace the UID of `pod-0` without refreshing evidence. | Fleet `2/10`, eligible `2/5` | The replacement moves from affected to unknown. It inherits neither capability nor confirmation. |
| Supply the negative proof for `pod-11` from an earlier snapshot. | Fleet `3/11`, eligible `3/6` | The old proof cannot exclude the current target. |
| Lose the page containing both unknown targets and mark the roster incomplete. | `ErrIncompleteSnapshot` | There is no new percentage to publish. Reporting `3/8` would reward data loss. |

Time can change confirmation without changing eligibility. In `TestOperationObservationAgeCutoffIsExclusive`, the observation starts at 10 ms. Its explicit end and lease expiry are both 100,000 ms. The independent 60,000 ms age limit wins. At 60,009 ms the first target still counts. At 60,010 ms it remains eligible and loses confirmation.

## Reproduce the checks

After [toolchain setup](../../CONTRIBUTING.md#set-up-the-tools), run these commands from the checkout root on Linux or WSL.

```bash
./build/tools/go/bin/go test -count=1 -v ./internal/inventory
./build/tools/go/bin/go test -count=1 -v ./tests/conformance -run '^TestVerifiedReleaseDoesNotCreateCoverage$'
```

Look for `TestCoverageDenominatorsAndOfflineRetention` and `TestOperationObservationAgeCutoffIsExclusive` in the first run. The second run checks the separate release boundary. Both packages should report `PASS`. The tests assert the ratios internally.

For comparison, the [installed Audit assessment](implementation.md) recorded one affected and eligible member with zero confirmed effects. The assessment lacked exact workload operation evidence. See the [coverage requirements](../spec/SPEC.md#131-coverage-calculation) for reporting across intervals.
