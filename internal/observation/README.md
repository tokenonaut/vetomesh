# Offline observation publication core

This package contains the local publication store from issue #17 (archived) and the private single-container publication path for issue #12 (archived). The publisher authenticates the Kubernetes API and the runtime TLS peer against process-owned configuration. A sealed view connects that publication to the scoped roster join. A separate enrolled reader receives capability measurements. See the [integration status](../../docs/development/t05-authenticated-observation-wiring.md).

The binding publisher owns two collectors for one intent, an expected container instance, and a runtime enrollment. A candidate binds the original Pod and Node LIST generations, independent resource versions and content digests to the exact runtime frame digest, source generation and collection window. The Pod scheduling name selects a Node. Its UID and boot ID, the Pod UID, the declared slot and the runtime-qualified container ID must agree with the enrolled claim. Each LIST retains its own observation times.

Publication holds both original LISTs and the runtime enrollment stable through the store CAS. Current reads recheck the same dependencies. An invalidated WATCH, a changed source, revoked enrollment, stale collection, or expired dependency can withhold the result while preserving historical provenance. A successful result describes one observed instance at the publication instant. Positive diagnostic publication also requires the current release, scoped roster and capability evidence to agree.

`ReadExpectedRoster` uses the independently enrolled Kubernetes readers without opening a runtime connection. The sealed view requires the original full namespace Pod LIST and unfiltered Node LIST to have accepted WATCHes. `roster.JoinExpected` emits each declared slot, or one unresolved member for a Pod with no declared slots. Members have placement or missing-runtime reasons and no resolved runtime identity. Reads stop when either original LIST retires or the intent, TLS, or observation bound expires. The result is a scoped inventory diagnostic with no accounting readiness or confirmation authority.

The store models separate scoped Pod, unfiltered Node, and runtime slots. Its inputs describe already-prepared observations, not arbitrary rows. Each has an exact enrolled binding, local source epoch and generation, content digest, intent, trust revision, and original window. The Kubernetes resource version is opaque. It is never compared across sources or ordered within a source.

Equal generations require exact replay. A greater generation can publish changed content within an existing window only if all original time bounds are retained. A fresh acquisition must advance both the original start and the observation time, whether its digest changes or not. A resource version, expiry, or nudged finish alone cannot renew it. The core cannot authenticate acquisition times: a future trusted acquisition path must distinguish complete observations from reconnects, bookmarks, and cache reads. For timed runtime frames, a higher generation requires both the original start and observation time to advance. A contradictory container in the same window fences that window, including a return to the original container.

The local store bounds age from each original start and skew from the earliest start to the latest observation. It then checks the exact attempt, desired input vector, trust revision, and prior publication revision when publishing. Expiry is exclusive and uses the earliest contributing bound, including the separately provided dependency limit. Clock rollback or loss of trusted time blocks current output. A failed refresh can demote prior output to history, but does not refresh its timestamps or restore it on exact replay. Starting a new attempt supersedes pending work. A delayed failure cannot demote a newer result. The atomic operation covers only this in-memory store, not cross-kind Kubernetes reads or backend operations.

## Vector-only fixture scope

| Contract cases | This slice | Still required |
|---|---|---|
| OP-01 | Three complete prepared vectors publish once under exact-vector CAS. | Authenticated acquisition, sealed release, signed compatibility, exact target identity, and positive public composition. |
| OP-02, OP-03, OP-04 | Reject foreign or reconstructed attempt/candidate handles, scoped binding mismatches, and old epochs. | Real reader/runtime authentication, immutable raw row issuance, and authenticated node/boot/evidence-kind enrollment. |
| OP-05, OP-06 | Incomplete input cannot publish a fresh result; history is unchanged. | Exact workload tuple and roster join, row validation, LIST/WATCH lineage, and unresolved membership. |
| OP-07, OP-08, OP-09 | Check original windows, age, skew, sticky clock rollback, generations, exact replay, and supersession. | Trusted process integration and validation that live bookmarks/reconnects never reissue data. |
| OP-10, OP-11, OP-12 | Immutable value copies, old candidates invalidated by configuration change, and exact expiry at publication and read; honor the earliest supplied dependency limit. | Sealed release and signed variant/build/effect/fact bindings; real trust revocation and planner wiring. |

The vector-only tests use a deterministic fixture clock. Binding publication tests use synthetic TLS peers and loopback HTTP. P0-19/P0-20 and runtime qualification require separate evidence.

```sh
go test -count=1 -race ./internal/observation
go vet ./internal/observation
```
