# VetoMesh release evidence

Archived references identify pre-publication work. The original issue threads and commits remain private.

This index links delivered components to their recorded revisions and test boundaries. The [qualification command](../development/qualification-evidence.md) verifies a separate signed index for one OCI digest, exact build, scenario, variant and effect. A repository merge carries no release qualification. No production mitigation release has a complete signed qualification index.

| Delivered scope | Revision or recorded build | Evidence |
|---|---|---|
| T01 contracts and offline validator | [T01 acceptance](T01.md) | Go, static contracts, generated code and the offline CLI |
| T02 OCI trust and external attestation | [T02 acceptance](T02.md) | Digest, signing identity, external validation and revocation tests |
| T03 Kubernetes inventory and workload identity | Ten-node smoke test (archived issue #5), [one-node observation](one-node-observation.md) | Read-only Kubernetes inventory, signed release context and independently enrolled observation on the recorded guest |
| T04/T05 installed node planner | PR #87 (archived), PR #103 (archived) | Signed observation compilation and partial Registry B measurements with separate limits on missing dimensions |
| T06–T08 observation ownership and recovery | [vm37 observation](observation-owner.md), PR #93 (archived), PR #106 (archived) | One CRD owner on vm37, independent online and offline recovery in an isolated broker, and restart and expiry checks with inert peers |
| T09 installed operator and node supervision | [Central installation](central-installation.md), PR #85 (archived), PR #99 (archived), [supervision](../development/node-supervision.md) | Exact central OCI manifests, real Kubernetes API, PostgreSQL and independently authorized projection. Linux fixtures exercised supervised approval and generation changes. |
| T10/T11 WAL, collector and native source | [One-node durable receipt](one-node-durable-receipt.md), PR #89 (archived), PR #94 (archived), PR #98 (archived), PR #105 (archived) | One actual Tetragon observation committed to a named store, bounded WAL, mTLS replay controls and tenant-scoped export of committed bytes |
| T12 evidence and conformance | [Gate index](../development/qualification-evidence.md), [starter profiles](starter-profile-metadata.md), [fixtures](../../tests/qualification/README.md) | Signed evidence inputs, explicit gate outcomes and inert network, ownership and heartbeat checks |
| T07/T12 scoped worker observation | Timeweb trial, suite and artifact digests (archived issue #152) | On one k0s worker, Tetragon v1.8.0 loaded an action-free namespaced policy through a temporary Kubernetes writer. Offline replay of both compiler inputs reproduced the deployed bytes. |
| T13 operations and offline delivery | [Operations guide](../runbooks/operations.md), [one-hour WAL](offline-spool.md), [pilot minutes](../../tests/qualification/pilot-minutes.md) | Operational procedures, 1.8 million recovered synthetic events and a checked fixed-cohort calculation |

In the Timeweb trial, four independently witnessed invocations produced one matching getpid tracepoint in the selected container and zero before creation, in the excluded container, or after withdrawal. Automatic cleanup failed to remove the worker reservation label. A separate recovery removed it after checking the original owner, Node UID, boot ID and resource version. Independent readback verified cleanup on the same boot. Signed broker activation and recovery of an active broker owner remain open in #152 (archived).

Two independently measured Registry B profiles and denial qualification remain open. P0-19 and P0-20 require live lifecycle evidence. Full loss and replay qualification for G3 remains open. The production workload, resource measurements, paired trials, and agreed seven-day provider pilot are tracked under #79 (archived). Each build expansion requires its own applicable evidence.
