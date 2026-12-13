# One journaled observation owner

Issue #37 (archived) covers a single namespaced Tetragon observation on one disposable Linux guest. The previous [identity observation](one-node-observation.md) ended with destruction of its VM. This run requires fresh administrative enrollment of the node, boot, sensor and inert workload. Names alone cannot identify any of them across runs.

## What the two state readings mean

The local journal records the requested operation, its original deadline and its generation. Kubernetes assigns an immutable UID to the policy object. The adapter manages that object through the namespaced CRD. A separate query to the local Tetragon Unix socket examines the backend's loaded policies. The guest uses no gRPC policy writer. Upstream Tetragon keeps Kubernetes and gRPC policies in distinct domains. A policy without enforcement actions is reported as `monitor_only`. [Tetragon policy domains](https://tetragon.io/docs/concepts/tracing-policy/) · [Tetragon policy modes](https://tetragon.io/docs/concepts/tracing-policy/mode/)

The test asks whether the journal and these independent observations agree through creation, retry, interruption and recovery. An unreachable backend, conflicting object or changed enrollment leaves the operation unresolved. An exact retry keeps its original deadline. The intended evidence boundary is ownership of this observation. Signed release activation, expiry-driven rollback, durable event receipts and P0-19/P0-20 require additional checks.

## Measured profile

The guest ran Ubuntu 24.04.5, kernel `6.8.0-147-generic`, K3s `v1.37.3+k3s1`, containerd `2.3.7-k3s1` and Tetragon `v1.8.0`. The [lab procedure](../../tests/qualification/testdata/one-node-observe37/LAB.md) gives the image pins, enrollment and lifecycle commands. The administrator issued a 30-minute local grant. The test binary runs only on the designated guest. It uses this administrative grant independently of the signed diagnostic planner.

All times are UTC on December 5, 2026. Independent preflight at 19:55:20–19:55:21 found the journal, CRDs and Tetragon policy list empty. Kubernetes and CRI agreed on both the workload and sensor container identities. The preflight also checked the boot ID and Node UID. The sensor CLI copied from the pinned running container had SHA-256 `3e7023ae9dcb95ad7112058102eed3c2372ac60a8a9e944d7cedd61e1562dc0b`.

The guest initialized the empty journal with the first build (archived revision `41de0d1661`). Before creating the policy, QA installed the reviewed lifecycle build (archived revision `c9e5c8839a`), SHA-256 `28846e2934dbfcc09b2d646864152622da750aa868348101cc0a5511ad141aab`. Both builds used the same journal, enrollment and grant, issued at 20:01:38 and expiring at 20:31:38.

## Live result

**Integration PASS** for the enrolled observation. QA read the checksummed journal directly, used separate administrator credentials to query Kubernetes, read the local sensor and compared the target and sensor identities with CRI. Nine snapshots retained the original enrollment. Nine service-account access checks confirmed the scoped reader and writer permissions on the guest. The [sanitized JSON Lines records](observation-owner.ndjson) contain the measured operation outcomes, acquisition windows and identity hashes. SHA-256 `ff9c140bdec92060e6820ba673fc55ada191fa7878ece8b43567aa9a8b546500`.

| Operation | Measured result |
|---|---|
| Create | At 20:05:04 the journal held generation 1 and the UID from the create response. The administrator found the same UID on the namespaced CRD, resource version `896`. Its UID SHA-256 was `f9c226feecc333cd2102b62ce78ced1dcf4ba417e220f7c0217d207f83852ff4`. Tetragon reported policy ID 2, domain `k8s`, state `TP_STATE_ENABLED`, mode `TP_MODE_MONITOR_ONLY` and sensor `generic_tracepoint`. |
| Retry and stale generation | The retry returned the original generation and deadline. Independent reads found the same CRD UID, resource version, backend ID and journal. The stale unload returned `GENERATION_CONFLICT`; the recorded policy remained present. |
| Allowed operation | The enrolled container printed its PID and a fresh nonce and exited zero. At 20:05:26.302976571 Tetragon reported the policy's `syscalls/sys_enter_getpid` tracepoint inside the request interval. The event and the nonce-bearing process execution shared the same execution ID, Pod UID, container slot and full container ID. |
| Interrupt | The guest process exited 73 after the conditional delete was accepted and before journal confirmation. By 20:05:46, the two external readers found no policy. The journal still held `PENDING`, generation 1 and the original ownership receipt. |
| Missing socket and changed boot | Each recovery ran in a separate private mount namespace. Hiding the Tetragon socket or changing the boot-ID view returned `UNVERIFIED` and exit 1. The underlying guest retained its identity. The pending journal and deadline stayed unchanged through both attempts. |
| Recover | With ordinary guest reads restored, a fresh process confirmed absence, recorded the unload at generation 2 and preserved the 20:31:38 deadline. At 20:06:10.783865 independent reads found both transactions recorded and both policy lists empty. |

Tetragon v1.8.0 returned a deprecation error for `ListSensors` on this guest. The adapter uses `ListTracingPolicies` through the local Unix socket. It compares the unique enrollment-derived name, namespace, domain, enabled state, sensor and mode. Kubernetes supplies the immutable object UID and enforces UID and resource-version preconditions on deletion. The independent evidence identifies one admitted writer in this disposable profile. Runtime qualification was `NOT_RUN`.

At 20:07:39 UTC the platform operator verified that both Kubernetes policy lists and the sensor policy list were empty. The operator matched the named QEMU process to its open disk and seed, confirmed process exit through its PID descriptor and verified removal of the private guest directory at 20:08:24.912140 UTC. The directory held the disk, seed, temporary keys and private guest records.
