# Sources and verification limits

**Access date:** 2026-12-03 for all entries. Publication dates are listed separately.

The original report was reviewed in full. Additional primary materials were checked where they affect interfaces, guarantees, or coverage. The 403 original search results were not individually rechecked.

VetoMesh architecture, interfaces, lifecycle, budgets, SLOs, and delivery estimates are design decisions. External sources document existing technology and vulnerabilities. Historical sources support the requested older cases and foundational mechanisms; they do not establish current product maturity. Pin the commit, release digest, and evidence before implementation.

## Register

| ID | Source | Publication or version | Evidence and limitations |
|---|---|---|---|
| R0 | Original user Deep Research report (not distributed in this repository) | 2026-12-03 | Original user report. Secondary summary, not independent evidence of mitigation. |
| S01 | [Tetragon: Enforcement](https://tetragon.io/docs/concepts/enforcement/) | Edited 2023-12-01 | Documents the difference between Signal and Override. |
| S02 | [Tetragon: Hooks](https://tetragon.io/docs/concepts/tracing-policy/hooks/) | Edited 2026-11-19 | Describes hooks, kernel state and TOCTOU considerations. Current documentation does not establish support in an older release. |
| S03 | [Tetragon: Selectors](https://tetragon.io/docs/concepts/tracing-policy/selectors/) | Edited 2026-11-15 | Documents actions and selector limitations. Pin the release used by the implementation. |
| S04 | [Shirudo README](https://github.com/shirudo-dev/shirudo/blob/main/README.md) | Main branch; page date not specified | Pre-release status, signed loading, TPM and production requirements. |
| S05 | [Shirudo: System requirements](https://docs.shirudo.dev/operate/plan/system-requirements.html) | Current documentation; date not established | Requires a specialized kernel ABI and prepared environment. Does not establish compatibility with ordinary managed node images. |
| S06 | [Shirudo: Java agent upatches](https://docs.shirudo.dev/upatches/write/java-agents.html) | 2026-11-19, commit d559721f | Documents startup lifecycle. An installed JAR does not establish activation in a running JVM. |
| S07 | [bpfman: Configuration](https://bpfman.io/main/developer-guide/configuration/) | Current documentation; date not specified | Default configuration can permit unsigned artifacts. A strict trust profile is required. |
| S08 | [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | Current documentation; date not established | Allow rules are additive. An independent deny-all does not override another allow policy. |
| S09 | [Cilium: Deny policies](https://docs.cilium.io/en/stable/security/policy/deny/) | Stable documentation; date not specified | Explicit deny and precedence. Support depends on the selected CNI and backend. |
| S10 | [Linux 6.12: kernel sysctl](https://www.kernel.org/doc/html/v6.12/admin-guide/sysctl/kernel.html) | Linux 6.12 documentation | Controls new asynchronous I/O resources; existing resources have a separate lifecycle. |
| S11 | [PHP: follow-up stale-state advisory](https://github.com/php/php-src/security/advisories/GHSA-2fjv-p558-g82m) | 2026-11-19 | Follow-up advisory after the original fix. Do not assign RCE status to every additional case. |
| S12 | [Linux: LSM BPF programs](https://docs.kernel.org/bpf/prog_lsm.html) | Current documentation; date not specified | Documents MAC hooks and preservation of an earlier deny result. |
| S13 | [Tetragon repository](https://github.com/cilium/tetragon) | Repository as of the access date | Go userspace and C/eBPF components. Pin the exact build separately. |
| S14 | [Tetragon: unauthenticated management API](https://github.com/cilium/tetragon/security/advisories/GHSA-6qqg-3qf7-p3v5) | GHSA published 2026-07-27 | Documents CVE-2026-65960 and the affected management boundary. GHSA and CVE record dates are distinct. |
| S15 | [Sigstore: verifying signatures](https://docs.sigstore.dev/cosign/verifying/verify/) | Current documentation; date not specified | Signature verification binds identity and issuer. An arbitrary signature is insufficient. |
| S16 | [Linux: eBPF verifier](https://www.kernel.org/doc/html/latest/bpf/verifier.html) | Current documentation; date not specified | The verifier checks program admissibility, not completeness of mitigation. |
| S17 | [Tetragon: persistent gRPC policies](https://tetragon.io/docs/concepts/enforcement/persistent-grpc-policies/) | Edited 2026-07-15 | Describes separate gRPC policy restoration and its configuration. Does not guarantee restart atomicity. |
| S18 | [Vector: Guarantees](https://vector.dev/docs/architecture/guarantees/) | Current documentation; date not specified | Limits of at-least-once and end-to-end delivery guarantees. |
| S19 | [OpenTelemetry: Kubernetes Attributes Processor](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/processor/k8sattributesprocessor/README.md) | Main branch; date not specified | Pod association, metadata, and limits of enrichment. |
| S20 | [Tetragon v1.8.0 release](https://github.com/cilium/tetragon/releases/tag/v1.8.0) | 2026-10-30 | A release anchor. Not every current documentation page applies to this tag. |
| S21 | [OCI Image Manifest](https://github.com/opencontainers/image-spec/blob/main/manifest.md) | Main branch; date not specified | Manifest, configuration and layers. Detached binding avoids a self-referential digest. |
| S22 | [Falco: default and local rules](https://falco.org/docs/concepts/rules/default-custom/) | Current documentation; date not specified | Rule distribution. Detection rules do not provide synchronous denial. |
| S23 | [bpfman: bytecode image specification](https://bpfman.io/main/developer-guide/shipping-bytecode/) | Current documentation; date not specified | OCI packaging for BPF bytecode. Qualify program-type compatibility separately. |
| S24 | [Apache Kafka: Design](https://kafka.apache.org/44/design/design/) | Kafka 4.4 documentation | Delivery semantics do not imply end-to-end exactly-once delivery to an arbitrary SIEM. |
| S25 | [KubeArmor: Runtime Enforcer](https://docs.kubearmor.io/kubearmor/quick-links/kubearmor_overview/runtime_enforcer) | Current documentation; date not specified | LSM backend selection and monitoring fallback. Do not credit fallback monitoring as required denial. |
| S26 | [Linux bpf_lsm.c](https://github.com/torvalds/linux/blob/master/kernel/bpf/bpf_lsm.c) | Master branch; date not specified | Return contracts differ across hooks; pin the kernel source. |
| S27 | [Linux: seccomp filter](https://docs.kernel.org/userspace-api/seccomp_filter.html) | Current documentation; date not specified | Process-scoped filter lifecycle, not general retroactive application. |
| S28 | [Tetragon: Persistent enforcement](https://tetragon.io/docs/concepts/enforcement/persistent-enforcement/) | Edited 2024-07-31 | Pins, restart overlap, and missing events while userspace is stopped. |
| S29 | [Linux kernel/bpf/cgroup.c](https://github.com/torvalds/linux/blob/master/kernel/bpf/cgroup.c) | Master branch; date not specified | Composition of cgroup return values. Pin the kernel source. |
| S30 | [ClickHouse: insert deduplication](https://clickhouse.com/docs/concepts/features/operations/insert/deduplicating-inserts-on-retries) | Current documentation; date not specified | Deduplication limits on insert retries. Retain the native event ID independently. |
| S31 | [OpenTelemetry: Kubernetes semantic conventions](https://opentelemetry.io/docs/specs/semconv/resource/k8s/) | Current documentation; date not specified | Kubernetes UID and attribute conventions. |
| S32 | [KubeArmor FAQ](https://docs.kubearmor.io/kubearmor/documentation/faq) | Current documentation; date not specified | Backend support checks and limits of policy matching. |
| C01 | Max Kellermann: Dirty Pipe disclosure (historical research reference) | Disclosed 2022-03-07 | Historical source for CVE-2022-0847. It does not validate the proposed policy. |
| C02 | [Red Hat: Dirty COW](https://access.redhat.com/security/vulnerabilities/DirtyCow) | Disclosed 2016-10-19; updated 2024-10-24 | Historical vendor workaround, not a ready-made eBPF policy. |
| C03 | [Apache Logging Services: security](https://logging.apache.org/security.html) | Current summary; CVE from 2021 | Application-level root cause and separate related advisories. |
| C04 | [runC: internally leaked file descriptors](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv) | 2024-01-31 | Vendor scope and limited workarounds for CVE-2024-21626; related reference to CVE-2019-5736. |
| C05 | [Docker: runc, BuildKit and Moby advisory](https://docs.docker.com/security/security-announcements/) | Section updated 2024-02-02 | Distinct BuildKit CVEs and defensive operating limitations. |
| C06 | [Red Hat: OverlayFS CVE-2023-0386](https://access.redhat.com/security/cve/cve-2023-0386) | Public 2023-01-24; updated 2026-02-18 | Vendor-specific applicability, not proof of a universal filesystem policy. |
| C07 | Qualys: Looney Tunables disclosure (historical research reference) | 2023-10-03 | Historical loader advisory, not project validation. |
| C08 | [XZ Utils backdoor: project statement](https://tukaani.org/xz-backdoor/) | Updated 2025-01-17 | Identifies affected releases. Provenance is more reliable than a version label alone. |
| C09 | [Linux CVE team: CVE-2026-31431](https://kernel.googlesource.com/pub/scm/linux/security/vulns/+/9b6ea0a8d798f08f86f2ece859fd2c51d76ce265/cve/published/2026/CVE-2026-31431.mbox) | Pinned commit; date not specified in the displayed record | Linux CVE record for the affected cryptographic component. The research uses the name Copy Fail. |
| C10 | [PHP: RCE via OOM corruption](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) | 2026-10-21 | CVE-2026-109618 and the affected PHP runtime state. |
| C11 | [PHP: RCE via stale global state](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp) | 2026-10-21 | CVE-2026-109619, worker/request lifecycle, and limits of configuration mitigations. |
| C12 | [Isovalent: PHP2Shell and Tetragon](https://isovalent.com/blog/post/php2shell-tetragon/) | 2026-10-28 | Vendor demonstration of containment, not remediation of the underlying PHP flaw. |
| C13 | [Cisco/Isovalent: Shirudo announcement](https://isovalent.com/blog/post/cisco-openai-shirudo/) | 2026-11-23 | Vendor demonstration related to Java4Shell and application bytecode. No general guarantee. |
| RU01 | [Crosstech: Tetragon integration](https://habr.com/ru/companies/ctsg/articles/1016326/) | Page shows April 28; source report assigns 2026 | Author's integration report about event loss and deduplication, not an independent benchmark. |
| RU02 | [Positive Technologies: Runtime Radar](https://habr.com/ru/companies/pt/articles/977882/) | 2025-12-18 | Developer material on Tetragon-based monitoring. Priority and universality claims were not independently verified. |

## Conflicts and gaps

1. Tetragon describes synchronous process termination, but the operation may still complete. Signal is not `DENY_OPERATION`.
2. Current Tetragon documentation is newer than v1.8.0. Verify features on the pinned binary.
3. Shirudo demonstrates live application mitigation, while the Java-agent documentation describes startup activation. Qualify these separately.
4. Production Shirudo specifies a prepared kernel ABI and TPM; a standard eBPF-capable node is not automatically compatible.
5. PHP follow-up advisories require separate evaluation of installed and actually loaded code.
6. Integration reports establish experience with integration or monitoring, not universal synchronous prevention.
7. No broad compatibility claim is made for EKS, GKE, AKS, Yandex Cloud, VK Cloud, Talos, or Bottlerocket.
8. Commercial API and licensing coverage is incomplete. Integrations remain proposed.

## Not measured

Runtime overhead, mitigation effectiveness, route coverage completeness, false positives, and SLOs were not measured. Repository popularity and commit activity are not acceptance evidence.
