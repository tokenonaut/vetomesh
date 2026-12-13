# Case coverage and protection boundaries

**Status:** design catalog only. None of the proposed mitigations has local validation or establishes protection. See [coverage.json](coverage.json) for the machine-readable catalog and [sources](SOURCES.md) for provenance.

## Matrix

| Case | CVE | Candidate mechanism | Candidate effects | Restart | Sources |
|---|---|---|---|---|---|
| Dirty Pipe | CVE-2022-0847 | Pipe and page-cache prerequisite control | OBSERVE, DENY_PREREQUISITE, REPLACE_CODE | VARIANT_DEPENDENT | C01, S01, S02 |
| Dirty COW | CVE-2016-5195 | Copy-on-write prerequisite control | OBSERVE, DENY_PREREQUISITE, REPLACE_CODE | VARIANT_DEPENDENT | C02, S12 |
| Log4Shell | CVE-2021-44228 | Application guard with independent containment | OBSERVE, DENY_PREREQUISITE, CONTAIN, REPLACE_CODE | VARIANT_DEPENDENT | C03, S06 |
| runC overwrite | CVE-2019-5736 | Host runtime object protection | OBSERVE, DENY_OPERATION, CONTAIN | VARIANT_DEPENDENT | C04, S12 |
| runC leaked descriptors | CVE-2024-21626 | Runtime and host-object access controls | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | C04 |
| Leaky Vessels: cache mount race | CVE-2024-23651 | Limit untrusted shared builds | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | C05 |
| Leaky Vessels: host file removal | CVE-2024-23652 | Protect selected builder host objects | OBSERVE, DENY_OPERATION, DENY_PREREQUISITE | VARIANT_DEPENDENT | C05, S12 |
| Leaky Vessels: privilege entitlement | CVE-2024-23653 | Restrict privileged build functionality | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | C05 |
| nf_tables family | Not assigned | Reduce unnecessary netfilter exposure | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | S02, S12 |
| io_uring family | Not assigned | Qualify asynchronous I/O controls by profile | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | S10, S02 |
| OverlayFS | CVE-2023-0386 | Qualify filesystem and namespace controls | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | C06, S12 |
| Copy Fail | CVE-2026-31431 | Qualify workload cryptographic access restrictions | OBSERVE, DENY_PREREQUISITE, REPLACE_CODE | VARIANT_DEPENDENT | C09, S01, S02 |
| Looney Tunables | CVE-2023-4911 | Protect the selected privileged program boundary | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | C07, S02 |
| XZ backdoor | CVE-2024-3094 | Identify and retire affected artifacts | OBSERVE, DENY_PREREQUISITE, CONTAIN, REPLACE_CODE | VARIANT_DEPENDENT | C08 |
| PHP2Shell: OOM corruption | CVE-2026-109618 | Separate worker containment from an application fix | OBSERVE, CONTAIN, REPLACE_CODE | VARIANT_DEPENDENT | C10, C12, S11 |
| PHP2Shell: stale state | CVE-2026-109619 | Assess worker-state mitigations by application profile | OBSERVE, DENY_PREREQUISITE, CONTAIN, REPLACE_CODE | VARIANT_DEPENDENT | C11, S11, C12 |
| Java4Shell / Shirudo demo | Not assigned | Evaluate the experimental Java application guard independently | OBSERVE, DENY_PREREQUISITE, REPLACE_CODE | VARIANT_DEPENDENT | C13, S04, S05, S06 |
| Tetragon management API | CVE-2026-65960 | Restrict the Tetragon management interface | DENY_OPERATION, DENY_PREREQUISITE | VARIANT_DEPENDENT | S14, S17 |
| Arbitrary kernel memory corruption | Not assigned | Require an independently validated boundary for a specific kernel defect | OBSERVE, DENY_PREREQUISITE, CONTAIN, REPLACE_CODE | VARIANT_DEPENDENT | S01, S02, S12 |
| Races and logical errors without a unique syscall | Not assigned | Require a stable kernel or application invariant | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | S02 |
| Side channels | Not assigned | Qualify isolation against a specific side-channel model | OBSERVE, DENY_PREREQUISITE, CONTAIN | VARIANT_DEPENDENT | R0 |
| Kernel compromise and eBPF rootkits | Not assigned | Use external incident response for a compromised node | OBSERVE, CONTAIN | VARIANT_DEPENDENT | R0, S04, S05 |

## Validation contracts

### CASE-01. Dirty Pipe

**Boundary:** A validated denial boundary must precede the protected page-cache change.

**Preconditions:** Confirm the affected build, prerequisite coverage, and a suitable enforcement boundary.

**Residual risks:** A write restriction alone does not establish protection; open handles and alternate runtime paths require qualification.

**Required validation:** Verify protected state and ordinary zero-copy workloads using synthetic fixtures.

**Restart assessment:** On compatible prepared nodes a runtime guard may be restart-free; replacing kernel code has a separate lifecycle.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C01, S01, S02]

### CASE-02. Dirty COW

**Boundary:** A validated denial boundary must precede protected memory or file changes.

**Preconditions:** Verify the exact kernel build and applicability of the proposed control.

**Residual risks:** A single path rule does not repair the race; inherited handles and compatibility surfaces remain in scope.

**Required validation:** Verify unchanged protected state and allowed debugger and diagnostic workloads.

**Restart assessment:** Compatible runtime restrictions may be restart-free; permanent kernel repair must be qualified separately.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C02, S12]

### CASE-03. Log4Shell

**Boundary:** A prevention claim requires a validated application-side check before the hazardous lookup.

**Preconditions:** Identify the builds and configuration actually loaded by the application.

**Residual risks:** Process and network containment do not establish prevention inside the application; WAF coverage is not comprehensive proof.

**Required validation:** Verify legitimate application behavior and distinguish existing processes from new instances.

**Restart assessment:** Containment may be restart-free; a library replacement or startup agent can require workload recreation.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C03, S06]

### CASE-04. runC overwrite

**Boundary:** Denial must precede modification of the identified host runtime object.

**Preconditions:** Verify host object identity, runtime process identity, and lifecycle.

**Residual risks:** A pathname alone does not guarantee identity, and this policy does not cover unrelated escapes.

**Required validation:** Use synthetic objects and verify ordinary container start and administration.

**Restart assessment:** A scoped object policy may be restart-free; verify lifecycle when replacing the container runtime.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C04, S12]

### CASE-05. runC leaked descriptors

**Boundary:** Verify denial for the individually scoped runtime operation before protected access occurs.

**Preconditions:** Assess each vendor advisory variant independently.

**Residual risks:** There is no universal configuration workaround; existing runtime state and ongoing sessions require independent qualification.

**Required validation:** Check each variant with non-operational fixtures and verify ordinary runtime functionality.

**Restart assessment:** Some controls act at runtime; independently confirm replacement of affected runtime processes and handling of existing state.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C04]

### CASE-06. Leaky Vessels: cache mount race

**Boundary:** This design has not identified a proven runtime denial boundary.

**Preconditions:** Select a BuildKit profile and establish applicability from the vendor advisory.

**Residual risks:** A runtime policy for another component does not fix a BuildKit race.

**Required validation:** Verify protected state and legitimate concurrent builds with synthetic inputs.

**Restart assessment:** Admission restrictions and maintenance of existing build workers are separate lifecycle decisions.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C05]

### CASE-07. Leaky Vessels: host file removal

**Boundary:** Denial must precede deletion of the protected object.

**Preconditions:** Verify reliable host-object identity at the proposed control point.

**Residual risks:** Broad denials can disrupt normal builder cleanup; namespace names are not host identities.

**Required validation:** Verify synthetic protected objects and preserve ordinary mount and builder cleanup.

**Restart assessment:** A compatible scoped runtime guard may be restart-free; a repaired builder requires independent loaded-build confirmation.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C05, S12]

### CASE-08. Leaky Vessels: privilege entitlement

**Boundary:** Denial must precede the specific privileged operation under qualification.

**Preconditions:** Verify the relevant BuildKit authorization decision.

**Residual risks:** Observing a capability or operation does not prove prevention of an entitlement flaw.

**Required validation:** Exercise allowed entitlements and verify authorization with inert privileged-operation substitutes.

**Restart assessment:** Qualify policy changes separately from replacement of affected build services.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C05]

### CASE-09. nf_tables family

**Boundary:** No family-wide denial boundary is established.

**Preconditions:** Select and assess one specific CVE before any coverage claim.

**Residual risks:** Prerequisites differ across the family; one capability or namespace policy is not proof.

**Required validation:** Verify necessary networking and management behavior in the supported profile.

**Restart assessment:** Restart requirements depend on the exact CVE, component, and supported control.

**Evidence:** UNKNOWN for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [S02, S12]

### CASE-10. io_uring family

**Boundary:** No family-wide denial boundary is established.

**Preconditions:** Select a specific CVE and account for both new and pre-existing asynchronous state.

**Residual risks:** Disabling new resources does not establish treatment of existing resources; a synchronous rule does not prove asynchronous coverage.

**Required validation:** Verify normal asynchronous I/O, existing resource state, and attribution with benign fixtures.

**Restart assessment:** Controls over existing and new resources can have different lifecycles; require explicit qualification.

**Evidence:** DOCUMENTED_MECHANISM for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [S10, S02]

### CASE-11. OverlayFS

**Boundary:** Denial must precede the selected prerequisite where a supported boundary exists.

**Preconditions:** Identify the affected vendor build and existing filesystem and namespace state.

**Residual risks:** New-operation controls do not remediate existing state, and disabling functionality can break container storage.

**Required validation:** Validate safe filesystem fixtures and ordinary storage operations.

**Restart assessment:** The proposed control and remediation of existing filesystem state have separate lifecycles.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C06, S12]

### CASE-12. Copy Fail

**Boundary:** Denial must precede the affected operation in the selected profile.

**Preconditions:** Identify the build and actual workload requirements; account for already held resources.

**Residual risks:** Restricting new resources does not establish control over existing resources; hook support varies.

**Required validation:** Verify protected state and legitimate cryptographic behavior using inert fixtures.

**Restart assessment:** A compatible runtime restriction can be restart-free; permanent kernel remediation is a separate lifecycle.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C09, S01, S02]

### CASE-13. Looney Tunables

**Boundary:** Denial must precede affected loader processing.

**Preconditions:** Identify actual loader builds and authorized privileged programs.

**Residual risks:** Incomplete or unstable input is insufficient for semantic filtering; broad denial can break administration.

**Required validation:** Verify safe boundary behavior and permitted privileged execution.

**Restart assessment:** Qualify runtime policy and replacement of the actual loader separately.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C07, S02]

### CASE-14. XZ backdoor

**Boundary:** Denial applies to the validated introduction of a specific affected artifact.

**Preconditions:** Use artifact provenance or immutable build identity.

**Residual risks:** Blocking new use is not evidence that existing affected processes have been replaced.

**Required validation:** Verify installed versus loaded builds and retirement of affected instances.

**Restart assessment:** Confirm retirement of loaded affected artifacts; replacing files alone is insufficient.

**Evidence:** DESIGN_ONLY for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C08]

### CASE-15. PHP2Shell: OOM corruption

**Boundary:** Containment does not have a pre-corruption prevention claim.

**Preconditions:** Identify the PHP build, SAPI, extensions, and worker configuration.

**Residual risks:** Process termination and resource limits do not establish that the internal flaw is fixed.

**Required validation:** Verify ordinary worker operation and scoped file and network invariants with safe fixtures.

**Restart assessment:** Runtime containment may be restart-free; application changes require qualification of existing PHP workers.

**Evidence:** VENDOR_DEMO for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C10, C12, S11]

### CASE-16. PHP2Shell: stale state

**Boundary:** Only the individually validated application invariant is within scope.

**Preconditions:** Identify SAPI, worker lifecycle, loaded extensions, and relevant vendor advisories.

**Residual risks:** One setting is not proof of complete coverage; a later advisory may change applicability.

**Required validation:** Verify ordinary request handling and worker replacement; qualify different SAPI profiles separately.

**Restart assessment:** Configuration and worker reuse determine whether old worker instances must be retired.

**Evidence:** VENDOR_DEMO for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C11, S11, C12]

### CASE-17. Java4Shell / Shirudo demo

**Boundary:** Only a proven check in the exact application variant is within scope.

**Preconditions:** Verify the agent, transformed application component, and actual target process.

**Residual risks:** A demonstration does not establish general eBPF or Java protection; load-time and live treatment differ.

**Required validation:** Verify ordinary JVM lifecycle and rollback in the supported experimental environment.

**Restart assessment:** Load-time and live application changes are distinct and require independent lifecycle evidence.

**Evidence:** VENDOR_DEMO for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [C13, S04, S05, S06]

### CASE-18. Tetragon management API

**Boundary:** Denial must precede a newly attempted unauthorized administration connection.

**Preconditions:** Verify listener configuration and availability of the authorized management path.

**Residual risks:** New-connection restrictions do not prove existing sessions are handled.

**Required validation:** Verify authorized access, existing sessions, management health, and rollback.

**Restart assessment:** Qualify management-path changes, existing sessions, and any service restart separately.

**Evidence:** DOCUMENTED_MECHANISM for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [S14, S17]

### CLASS-01. Arbitrary kernel memory corruption

**Boundary:** No universal boundary is established.

**Preconditions:** Select one specific defect and a safe prior enforcement boundary.

**Residual risks:** The affected behavior may occur before a runtime control can observe it.

**Required validation:** Verify a synthetic pre-change invariant for the supported profile; otherwise return UNSUPPORTED.

**Restart assessment:** Restart depends on the independently verified mitigation of the specific defect.

**Evidence:** UNKNOWN for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [S01, S02, S12]

### CLASS-02. Races and logical errors without a unique syscall

**Boundary:** A boundary depends on a specific state transition.

**Preconditions:** The checked state must match the state the operation uses.

**Residual risks:** Concurrency, state aliases, and incomplete observation invalidate broad claims.

**Required validation:** Verify concurrent benign cases and explicit incomplete observations.

**Restart assessment:** Restart and lifecycle depend on the proven state transition and prevention boundary.

**Evidence:** UNKNOWN for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [S02]

### CLASS-03. Side channels

**Boundary:** No general eBPF denial boundary is established.

**Preconditions:** Define the channel, threat model, and measurable leakage criterion.

**Residual risks:** A structural rule may not observe the channel; hardware or firmware remediation can be necessary.

**Required validation:** Measure only the declared leakage criterion for the supported profile.

**Restart assessment:** Isolation, hardware, or firmware changes each have their own lifecycle.

**Evidence:** UNKNOWN for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [R0]

### CLASS-04. Kernel compromise and eBPF rootkits

**Boundary:** An ordinary in-node agent does not provide an independent guarantee against a compromised kernel.

**Preconditions:** External management and recovery authorities must remain trusted.

**Residual risks:** Local telemetry and state cannot establish restored trust; hardware-backed attestation has a separate threat model.

**Required validation:** Verify external isolation, heartbeat loss handling, and replacement with a trusted node.

**Restart assessment:** External recovery can require replacing the node and restoring services on a trusted instance.

**Evidence:** UNKNOWN for sources, DESIGN_ONLY for our proposal, UNTESTED locally. [R0, S04, S05]

## Interpretation

A candidate effect is not a verified outcome. Report the exact build, operation, scope, controls, and residual gaps. Never derive prevention from a detection or containment result. Use benign fixtures and independent verification; no operational exploit material is included.
