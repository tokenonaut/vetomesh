# T12 starter profile metadata

This record covers the five initial categories in [SPEC §15](../spec/SPEC.md#15-mvp-and-delivery-sequence).
It addresses the reference and build metadata gap in #78 (archived).
The [offline fixture](../../tests/qualification/testdata/starter-profiles.json)
keeps release facts separate from the candidate VetoMesh effect.
The [case catalog](../spec/COVERAGE.md) provides context for selected
advisories.

## Profile boundaries

| Starter category | Candidate effect | Inert qualification evidence still required |
|---|---|---|
| Scoped administration access | `DENY_OPERATION` | Observe the authorized and unauthorized results for one enrolled management operation. Confirm the selected build, principal and independent recovery boundary. |
| Unnecessary child-process behavior (containment in CVE context) | `CONTAIN` | Assess the declared containment scope with a benign synthetic worker and a permitted control. Record the running build, SAPI, legitimate child-process behavior and worker lifecycle. PHP remediation stays a separate lifecycle outcome. |
| A selected protected file object | `DENY_OPERATION` | Measure state on a synthetic selected file and an allowed control. Resolve stable object identity, concurrent change, existing descriptors and the complete declared route on the pinned build. |
| Detection-only signals | `OBSERVE` | Establish the enrolled marker lineage, excluded workload behavior, loss and replay. Record the source fact and final receipt separately. |
| Affected-component inventory plus lifecycle | No runtime effect requested | Assess synthetic artifact provenance, unknown loaded state, and replacement completion separately. Record the running artifact and any applicable vendor backport. |

## Upstream release references

These are historical version boundaries for the specific cited advisory or
release. Applicability to a deployed build also requires that build's
provenance and the advisory's conditions. An upstream fixed version can
still have separate advisories. Sources were checked on 2026-12-06.

| Reference | Versions covered by the source | Upstream source |
|---|---|---|
| Tetragon CASE-18, CVE-2026-65960 | The advisory lists releases below v1.7.0 and identifies v1.7.0 as patched. Its conditions concern the exposed management surface. | [Tetragon advisory](https://github.com/cilium/tetragon/security/advisories/GHSA-6qqg-3qf7-p3v5) |
| PHP CASE-15 and CASE-16, CVE-2026-109618 and CVE-2026-109619 | Each advisory lists PHP 8.2.x before 8.2.35, 8.3.x before 8.3.36, 8.4.x before 8.4.27, and 8.5.x before 8.5.12. The listed patched releases are 8.2.35, 8.3.36, 8.4.27, and 8.5.12. Each range is scoped to its named branch and advisory. | [PHP CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w), [PHP CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp) |
| PHP follow-up, CVE-2026-129182 | The separate advisory covers 8.5.0 up to and excluding 8.5.13 and lists 8.5.13 as patched. It has a separate identifier and release boundary. | [PHP follow-up advisory](https://github.com/php/php-src/security/advisories/GHSA-2fjv-p558-g82m) |
| runc CASE-04, CVE-2019-5736 | The CVE record describes upstream runc through 1.0-rc6. Upstream v1.0.0-rc7 includes the mitigation for the stated scope. Use distribution evidence for package backports and the running build. | [CVE record](https://www.cve.org/CVERecord?id=CVE-2019-5736), [runc v1.0.0-rc7](https://github.com/opencontainers/runc/releases/tag/v1.0.0-rc7) |
| Tetragon detection reference | v1.8.0 is a published release and the sensor reference for the historical vm34 observation below. This row concerns an observation profile. | [Tetragon v1.8.0 release](https://github.com/cilium/tetragon/releases/tag/v1.8.0) |
| XZ Utils CASE-14, CVE-2024-3094 | The project identifies the 5.6.0 and 5.6.1 release tarballs. Its 5.6.2 release records removal for this advisory. Package provenance and the loaded library determine target applicability. | [XZ Utils project](https://tukaani.org/xz/), [XZ Utils 5.6.2 release](https://github.com/tukaani-project/xz/releases/tag/v5.6.2) |

## Build reference and open gates

The [vm34 observation evidence](one-node-observation.md) records one
`process_exec` on Linux amd64 with kernel `6.8.0-147-generic`,
K3s `v1.37.3+k3s1`, containerd `v2.3.7-k3s1`, and Tetragon v1.8.0.
The fixture references that record's observed Tetragon platform image
digest. Its original capture scope remains one enrolled execution.

The metadata remains `DESIGN_ONLY`. Local validation is `UNTESTED`.
Target applicability and compatibility are `UNKNOWN`. G0–G3 for these
starter profiles remain `NOT_RUN`. The existing repository-wide contract
checks and isolated historical observation retain their own scopes.
The second independent qualified platform, complete kernel and backend
tuples, applicable P0 runs, signed release evidence bundle and verified
trust path remain open. See [validation and gate definitions](../spec/VALIDATION.md#8-release-gates).

Run the local metadata consistency check:

```bash
go test ./tests/qualification -run TestStarterProfilesKeepCandidateEffectsAndQualificationSeparate -count=1
```

The test checks the five SPEC categories, candidate effect and catalog
links, each source-backed release interval, the historical build reference
and the closed qualification states.
