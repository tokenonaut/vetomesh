# One-hour local spool and collector recovery

On 2026-12-06 a local WSL2 Linux process offered 500 synthetic native records per second to a 4 GiB node WAL for one hour. No collector ran during the append or the subsequent replay. The source process reopened the WAL and compared each original envelope digest in sequence order. A separate sender then delivered the retained data to a new compact collector over loopback mTLS. After both processes stopped, a third process reopened the destination and compared every committed event with the source.

| Measurement | Result |
|---|---:|
| Accepted, replayed and confirmed at destination | 1,800,000 each |
| Elapsed append time | 3,600.013 s |
| Largest batch completion delay against schedule | 2.746 s |
| WAL allocation, including metadata and reserve | 2,019,233,792 bytes |
| Native bytes, mean and p99 | 1,908,688,896 total, 1,060.38 mean, 1,061 p99 |
| WAL segments | 121 |
| Sequence gaps and pressure rejections | 0 each |
| Drain time to receipt for the last accepted ID | 282.983 s |
| Destination allocation after shutdown | 3,389,497,344 bytes |

The source used revision `44e3782402c1c17c0cc8f6afbdefc170717997c4` with groups of 50. The sending and receiving CLIs used `2aeed922b23057bed0899b8060a4a2d010998455`. The source, reopened spool and stopped destination had the same ordered SHA-256 digest of envelope digests, `0d06c3a248d47a6695defee50ae699a4d6fffc89140ad9ab5a1d0e4ede79d6d1`. The host kernel was `6.6.87.2-microsoft-standard-WSL2`. The filesystem was local to Linux. Both endpoints used short-lived test identities.

The original source report has SHA-256 `621c54b463da6e489cd91e07c145f71aab35f101e0824aeec8221b215194196b`. The ordered sender checkpoint log has SHA-256 `a82790f956847c8b6d1c5839b30404217c9fedc4fdafcb085de42a9194de0a1f`. The [portable reproduction](../../tests/qualification/offline-spool/README.md) serializes the SDK fixture and independently verifies each reopened proof. A 1,500-record smoke run from the portable implementation produced the same ordered digest as the original 1,500-record procedure.

Two exploratory 10-record group runs retained and replayed all 1,800,000 records, but append took 4,703 and 4,646 seconds during concurrent disk work. Both missed the offered pace. The 50-record result includes observed scheduling and storage delays and does not establish a per-second minimum on other hosts.

This measurement covers the userspace outage and recovery path with generated records. Sensor capture, kernel hot-path behavior, power loss, leases, paired workload overhead, the production hardware profile and seven-day availability require separate evidence.
