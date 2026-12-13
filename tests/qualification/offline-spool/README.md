# Offline spool measurement

Run on a local Linux filesystem with Go, Python 3 and OpenSSL. From the repository root, allocate an empty private directory with at least 8 GiB available. Keep other writers off the test volume for a comparable rate. The default profile offers 500 synthetic native records per second for 60 minutes in groups of 50. The node spool has a 4 GiB limit and the collector starts only after the writer restarts and verifies the complete WAL. The separate compact destination has its own 8 GiB limit.

```sh
profile_dir=$(mktemp -d)
bash tests/qualification/offline-spool/run.sh "$profile_dir" 1h 36494
```

For a smoke test, use a fresh directory and replace `1h` with `3s`. Select an unused loopback port. The test creates a private short-lived CA and both endpoint keys inside the directory. Retain the source and drain JSON results and verified digest. Keep the keys private.

`result.json` reports the number of committed source records, native bytes, p99 size, maximum commit lateness, elapsed append time, WAL occupancy and the ordered SHA-256 digest of the envelope digests. Source identities derive from the fixed synthetic stream and monotonic sequence. The reopened WAL must reproduce every source sequence and digest. Compare elapsed time and lateness to the requested rate. Counts alone cannot establish sustained throughput.

`drain.json` reports elapsed drain time and verified receipts. After both processes stop, the verifier reopens the sender and replays every retained record against the source digest. It requires the acknowledged position and tail to equal the source count, with no gaps or pressure rejections. Pressure counters reset on restart, so the verifier also checks the original writer's counters. It reopens the destination, checks every identity, digest and durable proof, and compares the sender's saved last receipt with the original commit.

A successful run saves `verified.json` with `Verified`, `OrderedDigest`, `AfterDrain` spool statistics and `LastReceipt`. Verification time is separate from drain time. To repeat the check in the retained private directory, run `./offline -dir sink -verify-source result.json -verify-spool spool`. Omit `-verify-spool` for the destination-only check. Keep both stores stopped and unpruned for combined verification. `du` reports allocated blocks separately for the destination and spool.

The fixture exercises process restart with a Linux WAL, authenticated transport and a single local destination. Power loss, replication, the sensor, leases, Kubernetes workload, production storage and the seven-day pilot have separate acceptance criteria. See [VALIDATION](../../../docs/spec/VALIDATION.md).
