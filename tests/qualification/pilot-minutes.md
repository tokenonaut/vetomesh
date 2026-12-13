# Reconcile a fixed pilot cohort

For T13, prepare the roster independently before the pilot. Record the qualification profile digest, exact enforcement effect, UTC start aligned to a minute, planned duration in minutes, and a distinct digest for each enrolled member identity. Each identity binds the cluster, workload incarnation, node boot, approved generation and recovery epoch. Freeze the original bytes. A new approved scope starts another segment. Keep unavailable or replaced members in the original denominator.

The roster JSON contains `profileDigest`, `effect`, `startUnixSeconds`, `minutes` and `members`. Digests use `sha256:` and 64 lowercase hex characters. The supported interval is seven to 366 consecutive days. Supply the actual end of the observation in UTC Unix seconds.

```sh
python3 scripts/measure_pilot_minutes.py roster.json intervals.ndjson --observed-until "$pilot_end_unix_seconds"
```

Each NDJSON row contains the exact `rosterDigest`, enrolled `member`, integer offsets `fromMinute` inclusive and `untilMinute` exclusive, `state` and original `reportDigest`. The origin must establish the same exact effect and identity throughout each whole minute marked `CURRENT`. Retain its underlying reports and authenticate them independently. A point sample, receipt, declared lease or successful policy write cannot establish an interval. Classify a partially evidenced minute as `UNKNOWN`. Use `FAILED` for a measured failure. Missing minutes remain visible even when the member never reported. Exact duplicate rows count once. Conflicting or overlapping rows require reconciliation by the original evidence producer.

The output reports each count, the source digests and the exact 99.9% comparison. Exit codes 0 and 1 report whether the input counts meet the threshold. Exit code 2 reports invalid inputs. The calculation does not authenticate the evidence origin or issue a G5 result. Keep the report with the independently signed [qualification evidence](../../docs/development/qualification-evidence.md).
