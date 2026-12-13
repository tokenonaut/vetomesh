# Sample Linux sensor resources

Use [sample_resources.py](../../scripts/sample_resources.py) on the sensor node during an independently operated T13 trial. It reads a fixed enrollment through procfs and the unified cgroup v2 mount at `/sys/fs/cgroup`. An idle-process control exercises the same command in the [tooling tests](../tooling/test_sample_resources.py).

## Enrollment and capture

An administrator selects the sensor processes, loaders, backend and local delivery components included in the run. Retain the original enrollment and profile in a directory controlled by the trial operator. Pin the SHA-256 of the enrollment independently before acquisition. The collector needs read access to each enrolled process's `exe`, `stat`, `status`, `smaps_rollup` and `cgroup`, plus each selected cgroup counter and BPF map's fdinfo. A denied or missing required read fails the capture.

The following enrollment shows the field layout. Replace each value with the independently identified run, boot, profile and kernel identities. Take the unified cgroup path from the `0::` entry in the enrolled process's cgroup file. Take `start_ticks` from field 22 in its process stat. Obtain the device and inode of its executable by following `/proc/PID/exe`, and of its cgroup by statting its directory. Set `measure_file_cache` to true for each cgroup whose file memory is required. Enroll disjoint cache subtrees. For a selected BPF map, supply the holding process's PID, its FD number and the independent kernel map ID. Each map ID can appear once.

```json
{
  "version": 1,
  "run_id": "trial-a",
  "boot_id": "6ef43e5d-b7f2-4cde-928a-d6a7e7c6de49",
  "profile_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "processes": [
    {"pid": 300, "start_ticks": 12001, "exe_device": 2049, "exe_inode": 98103, "cgroup": "/sensor.slice/node.service", "measure_io": true}
  ],
  "cgroups": [
    {"path": "/sensor.slice/node.service", "device": 29, "inode": 4101, "measure_file_cache": true}
  ],
  "bpf_maps": [{"pid": 300, "fd": 9, "map_id": 41}]
}
```

Set `measure_io` to `true` for each process whose I/O should count. The sampler then needs read access to that process's `/proc/PID/io`. Missing, duplicate, malformed or decreasing byte counters fail the capture. Omit the field or set it to `false` to skip this read. Existing version 1 enrollments and raw captures remain readable. Use the updated sampler for enrollments that include this field.

Start capture before the selected application sampling window and finish after it. Choose a sample count and cadence that bracket the window's actual duration. Capture holds the process and cgroup directory handles throughout. Each sweep checks identities and records the local `CLOCK_MONOTONIC` bounds around its reads. Acquisitions longer than one interval, overlapping sweeps, start-to-start gaps over twice the interval, and counter rollback fail the capture. Store output in a private directory on a filesystem that supports hard links. The command creates a new mode-0600 raw file after all samples succeed. Retain the raw SHA-256 from the printed summary independently.

```sh
python3 scripts/sample_resources.py capture cohort.json profile.json raw.json \
  --enrollment-sha256 "$COHORT_SHA256" --samples 370 --interval-ms 1000
```

To select samples from an assembled application window, use the same boot, run ID and profile. Run both instruments in the same Linux monotonic clock namespace. The original windows carry a boot ID and timestamps. The operator must establish the common clock namespace from the deployment. Supply the saved digest of the original raw file. Readback requires an acquisition on each side and at least two complete sweeps inside the selected window. It emits the original `profile_sha256` and `windows_sha256` with the actual inner sample bounds.

```sh
python3 scripts/sample_resources.py window cohort.json profile.json raw.json \
  --enrollment-sha256 "$COHORT_SHA256" --raw-sha256 "$RAW_SHA256" \
  --windows windows.json --window 1
```

## Interpretation

- **CPU.** The raw trace contains each process's cumulative user and system ticks and the host's `SC_CLK_TCK`. The report encloses the measured tick rate using the minimum and maximum possible elapsed time between the first and last counter reads. Integer millicores round outward. Zero elapsed ticks can occur during a short measurement with sub-tick CPU activity.
- **RSS.** `max_sampled_combined_rss_bytes` is the maximum sum of `smaps_rollup:Rss` across the fixed processes in one sweep. Reads within a sweep are sequential. Peaks between sweeps can be missed and shared pages can count in several processes. Keep the cadence, sweep bounds and raw readings with the measurement.
- **Page cache.** `max_sampled_cgroup_file_bytes` covers the selected cgroups and their descendants, including other processes in those subtrees. The underlying `memory.stat:file` includes tmpfs and shared memory. [Linux cgroup v2 memory accounting](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)
- **BPF maps.** `max_sampled_bpf_map_memlock_bytes` sums the kernel-reported `memlock` values of the enrolled, ID-matched map descriptors per sweep. Unenrolled maps, programs and other kernel memory are outside that measurement. An empty map list omits the field. An empty cache selection likewise omits the cache field. [Linux bpftool map reporting](https://github.com/torvalds/linux/blob/master/tools/bpf/bpftool/map.c)

### Process I/O

Each raw `process` entry starts with user ticks, system ticks and RSS in bytes, in enrollment order. For processes with `measure_io` enabled, the sampler appends cumulative `read_bytes`, `write_bytes` and `cancelled_write_bytes`, in that order. The report sums the changes for these processes separately as `combined_io_read_bytes_delta`, `combined_io_write_bytes_delta` and `combined_io_cancelled_write_bytes_delta`. With no I/O enrollment the report omits all three fields.

`capture` uses the first and last sweeps. `window` validates every sweep and uses only the first and last complete sweeps inside the workload window. Activity between the window edges and those readings falls outside the deltas.

[Linux process I/O accounting](https://man7.org/linux/man-pages/man5/proc_pid_io.5.html) can include reaped children. A process can cancel writes charged to another process. Keep cancellations separate even when they exceed writes. These counts cannot establish physical device totals or durable delivery.

## Evidence

Retain the sample report alongside the trial evidence. G5's existing resource assertion requires independent review of cohort completeness, steady state and peak coverage. This sampler produces no qualification decision. Digests bind the operator's original inputs and files. Host identity, executable build provenance, launch authorization and the operator's integrity controls belong to the trial enrollment.
