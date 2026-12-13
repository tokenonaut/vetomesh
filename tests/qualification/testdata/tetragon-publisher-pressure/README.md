# Tetragon publisher pressure

This optional P0-18 fixture builds the stock Tetragon v1.8.0 process
publisher and two JSON file exporters. The only added source is a Go test
in the upstream exporter package. The revision is
`a5a667837d4b1ecd9018797994bb4e39b98702e1`. Its source archive SHA-256 is
`d42bfe12d0aae543f186321acd72af45d7c9894d2a4101875d2b5effd19688c2`.
[Upstream release](https://github.com/cilium/tetragon/releases/tag/v1.8.0)

## Reproduce

Use Linux amd64, Go 1.27.4, a C compiler for the race build, and
`strace` with syscall injection (6.8 was used). Run as an ordinary
user from the VetoMesh repository root with the pinned Go on `PATH`.
Use an existing copy of the exact archive or download it once.

```bash
(
    set -e
    archive=$(mktemp)
    trap 'rm -f -- "$archive"' EXIT
    curl -fL 'https://codeload.github.com/cilium/tetragon/tar.gz/a5a667837d4b1ecd9018797994bb4e39b98702e1' -o "$archive"
    bash tests/qualification/testdata/tetragon-publisher-pressure/run.sh "$archive"
)
```

For the repository-installed toolchain, add `build/tools/go/bin` to
the front of `PATH` using its absolute path.

The script verifies the archive before extraction, builds with its
vendored modules in a disposable directory, and prints a private
evidence directory. The retained files give the attempted input IDs in
order, both original JSONL files, counter samples, the syscall log, and
SHA-256 digests in `run.log`. The process starts with a synthetic node
name and consumes only generated userspace records. The test binary runs
under a guard that returns EPERM for BPF, perf, mount and connection
syscalls. The original run observed one denied BPF map feature probe at
package initialization and no other monitored calls.
[Vendored feature probe](https://github.com/cilium/tetragon/blob/a5a667837d4b1ecd9018797994bb4e39b98702e1/vendor/github.com/cilium/ebpf/rlimit/rlimit_linux.go#L23-L69)

The archive and fixture are outside normal package builds. The wrapper
uses the local archive and disables Go dependency downloads.

## Measured result

The fixture blocks the slow exporter's first file write and waits for
the fast exporter after every publication. It first fills the slow
queue to its exact limit, sends the excess, releases the writer, and
sends a sentinel once the accepted prefix has reached the slow file.
Both writers use the stock JSON encoder and file logger. Counts include
the first write and the sentinel. The fixture records a separate
post-detach probe.

| Listener capacity | Input and fast file | Slow file | Process overflow counter delta |
|---|---:|---:|---:|
| Default 10,000 | 10,039 | 10,002 | 37 |
| Configured 8 | 27 | 10 | 17 |

The fast files matched the complete input order. The slow files contained
the first record and exact queued prefix, then the sentinel. The slow
files omitted IDs 10,001 through 10,037 and 9 through 25, respectively.
The overflow counter stayed flat through the queue limit and after
release. Both listeners detached after drain.

`tetragon_notify_overflowed_events_total` is an unlabeled, process-wide
count of failed listener enqueues. The recorded input and individual
files identify the missed deliveries in this fixture. The observation
ends at userspace file writes. Kernel capture, workload-level attribution,
filesystem durability and the full G3 gate require separate evidence.
