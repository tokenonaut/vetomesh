# Local Linux host facts

Run `./build/vetomesh host-facts` as an ordinary user. The command accepts no arguments and writes one JSON report with scope `LOCAL_HOST_FACTS`. It reads the UTS and mount namespaces visible to the process. In WSL this describes the Linux guest. In a container the mounts may be masked or remapped.

| Output | Source and bounds |
|---|---|
| `architecture`, `kernelRelease` | Linux `uname(2)` machine and release, up to 64 printable ASCII bytes each. |
| `bootID` | `/proc/sys/kernel/random/boot_id` on procfs. Read at both ends of the acquisition. Each read accepts a canonical lowercase UUID and an optional final newline. |
| `btfDigest` | SHA-256 of the bytes of `/sys/kernel/btf/vmlinux` on sysfs. The reader streams up to 64 MiB and reads one extra byte to detect overflow. It supports the 24-byte and 32-byte v1 headers in either byte order. It checks the bounds and positions of the type, string and optional layout sections and the required NUL bytes at both ends of the string table. Type contents and hook availability require independent checks. |
| `activeLSMs` | Ordered names from `/sys/kernel/security/lsm` on securityfs. The limit is 4 KiB, 64 unique names, and 63 bytes per name. |
| `startedAt`, `finishedAt` | Local UTC readings before the first boot read and after the last. They describe the acquisition interval. |

For base kernel BTF, the type section starts on a four-byte boundary, spans whole words, and has room for a 12-byte type record. The string table can occupy up to 16 MiB. It ends at EOF in the 24-byte header format. The extended format permits a different section order. Each nonempty layout section starts on a four-byte boundary and consists of four-byte records. The reader ignores its offset when its length is zero. [Linux BTF reader](https://github.com/torvalds/linux/blob/master/kernel/bpf/btf.c), [BTF header](https://github.com/torvalds/linux/blob/master/include/uapi/linux/btf.h).

The kernel documents the BTF wire format and the active LSM list. [BTF format](https://docs.kernel.org/bpf/btf.html), [LSM guide](https://docs.kernel.org/admin-guide/LSM/index.html).

Each fact is `OBSERVED` with a value or `UNKNOWN` with a reason. Missing interfaces yield `UNAVAILABLE` and permission errors yield `DENIED`. Unrecognized BTF versions, flags or header layouts yield `UNSUPPORTED_FORMAT`. Other reasons include `MALFORMED`, `TOO_LARGE`, `UNEXPECTED_FILESYSTEM`, and `READ_ERROR`. An inaccessible LSM file leaves the chain unknown.

| Exit | Result |
|---|---|
| 0 | `COMPLETE` if all fields were measured or `PARTIAL` if a stable boot was observed and an individual measurement failed. |
| 1 | `REJECTED`. A missing or invalid boot read gives `BOOT_UNVERIFIED`, different boot IDs give `BOOT_CHANGED`, and a reversed UTC interval gives `CLOCK_CHANGED`. All measured values are withheld. Other operating systems report `PLATFORM_UNAVAILABLE`. |
| 2 | Invalid arguments or output failure. |

The report contains the local boot ID. Redact it before sharing results. A matching pair of boot IDs binds the readings to the visible interface during that interval. Namespaces, mounts and credentials are under local administrative control. These unsigned readings provide no enrolled peer identity, Kubernetes node or workload association, or evidence of helper support, enforcement, or runtime qualification.
