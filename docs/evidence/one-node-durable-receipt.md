# One-node durable receipt

Issue #38 (archived) exercises an actual Tetragon event from the independently enrolled [vm34 observation profile](one-node-observation.md). The last stage is the named VetoMesh collector file store. This page records one run on December 6, 2026.

## Environment and boundary

- VetoMesh revision `f6d8dd579ace318474f935c41f9b5632f7638256` built for Linux amd64 with Go 1.27.4. The producer uses the existing node-source and node-spool commands. The receiver uses the existing collector command.
- One disposable QEMU/KVM guest ran Ubuntu 24.04.5, kernel `6.8.0-147-generic`, K3s `v1.37.3+k3s1` and containerd `v2.3.7-k3s1`. The two inert Pod instances had distinct Kubernetes UIDs and running CRI container IDs. No custom tracing policies were loaded.
- Tetragon v1.8.0 ran from the measured Linux amd64 image `sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f`. Its default process lifecycle sensor exported the inert marker to a root-owned `0600` file. The lab hardened the root-owned `/var/log` parent from `0775` to `0755`.
- The receiving store was `vm34-issue38-files` on local guest storage. Independent client and server CAs authenticated loopback mTLS. The collector granted the producer leaf one enrolled stream. `FINAL_DESTINATION_COMMIT` acknowledges the file store's record and directory synchronization. This run exercised collector process loss and restart. Disk and VM loss durability were outside scope.

Tetragon v1.8.0 copies root-level `node_labels` outside its event field mask. The source correctly rejects extra fields. For this isolated run the lab cleared the sole Node's labels while the Tetragon process took its startup snapshot. It then restored and verified all eight original labels on the same Node. The original Pod and CRI identities stayed unchanged. A new export after restoration contained only the approved response and process fields. Ordinary labeled-node deployments need upstream export support or a separately qualified source profile. [Startup snapshot](https://github.com/cilium/tetragon/blob/v1.8.0/cmd/tetragon/main_k8s.go#L70-L75) and [field filter](https://github.com/cilium/tetragon/blob/v1.8.0/pkg/fieldfilters/fields.go#L215-L235).

## Trial

The lab used these product entry points in separate phases with a dedicated spool, source cursor and initially empty receiving store. See the [source setup](../../cmd/vetomesh-node-source/README.md) and [collector command](../../internal/collector/README.md).

```sh
vetomesh-node-spool init --dir "$spool" --config "$spool_config"
vetomesh-collector -init -format files -id vm34-issue38-files -dir "$store"
vetomesh-node-source init --config "$source"
vetomesh-node-source run --config "$source"
VM34_SPOOL_CAPTURE=1 python3 capture-marker.py "$enrollment"
vetomesh-node-source status --config "$source"
vetomesh-collector -format files -id vm34-issue38-files -dir "$store" \
  -listen 127.0.0.1:41438 -cert "$server_cert" -key "$server_key" \
  -client-ca "$client_ca" -enrollments "$enrollments"
vetomesh-node-source drain --config "$source"
```

The first reader stopped after crossing the unenrolled marker. The lab then ran the [vm34 capture helper](../../tests/qualification/testdata/one-node-observe34/README.md) from the private run directory, before restarting the positive reader. It compared independent Kubernetes and CRI observations around a successful `/bin/echo`, recorded the original export range and verified its SHA-256 without the line separator. Status and drain ran while the foreground reader was stopped. The lab started and stopped the separate loopback TLS receiver against the same file store for each collector control.

| Control | Observed result |
|---|---|
| Actual record from an unenrolled workload | The cursor crossed its export range. The WAL stayed empty. |
| Collector stopped | The authorized marker reached WAL position 1 at `LOCAL_WAL_FSYNC`. The loopback connect probe reported `ECONNREFUSED` and drain exited unsuccessfully. Acknowledgment remained 0. |
| Source process restart | The same WAL position survived. The cursor crossed another unenrolled marker without a new WAL record. |
| Collector file-commit failure | An exclusive pending-file collision returned HTTP 503. The store contained no committed event and acknowledgment stayed 0. |
| Collector recovery | Startup discarded the failed stage. The delayed drain reached acknowledgment 1 and left one event in the named store. |
| Same bytes after another receiver restart | The response reproduced the prior receipt, including its commit time. The stopped-store read before and after the retry returned one identical record. |
| Same event identity with changed bytes | HTTP 409. The test WAL gained no acknowledgment or receipt. |
| Enrolled client certificate with a different claimed tenant or node | Both requests returned HTTP 403. Neither test WAL gained an acknowledgment or receipt. |
| Source temporarily cannot see its export | A private mount namespace masked only the reader's view. `MissingExports` advanced from 0 to 1 and stayed at 1 across source restart. The reader resumed at offset 11777 on the same file with its missing flag cleared. The WAL stayed at tail 1 and acknowledgment 1. |

Two preliminary attempts are excluded. The initial trusted-path check rejected the guest's group-writable parent before enrollment. An initial live marker reached the WAL, but the harness expected a raw socket diagnostic. The product reports a stable transport error, which the final run checked together with the independent socket probe.

## Independent verification

Independent QA read the original export range, parsed the private WAL and checkpoint, and inspected the stopped collector's only committed record. A separate verifier reopened the product store, checked exact replay, and exercised the live mTLS refusals. The verifiers agreed on these values.

| Field | Verified value |
|---|---|
| Original export range, including the LF | `10658,11036)` |
| Native SHA-256, excluding the LF | `51f865b685a9e18f807c3acc0ca26ab51d4581030819a8032260fce50ec54c59` |
| Envelope digest | `bc80ebf7c409103518b58980e91782fcd5ab12cc45122153d630b44fc4f1a1de` |
| Event ID | `514fc8a6-ed07-8e64-92fa-14656864b0eb` |
| Source `MATCHED` time | `2026-12-06T11:51:24.303985359Z` |
| Collector `RECEIVED_DURABLY` time | `2026-12-06T11:51:26.121273601Z` |
| Store and commit identity | `vm34-issue38-files`, `event-514fc8a6-ed07-8e64-92fa-14656864b0eb` |
| Retained WAL | One record at position 1, acknowledgment 1, zero retired |

Implementation **PASS** for the [node WAL (archived PR #28), enrolled source (archived PR #98) and collector boundary (archived PR #44). Integration **PASS** for this one enrolled, OBSERVE-only run. The two independent verifier commands exited 0 on this run. Raw records and credentials were kept inside the guest.

G3 qualification **NOT_RUN**. The initial delivery run recorded no reader gaps before the separate missing-export injection. The sample says nothing about drops before Tetragon's export offset. Buffer and WAL pressure, full downstream and storage-window cases, and qualification of a normal labeled-node deployment remain tracked in #78 (archived). This run measured an observation and its durable receipt.
