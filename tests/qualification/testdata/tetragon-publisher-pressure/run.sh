#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
    printf 'Usage: bash %s TETRAGON_SOURCE_ARCHIVE.tar.gz\n' "$0" >&2
    exit 2
fi

export GOENV=off GOFLAGS= GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=1 GOMAXPROCS=4
unset GOCACHEPROG GOEXPERIMENT
if [[ "$(uname -sm)" != 'Linux x86_64' || "$(go env GOVERSION)" != go1.27.4 ]]; then
    printf 'The fixture requires Linux amd64 and Go 1.27.4.\n' >&2
    exit 2
fi
command -v strace >/dev/null

here=$(cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

revision=a5a667837d4b1ecd9018797994bb4e39b98702e1
digest=d42bfe12d0aae543f186321acd72af45d7c9894d2a4101875d2b5effd19688c2
cp -- "$1" "$scratch/source.tar.gz"
actual=$(sha256sum < "$scratch/source.tar.gz")
if [[ "${actual%% *}" != "$digest" ]]; then
    printf 'The input archive does not match the SHA-256 pin for %s.\n' "$revision" >&2
    exit 1
fi
mkdir -- "$scratch/source"
tar --no-same-owner --strip-components=1 -xzf "$scratch/source.tar.gz" -C "$scratch/source"
fixture="$scratch/source/pkg/exporter/vetomesh_publisher_pressure_linux_test.go"
test ! -e "$fixture"
cp -- "$here/publisher_linux_test.go" "$fixture"

evidence=$(mktemp -d)
printf 'Evidence directory: %s\n' "$evidence"
export VETOMESH_PUBLISHER_PRESSURE_EVIDENCE="$evidence"
export NODE_NAME=vetomesh-offline-qa HUBBLE_NODE_NAME=vetomesh-offline-qa GORACE=atexit_sleep_ms=0
blocked=bpf,perf_event_open,mount,umount2,fsopen,fsmount,fsconfig,move_mount,open_tree,mount_setattr,connect,bind,listen
(
    cd -- "$scratch/source"
    printf 'Tetragon %s, archive SHA-256 %s\n' "$revision" "$digest"
    go version
    go test -mod=vendor -p 2 -race -c -o "$scratch/exporter.test" ./pkg/exporter
    # Vendored ebpf/rlimit can probe BPF during package initialization.
    strace -f -qq -e signal=none -e "trace=$blocked" -e "inject=$blocked:error=EPERM" \
        -o "$evidence/syscalls.log" \
        "$scratch/exporter.test" -test.v -test.timeout=60s -test.run '^TestQAPublisherFileQueueOverflowAndRecovery$'
    if grep -Ev '^[[:digit:]]+[[:space:]]+bpf\(BPF_MAP_CREATE, .*\)[[:space:]]+= -1 EPERM .*\(INJECTED\)$' "$evidence/syscalls.log"; then
        printf 'Unexpected mount, instrumentation or network syscall attempted.\n' >&2
        exit 1
    fi
    printf 'Denied BPF feature probes: %s\n' "$(wc -l < "$evidence/syscalls.log")"
    cd -- "$evidence"
    sha256sum -- syscalls.log
    for profile in default configured; do
        sha256sum -- "$profile"-{input.txt,counters.json,fast.jsonl,slow.jsonl}
    done
) 2>&1 | tee "$evidence/run.log"
