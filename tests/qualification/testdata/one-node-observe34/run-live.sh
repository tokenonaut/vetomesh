#!/bin/bash
# Run inside the single guest after its transient K3s workload is Ready.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
bundle=$PWD
test "$(id -u)" = 0
test "$(hostname -s)" = vm34-node
k() {
  local tls=/var/lib/rancher/k3s/server/tls
  # Use only the guest control plane and its administrator certificate.
  NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 /usr/local/bin/k3s kubectl \
    --kubeconfig=/dev/null --server=https://127.0.0.1:6443 \
    --certificate-authority="$tls/server-ca.crt" --client-certificate="$tls/client-admin.crt" \
    --client-key="$tls/client-admin.key" --request-timeout=8s "$@"
}
ns=vm34
base=$(mktemp -d /run/vm34-binding.XXXXXXXX)
# Transient enrollment material stays on the guest for independent checks until VM teardown.
chmod 0711 "$base"
r=$base/receiver
p=$base/producer
mkdir -m 0700 "$r" "$p"
mkdir -m 0700 "$base/admin"
cd "$base/admin"
k get ns kube-system -o jsonpath='{.metadata.uid}' > cluster
k get node vm34-node -o jsonpath='{.metadata.uid}' > node
k get node vm34-node -o jsonpath='{.status.nodeInfo.bootID}' > "$r/boot"
k -n vm34 get pod vm34-observer -o jsonpath='{.metadata.uid}' > "$r/pod"
k -n vm34 get pod vm34-observer -o jsonpath='{.status.containerStatuses[?(@.name=="target")].containerID}' > "$r/cid"
for f in cluster node; do cp "$f" "$r/$f";cp "$f" "$p/$f";done
for f in cluster node boot pod cid; do test -s "$r/$f"; done

# Delete only objects created by this invocation, in reverse order.
owned=()
producer_pid=
receiver_pid=
defer_signal=0
pending_exit=0
on_signal() {
  if (( pending_exit == 0 )); then pending_exit=$1; fi
  if (( ! defer_signal )); then exit "$pending_exit"; fi
}
resume_signals() {
  defer_signal=0
  if (( pending_exit != 0 )); then exit "$pending_exit"; fi
}
create() {
  local kind=$1 name=$2 status=0
  defer_signal=1
  # Record only confirmed creates. Let an in-flight create return its status
  # before honoring a signal to the harness or its foreground process group.
  if (trap '' HUP INT TERM; k -n "$ns" create "$@"); then
    owned+=("$kind/$name")
  else
    status=$?
  fi
  resume_signals
  return "$status"
}
cleanup() {
  local result=$?
  trap '' HUP INT TERM
  # With job control enabled each background job has its own process group.
  # Stop the whole group, including an in-flight crictl child, before RBAC removal.
  local pid
  for pid in "$producer_pid" "$receiver_pid"; do
    if [[ -n "$pid" ]]; then kill -TERM -- "-$pid" 2>/dev/null || true; fi
  done
  if [[ -n "$producer_pid$receiver_pid" ]]; then sleep 0.2; fi
  for pid in "$producer_pid" "$receiver_pid"; do
    if [[ -n "$pid" ]]; then
      kill -KILL -- "-$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  for ((i=${#owned[@]}-1;i>=0;i--)); do
    if ! k -n "$ns" delete "${owned[i]}" --ignore-not-found --wait=false >/dev/null; then
      if (( result == 0 )); then result=1; fi
    fi
  done
  exit "$result"
}
trap cleanup EXIT
trap 'on_signal 129' HUP
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
create serviceaccount vm34-pod-reader
create serviceaccount vm34-node-reader
create role vm34-pod-reader --verb=list,watch --resource=pods
create rolebinding vm34-pod-reader --role=vm34-pod-reader --serviceaccount=vm34:vm34-pod-reader
create clusterrole vm34-node-reader --verb=list,watch --resource=nodes
create clusterrolebinding vm34-node-reader --clusterrole=vm34-node-reader --serviceaccount=vm34:vm34-node-reader
k -n "$ns" create token vm34-pod-reader --duration=10m > "$r/pod-token"
k -n "$ns" create token vm34-node-reader --duration=10m > "$r/node-token"
k -n "$ns" get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' > "$r/kube-ca.pem"
python3 -B "$bundle/check_rbac.py" "$r" | tee "$bundle/qa-rbac.json"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=vm34-test-ca -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
issue_leaf() {
  local name=$1 purpose=$2 san=$3 dest=$4
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$name" -keyout "$dest/$name.key" -out "$name.csr" 2>/dev/null
  echo "basicConstraints=critical,CA:FALSE" > "$name.ext"
  echo "extendedKeyUsage=$purpose" >> "$name.ext"
  echo "subjectAltName=$san" >> "$name.ext"
  openssl x509 -req -days 1 -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -extfile "$name.ext" -out "$dest/$name.pem" 2>/dev/null
}
issue_leaf server serverAuth DNS:vm34-receiver.local "$r"
issue_leaf node-client clientAuth URI:spiffe://vm34.local/node/observer "$p"
issue_leaf unregistered clientAuth URI:spiffe://vm34.local/node/observer "$p"
openssl x509 -in "$p/node-client.pem" -outform DER | sha256sum | cut -d ' ' -f1 > "$r/pin"
cp ca.pem "$r/ca.pem"
cp ca.pem "$p/ca.pem"
date -u -d '+5 minutes' +%FT%TZ > "$r/expires"
chgrp -R nogroup "$r"
chmod 0750 "$r"
chmod 0640 "$r"/* 2>/dev/null
marker_mode=${VM34_LIVE_MARKER:-0}
case "$marker_mode" in
  0) ;;
  1)
    install -d -o root -g nogroup -m 0750 "$base/marker"
    printf 'MARKER_DIR=%s\n' "$base/marker"
    ;;
  *) exit 2 ;;
esac
cd "$base"
# Record both group leaders before acting on an interruption during launch.
defer_signal=1
set -m
python3 "$bundle/producer.py" "$p" >producer.log 2>&1 &
producer_pid=$!
runuser -u nobody -- env VM34_CONSUMER="$r" VM34_LIVE_MARKER="$marker_mode" "$bundle/livecheck.test" -test.v -test.run '^TestVM34GuestBinding$' -test.timeout 65s &
receiver_pid=$!
resume_signals
if ! wait "$receiver_pid"; then
    echo "Guest binding receiver failed. Producer diagnostics remain private." >&2
    exit 1
fi
receiver_pid=
if ! wait "$producer_pid"; then
    echo "Guest CRI producer failed. Diagnostics remain private." >&2
    exit 1
fi
producer_pid=
printf 'PRIVATE_EVIDENCE_DIR=%s\n' "$base"
