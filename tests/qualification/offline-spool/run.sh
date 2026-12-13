#!/usr/bin/env bash
# Run from the repository root with a new private test directory.
set -euo pipefail
umask 077
dir=$(realpath "${1:?pass an existing empty private directory}")
duration=${2:-1h}
port=${3:-36494}
[[ -d $dir && $(stat -c '%u:%a' "$dir") == "$(id -u):700" && -z $(ls -A "$dir") ]]
[[ $port =~ ^[1-9][0-9]{3,4}$ ]]
(( port >= 1024 && port < 65536 ))
go build -mod=readonly -o "$dir/offline" ./tests/qualification/offline-spool
go build -mod=readonly -o "$dir/receiver" ./cmd/vetomesh-collector
go build -mod=readonly -o "$dir/sender" ./cmd/vetomesh-node-spool
mkdir "$dir/spool" "$dir/sink"
"$dir/offline" -dir "$dir/spool" -duration "$duration" >"$dir/result.json"
cd "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=qa-root -keyout ca.key -out ca.pem 2>/dev/null
for role in client server; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=qa-$role" -keyout "$role.key" -out "$role.csr" 2>/dev/null
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%sAuth\nsubjectAltName=IP:127.0.0.1\n' "$role" >"$role.ext"
    openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$role.ext" -out "$role.pem" 2>/dev/null
done
openssl x509 -in client.pem -outform DER -out client.der
python3 - "$port" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path
cfg = json.loads(p("result.json").read_bytes())["Spool"]
dest = dict(ID=cfg["DestinationID"], Stream=cfg["Stream"], Boundary=cfg["Boundary"], Batch=True,
            Origin="https://127.0.0.1:" + sys.argv[1], CAFile=str(p("ca.pem").resolve()),
            CertFile=str(p("client.pem").resolve()), KeyFile=str(p("client.key").resolve()))
enrolled = dict(leafSHA256=hashlib.sha256(p("client.der").read_bytes()).hexdigest(), stream=cfg["Stream"])
for filename, value in (("spool", cfg), ("destination", dest), ("enrollments", [enrolled])):
    p(filename + ".json").write_text(json.dumps(value))
PY
format=(-format compact -compact-max-bytes 8589934592)
./receiver "${format[@]}" -init -id offline-qa-sink -dir "$dir/sink"
./receiver "${format[@]}" -id offline-qa-sink -dir "$dir/sink" -listen "127.0.0.1:$port" -cert server.pem -key server.key -client-ca ca.pem -enrollments enrollments.json >receiver.log 2>&1 &
receiver_pid=$!
trap 'kill "$receiver_pid" 2>/dev/null || true' EXIT
python3 - "$port" "$receiver_pid" <<'PY'
import json, os, signal, socket, subprocess, sys, time
from pathlib import Path
port=int(sys.argv[1])
for _ in range(100):
    os.kill(int(sys.argv[2]), 0)
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=.2): break
    except OSError: time.sleep(.1)
else: raise SystemExit("receiver unavailable")
target=json.loads(Path("result.json").read_bytes())["Records"]
start=time.monotonic()
sent=0
def expired(signum, frame):
    raise TimeoutError("collector drain exceeded one hour")
signal.signal(signal.SIGALRM, expired)
signal.alarm(3600)
proc=subprocess.Popen(["./sender","deliver","--dir","spool","--config","spool.json","--destination","destination.json","--limit","256","--follow"],stdout=subprocess.PIPE,text=True)
try:
    with Path("acks.ndjson").open("x") as evidence:
        for line in proc.stdout:
            row=json.loads(line)
            if row.get("Error") or row["Verified"]!=row["Attempted"] or row["Verified"]<1: raise RuntimeError(row)
            sent+=row["Verified"]
            if row["Checkpoint"]!=sent: raise RuntimeError(row)
            evidence.write(line)
            if sent>=target: break
    if sent!=target: raise RuntimeError(f"received {sent} of {target}")
finally:
    signal.alarm(0)
    proc.terminate()
    proc.wait(timeout=15)
summary = json.dumps({"acknowledged": sent, "drain_seconds": time.monotonic()-start})
Path("drain.json").write_text(summary + "\n")
print(summary, flush=True)
PY
kill "$receiver_pid"
wait "$receiver_pid"
trap - EXIT
./offline -dir sink -verify-source result.json -verify-spool spool > verified.json
cat verified.json
du -sB1 sink spool
