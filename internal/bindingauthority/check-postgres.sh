#!/usr/bin/env bash
set -euo pipefail

image=postgres:16.16@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
container=$(docker run --rm --detach --publish 127.0.0.1::5432 --publish 127.0.0.1::5433 \
  -e POSTGRES_DB=binding_authority_ci -e POSTGRES_PASSWORD=local-ci-only "$image")
trap 'docker stop "$container" >/dev/null' EXIT

for (( attempt=0; attempt<30; attempt++ )); do
  if docker exec "$container" pg_isready -q -h 127.0.0.1 -d binding_authority_ci; then
    docker exec -u postgres -e PGPASSWORD=local-ci-only "$container" bash -ceu '
      pg_basebackup -h 127.0.0.1 -p 5432 -U postgres -R -D /tmp/binding-standby -X stream
      pg_ctl -D /tmp/binding-standby -l /tmp/binding-standby.log -o "-h 0.0.0.0 -p 5433" -w start
    '
    endpoint=$(docker port "$container" 5432/tcp)
    standby=$(docker port "$container" 5433/tcp)
    [[ $endpoint =~ ^127\.0\.0\.1:[0-9]+$ && $standby =~ ^127\.0\.0\.1:[0-9]+$ ]]
    export VETOMESH_BINDING_AUTHORITY_TEST_DSN="postgres://postgres:local-ci-only@$endpoint/binding_authority_ci?sslmode=disable"
    export VETOMESH_BINDING_AUTHORITY_STANDBY_TEST_DSN="postgres://postgres:local-ci-only@$standby/binding_authority_ci?sslmode=disable"
    "${VETOMESH_TEST_GO:-go}" test -mod=readonly -race -count=1 ./internal/bindingauthority
    exit
  fi
  sleep 1
done

echo "Disposable binding authority PostgreSQL did not become ready" >&2
exit 1
