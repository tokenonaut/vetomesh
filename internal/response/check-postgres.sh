#!/usr/bin/env bash
set -euo pipefail

image=postgres:16.16@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
container=$(docker run --rm --detach --publish 127.0.0.1::5432 \
  -e POSTGRES_DB=response_ci -e POSTGRES_PASSWORD=local-ci-only "$image")
trap 'docker stop "$container" >/dev/null' EXIT

ready=false
for (( attempt=0; attempt<30; attempt++ )); do
  if docker exec "$container" pg_isready -q -h 127.0.0.1 -d response_ci; then
    ready=true
    break
  fi
  sleep 1
done
if [[ $ready != true ]]; then
  echo "Disposable PostgreSQL did not become ready" >&2
  exit 1
fi

endpoint=$(docker port "$container" 5432/tcp)
[[ $endpoint =~ ^127\.0\.0\.1:[0-9]+$ ]]
export VETOMESH_RESPONSE_TEST_DSN="postgres://postgres:local-ci-only@$endpoint/response_ci?sslmode=disable"
"${VETOMESH_TEST_GO:-go}" test -mod=readonly -race -count=1 ./internal/response
