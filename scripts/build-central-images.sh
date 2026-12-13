#!/usr/bin/env bash
# Build the three central service images from a single committed revision.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash scripts/build-central-images.sh COMMIT NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi

root=$(git rev-parse --show-toplevel)
revision=$(git -C "$root" rev-parse --verify --end-of-options "$1^{commit}")
output=$(realpath -m "$2")
mkdir -- "$output"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/context"
git -C "$root" archive "$revision" | tar -xf - -C "$work/source"
cd "$work/source"
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOOS=linux
export GOARCH=${GOARCH:-amd64}
expected=$(awk '$1 == "go" {print "go" $2}' go.mod)
if [[ $(go env GOVERSION) != "$expected" ]]; then
    echo "Required compiler: $expected" >&2
    exit 1
fi
timestamp=$(git -C "$root" show -s --format=%ct "$revision")
cp LICENSE THIRD_PARTY_NOTICES.md "$work/context/"
cat >"$work/context/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY --chmod=0555 service /vetomesh
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
USER 65532:65532
ENTRYPOINT ["/vetomesh"]
DOCKERFILE
for service in operator catalog collector; do
    go build -mod=readonly -trimpath -buildvcs=false -o "$work/context/service" "./cmd/vetomesh-$service"
    docker buildx build --network=none --platform "linux/$GOARCH" --provenance=false \
        --build-arg "SOURCE_DATE_EPOCH=$timestamp" \
        --label "org.opencontainers.image.revision=$revision" \
        --tag "vetomesh-$service:local" \
        --metadata-file "$work/$service.json" \
        --output "type=oci,dest=$output/$service.tar,rewrite-timestamp=true" "$work/context"
    python3 - "$output/$service.tar" "$work/$service.json" "$service" >>"$work/digests" <<'PYTHON'
import hashlib
import json
import sys
import tarfile

archive, metadata, service = sys.argv[1:]
with open(metadata) as f:
    expected = json.load(f)["containerimage.digest"]
with tarfile.open(archive, "r") as image:
    def blob(descriptor):
        digest = descriptor["digest"]
        algorithm, value = digest.split(":")
        if algorithm != "sha256":
            raise ValueError("unexpected OCI digest algorithm")
        data = image.extractfile("blobs/sha256/" + value).read()
        if len(data) != descriptor["size"] or hashlib.sha256(data).hexdigest() != value:
            raise ValueError("invalid OCI blob")
        return data

    root, = json.load(image.extractfile("index.json"))["manifests"]
    if root["digest"] != expected:
        raise ValueError("builder and exported manifest digests differ")
    manifest = json.loads(blob(root))
    blob(manifest["config"])
    for layer in manifest["layers"]:
        blob(layer)
print(service, expected)
PYTHON
done
cp "$work/digests" "$output/digests.txt"
