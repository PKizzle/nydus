#!/usr/bin/env bash
# Converts <image> with `nydusify convert --prefetch-patterns < list`, mounts the result from the
# registry with nydusd and compares the listed <path>s with the source image.
#   misc/nydusify-prefetch-test.sh <image> <path>...
# Requirements: root (FUSE mount), docker, nydusify, nydus-image and nydusd on PATH, and a plain-HTTP
# registry at REGISTRY.
set -euo pipefail

IMAGE=$1; shift
REGISTRY=${REGISTRY:-localhost:5000}
REPO=prefetch-test
WORK=$(mktemp -d)
NYDUSD_PID=
cleanup() {
  local rc=$?
  umount "$WORK/mnt" 2> /dev/null || true
  [ -z "$NYDUSD_PID" ] || kill "$NYDUSD_PID" 2> /dev/null || true
  [ "$rc" = 0 ] || tail -n 30 "$WORK"/*.log
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

cd "$WORK"
mkdir mnt cache
docker pull -q "$IMAGE"
platform=$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$IMAGE")
printf '%s\n' "$@" > list
nydusify convert --source "$IMAGE" --target "$REGISTRY/$REPO:nydus" --target-plain-http \
  --platform "$platform" --prefetch-patterns < list 2>&1 | tee convert.log
# A failed optimize step only warns, and the image is pushed without its prefetch blob.
if grep "prefetch optimize failed" convert.log; then exit 1; fi
nydusify check --target "$REGISTRY/$REPO:nydus" --plain-http --platform "$platform" --work-dir check

cat > nydusd.json << JSON
{ "version": 2, "id": "prefetch-test",
  "backend": { "type": "registry", "registry": { "scheme": "http", "host": "$REGISTRY", "repo": "$REPO" } },
  "cache": { "type": "filecache", "filecache": { "work_dir": "$WORK/cache" } },
  "rafs": { "mode": "direct" } }
JSON
nydusd fuse --mountpoint mnt --bootstrap check/bootstrap --config nydusd.json > nydusd.log 2>&1 &
NYDUSD_PID=$!
for _ in $(seq 60); do mountpoint -q mnt && break; sleep 0.5; done
mountpoint -q mnt

# `pipefail` catches a file that cannot be read.
sums() { (cd "$1" && sed 's|^/||' "$WORK/list" | xargs -I{} find {} -type f -print0 | sort -zu | xargs -0 sha256sum); }
mkdir source
id=$(docker create "$IMAGE")
docker export "$id" | tar -x -C source
docker rm "$id" > /dev/null
sums source > want
sums mnt > got
[ -s want ]
diff want got
echo "==== NYDUSIFY PREFETCH: PASS ($(wc -l < got) files) ===="
