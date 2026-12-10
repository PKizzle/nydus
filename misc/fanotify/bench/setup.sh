#!/usr/bin/env bash
# Build one RAFS v6 image and N per-image stage dirs for examples/fanbench.rs.
# usage: setup.sh <root> <images> <localfs|http> [port]
set -eu
ROOT=$1; N=$2; BACKEND=$3; PORT=${4:-8099}
NI=${NYDUS_IMAGE:-./target/release/nydus-image}
for m in "$ROOT"/img*/mnt; do umount -l "$m" 2>/dev/null || true; done
rm -rf "$ROOT"/img* "$ROOT"/out
mkdir -p "$ROOT"/out "$ROOT"/backend
if [ ! -d "$ROOT/src" ]; then
  # Container-start-like tree: 400 files of 4-256 KiB in 20 dirs, plus 4 of 4 MiB.
  mkdir -p "$ROOT/src"
  for i in $(seq 400); do
    d="$ROOT/src/d$((i % 20))"; mkdir -p "$d"
    head -c $(( (RANDOM % 64 + 1) * 4096 )) /dev/urandom > "$d/f$i"
  done
  for i in 1 2 3 4; do head -c 4194304 /dev/urandom > "$ROOT/src/big$i"; done
fi
"$NI" create --fs-version 6 --compressor lz4_block -B "$ROOT/out/bootstrap" -D "$ROOT/out" "$ROOT/src" >/dev/null
BLOB=$(ls "$ROOT/out" | grep -vE '^bootstrap' | head -1)
cp "$ROOT/out/$BLOB" "$ROOT/backend/$BLOB"
for i in $(seq 0 $((N - 1))); do
  D="$ROOT/img$i"; mkdir -p "$D/stage" "$D/mnt"; cp "$ROOT/out/bootstrap" "$D/stage/bootstrap"
  if [ "$BACKEND" = http ]; then
    BE="\"type\": \"http-proxy\", \"http-proxy\": { \"addr\": \"http://127.0.0.1:$PORT\", \"path\": \"/blobs$i\" }"
  else
    BE="\"type\": \"localfs\", \"localfs\": { \"dir\": \"$ROOT/backend\" }"
  fi
  cat > "$D/config.json" <<J
{ "blobs": [ { "type": "bootstrap", "id": "boot$i", "domain_id": "d$i",
  "config_v2": { "version": 2, "id": "factory$i", "backend": { $BE },
    "cache": { "type": "fanotify", "fanotify": { "work_dir": "$D/stage" }, "filecache": { "work_dir": "$D/stage" } },
    "metadata_path": "$D/stage/bootstrap" } } ] }
J
done
echo "$BLOB"
