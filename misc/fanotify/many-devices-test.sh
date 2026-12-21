#!/usr/bin/env bash
# An image with more devices than mount(2)'s one-page option string can name: 64 layers merged
# into one bootstrap, served through fanotify from a deep cache directory so the joined
# `device=` list is well over 4096 bytes. Every layer's file must read back intact. A second,
# two-layer image puts a file's adjacent chunks on two devices at the same block offset.
set -u
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
ND="${NYDUSD:-./target/release/nydusd}"
R="${ROOT:-/var/tmp/many-devices}"
LAYERS="${LAYERS:-64}"
BLOCK_SIZE="${BLOCK_SIZE:-4096}"
# ~150-byte device paths: 64 of them join to ~10 KiB of mount options.
STAGE="$R/$(printf 'cache%.0s' $(seq 24))/stage"
DAEMON="[s]ingleton --config $R/cfg.json"
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "$DAEMON" 2>/dev/null; sleep 1
rm -rf "$R"; mkdir -p "$R"/{backend,mnt} "$STAGE"

BOOTSTRAPS=(); IDS=()
for i in $(seq 0 $((LAYERS - 1))); do
  mkdir -p "$R/l$i/layer$i" "$R/o$i"
  head -c $((4096 + i * 512)) /dev/urandom > "$R/l$i/layer$i/data.bin"
  "$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" \
    -B "$R/o$i/bootstrap" -D "$R/o$i" "$R/l$i" >/dev/null 2>&1 || { echo "create layer $i failed"; exit 1; }
  B=$(ls "$R/o$i" | grep -v '^bootstrap'); cp "$R/o$i/$B" "$R/backend/$B"
  BOOTSTRAPS+=("$R/o$i/bootstrap"); IDS+=("$B")
done
"$NI" merge -B "$STAGE/bootstrap" --original-blob-ids "$(IFS=,; echo "${IDS[*]}")" "${BOOTSTRAPS[@]}" >/dev/null 2>&1 || { echo "merge failed"; exit 1; }
"$NI" check -B "$STAGE/bootstrap" --blob-dir "$R/backend" >/dev/null || { echo "check failed"; exit 1; }
BLOBS=$(ls "$R/backend" | wc -l)
OPTS=$(for i in $(seq 0 $((BLOBS - 1))); do printf 'device=%s/blob_%s,' "$STAGE" "$i"; done | wc -c)
echo "layers=$LAYERS blobs=$BLOBS joined device options $OPTS bytes"
[ "$BLOBS" = "$LAYERS" ] && [ "$OPTS" -gt 4096 ] || { echo "image too small to exercise the one-page limit"; exit 1; }

cat > "$R/cfg.json" <<EOF
{ "blobs": [ { "type":"bootstrap","id":"b1","domain_id":"d1","config":{
  "id":"f1","backend_type":"localfs","backend_config":{"dir":"$R/backend"},
  "cache_type":"fanotify","cache_config":{"work_dir":"$STAGE"},
  "metadata_path":"$STAGE/bootstrap" }}]}
EOF
"$ND" singleton --config "$R/cfg.json" --fanotify "$STAGE" --fanotify-mountpoint "$R/mnt" \
  --fanotify-threads 2 --log-level info > "$R/log" 2>&1 &
for _ in $(seq 30); do mount | grep -qF "$R/mnt type erofs" && break; sleep 1; done
P=1
mount | grep -qF "$R/mnt type erofs" || { echo "NOT MOUNTED"; tail -15 "$R/log"; P=0; }
STAGED=$(ls "$STAGE" | grep -c '^blob_')
echo "self-staged devices: $STAGED"
[ "$STAGED" = "$BLOBS" ] || { echo "MISMATCH staged devices"; P=0; }
BAD=0
for i in $(seq 0 $((LAYERS - 1))); do
  S=$(sha256sum "$R/l$i/layer$i/data.bin" | awk '{print $1}')
  M=$(sha256sum "$R/mnt/layer$i/data.bin" 2>/dev/null | awk '{print $1}')
  [ "$S" = "$M" ] || { echo "MISMATCH layer $i"; BAD=$((BAD + 1)); }
done
[ "$BAD" = 0 ] || P=0
echo "layers read back: $((LAYERS - BAD))/$LAYERS"
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "$DAEMON" 2>/dev/null; sleep 1

# Cross-device contiguity: cross.bin's chunk 0 is deduplicated into layer A's blob, where it
# ends at offset 4096, and its chunk 1 starts at offset 4096 of layer B's blob. The two are
# adjacent by block offset but on different devices, so a read must not merge them.
X="$R/cross"
mkdir -p "$X"/{a,b,oa,ob,backend,stage}
head -c 4096 /dev/urandom > "$X/a/shared.bin"
head -c 4096 /dev/urandom > "$X/b/a-pad.bin"
{ cat "$X/a/shared.bin"; head -c 4096 /dev/urandom; } > "$X/b/b-cross.bin"
"$NI" create --fs-version 6 --compressor none --block-size 4096 --chunk-size 0x1000 \
  -B "$X/oa/bootstrap" -D "$X/oa" "$X/a" >/dev/null 2>&1 || { echo "create cross layer A failed"; P=0; }
"$NI" create --fs-version 6 --compressor none --block-size 4096 --chunk-size 0x1000 \
  --chunk-dict "bootstrap=$X/oa/bootstrap" -B "$X/ob/bootstrap" -D "$X/ob" "$X/b" >/dev/null 2>&1 \
  || { echo "create cross layer B failed"; P=0; }
BA=$(ls "$X/oa" | grep -v '^bootstrap'); BB=$(ls "$X/ob" | grep -v '^bootstrap')
cp "$X/oa/$BA" "$X/ob/$BB" "$X/backend/" 2>/dev/null
# The layout the case is about: B's blob holds a-pad.bin at block 0 and cross.bin's chunk 1 at
# block 1, and the dedup left chunk 0 (shared.bin) in A only.
blk() { dd if="$1" bs=4096 skip="$2" count=1 2>/dev/null | sha256sum | awk '{print $1}'; }
[ "$(blk "$X/backend/$BB" 0)" = "$(blk "$X/b/a-pad.bin" 0)" ] \
  && [ "$(blk "$X/backend/$BB" 1)" = "$(blk "$X/b/b-cross.bin" 1)" ] \
  && [ "$(blk "$X/backend/$BB" 2)" != "$(blk "$X/a/shared.bin" 0)" ] \
  || { echo "cross layer B's blob is not laid out as pad, chunk 1 ($(stat -c%s "$X/backend/$BB") bytes)"; P=0; }
"$NI" merge -B "$X/stage/bootstrap" --chunk-dict "bootstrap=$X/oa/bootstrap" --original-blob-ids "$BA,$BB" \
  "$X/oa/bootstrap" "$X/ob/bootstrap" >/dev/null 2>&1 || { echo "cross merge failed"; P=0; }
"$NI" check -B "$X/stage/bootstrap" --blob-dir "$X/backend" > "$X/check.log" 2>&1 \
  || { echo "cross check failed"; tail -5 "$X/check.log"; P=0; }
sed -e "s#$R/backend#$X/backend#" -e "s#$STAGE#$X/stage#g" "$R/cfg.json" > "$X/cfg.json"
"$ND" singleton --config "$X/cfg.json" --fanotify "$X/stage" --fanotify-mountpoint "$R/mnt" \
  --fanotify-threads 2 --log-level info > "$X/log" 2>&1 &
for _ in $(seq 30); do mount | grep -qF "$R/mnt type erofs" && break; sleep 1; done
if [ "$(sha256sum "$R/mnt/b-cross.bin" 2>/dev/null | awk '{print $1}')" = "$(sha256sum "$X/b/b-cross.bin" | awk '{print $1}')" ]; then
  echo "cross-device adjacent chunks read back"
else
  echo "MISMATCH cross-device adjacent chunks"; tail -15 "$X/log"; P=0
fi
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "[s]ingleton --config $X/cfg.json" 2>/dev/null
echo; [ $P = 1 ] && echo "==== MANY DEVICES: PASS ====" || echo "==== MANY DEVICES: FAIL ===="
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "$DAEMON" 2>/dev/null
[ $P = 1 ]
