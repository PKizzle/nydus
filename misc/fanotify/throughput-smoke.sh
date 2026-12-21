#!/usr/bin/env bash
# Sequential cold read of one large file through the fanotify mount. The content is asserted;
# the wall time and the number of pre-content events the daemon served are printed only, so an
# event explosion on a new kernel (iomap splits a read at every mapping) shows in the CI log
# before it reaches a slow host.
#
#   SIZE_MIB   file size (default 256)
set -u
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
ND="${NYDUSD:-./target/release/nydusd}"
R="${ROOT:-/var/tmp/throughput-smoke}"
SIZE_MIB="${SIZE_MIB:-256}"
DAEMON="[s]ingleton --config $R/cfg.json"
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "$DAEMON" 2>/dev/null; sleep 1
rm -rf "$R"; mkdir -p "$R"/{src,out,backend,stage,mnt}

head -c $((SIZE_MIB * 1024 * 1024)) /dev/urandom > "$R/src/big.bin"
"$NI" create --fs-version 6 --compressor none --block-size 4096 \
  -B "$R/out/bootstrap" -D "$R/out" "$R/src" >/dev/null || { echo "create failed"; exit 1; }
B=$(ls "$R/out" | grep -v '^bootstrap' | head -1)
mv "$R/out/$B" "$R/backend/"; cp "$R/out/bootstrap" "$R/stage/"
cat > "$R/cfg.json" <<EOF
{ "blobs": [ { "type":"bootstrap","id":"b1","domain_id":"d1","config":{
  "id":"f1","backend_type":"localfs","backend_config":{"dir":"$R/backend"},
  "cache_type":"fanotify","cache_config":{"work_dir":"$R/stage"},
  "metadata_path":"$R/stage/bootstrap" }}]}
EOF
"$ND" singleton --config "$R/cfg.json" --fanotify "$R/stage" --fanotify-mountpoint "$R/mnt" \
  --fanotify-threads 4 --log-level trace > "$R/log" 2>&1 &
for _ in $(seq 30); do mount | grep -qF "$R/mnt type erofs" && break; sleep 1; done
P=1
if ! mount | grep -qF "$R/mnt type erofs"; then
  echo "NOT MOUNTED"; tail -15 "$R/log"; P=0
else
  sync; echo 3 > /proc/sys/vm/drop_caches
  start=$(date +%s%N)
  M=$(sha256sum "$R/mnt/big.bin" | awk '{print $1}')
  ms=$((($(date +%s%N) - start) / 1000000))
  [ "$M" = "$(sha256sum "$R/src/big.bin" | awk '{print $1}')" ] || { echo "MISMATCH"; P=0; }
  umount "$R/mnt"; pkill -f "$DAEMON"; sleep 1
  events=$(grep -c "fanotify: pre-access blob=$B " "$R/log")
  max=$(sed -n "s/.*fanotify: pre-access blob=$B offset=[0-9]* count=\([0-9]*\).*/\1/p" "$R/log" | sort -n | tail -1)
  echo "kernel $(uname -r): ${SIZE_MIB} MiB cold read in ${ms} ms, $events pre-content events, largest ${max:-0} bytes"
fi
echo; [ $P = 1 ] && echo "==== THROUGHPUT SMOKE: PASS ====" || echo "==== THROUGHPUT SMOKE: FAIL ===="
umount -l "$R/mnt" 2>/dev/null; pkill -9 -f "$DAEMON" 2>/dev/null
[ $P = 1 ]
