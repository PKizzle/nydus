#!/usr/bin/env bash
# Fill validation on the fanotify path, through a real EROFS mount:
#   1. a backend blob with one flipped byte: reading the file fails with EIO instead of
#      returning the bad bytes, and once the backend is repaired the same read succeeds (the
#      failed fill never marked the chunk ready);
#   2. a cache file corrupted while no daemon ran: the next daemon's one-time check of the
#      chunks already marked ready revokes the bad chunk, and the read fetches it again;
#   3. a successor that took over a mount revokes a corrupt cached chunk only when that mount
#      opened the blob marked (the root-only nydus-service test, run from SERVICE_TEST_BIN, the
#      `cargo test -p nydus-service --lib --no-run` binary, or through cargo when unset).
#   4. the image rebuilt with another chunk digest algorithm over the same blob and cache: refused
#      while a daemon serves the cache, and served after a restart, from the cached bytes that
#      match the new digests, so a chunk corrupted meanwhile is fetched again.
# Requirements as for runtime-test.sh: Linux >= 6.14, root, ROOT on ext4 (not tmpfs).
set -u

NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ND="${NYDUSD:-$(command -v nydusd || echo ./target/release/nydusd)}"
ROOT="${ROOT:-/var/tmp/fan-corrupt}"
# Chunk digest algorithm (blake3, sha256, kangarootwelve), and the other one case 4 changes to.
DIGESTER="${DIGESTER:-blake3}"
OTHER_DIGESTER=sha256; [ "$DIGESTER" != sha256 ] || OTHER_DIGESTER=blake3
LOG=$ROOT/nydusd.log
DAEMON="[s]ingleton --config $ROOT/config.json"
MARK=FANOTIFY_VALIDATE_0123456789ABCDEF

step() { echo; echo "### $* ###"; }
stop_daemon() {
  sudo umount "$ROOT/mnt" 2>/dev/null
  sudo pkill -f "$DAEMON" 2>/dev/null
  sleep 1
}
fail() { echo "FAIL: $*"; echo "--- nydusd.log ---"; tail -30 "$LOG"; stop_daemon; exit 1; }
start_daemon() {
  sudo "$ND" singleton --config "$ROOT/config.json" \
    --fanotify "$ROOT/stage" --fanotify-mountpoint "$ROOT/mnt" --fanotify-threads 2 \
    --log-level info > "$LOG" 2>&1 &
  for _ in $(seq 50); do
    mount | grep -qF "$ROOT/mnt type erofs" && return 0
    sleep 0.2
  done
  fail "EROFS not mounted"
}
# Flip the byte at offset $2 of file $1 in place.
flip() {
  local b
  b=$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
  printf "$(printf '\\%03o' $((b ^ 0xff)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

step "build image (compressor none, so the marker is visible in the blob)"
stop_daemon
rm -rf "$ROOT"
mkdir -p "$ROOT"/{src,rehashed.d,mnt2,out,backend,stage,mnt}
perl -e "print '$MARK' x 4096" > "$ROOT/src/hello.txt"
head -c 262144 /dev/urandom > "$ROOT/src/random.bin"
SRC_HELLO=$(sha256sum "$ROOT/src/hello.txt" | awk '{print $1}')
SRC_RAND=$(sha256sum "$ROOT/src/random.bin" | awk '{print $1}')
"$NI" create --fs-version 6 --compressor none --digester "$DIGESTER" -B "$ROOT/out/bootstrap" -D "$ROOT/out" \
  "$ROOT/src" >/dev/null || fail "nydus-image create"
BLOB=$(ls "$ROOT/out" | grep -vE '^bootstrap' | head -1)
[ -n "$BLOB" ] || fail "no data blob produced"
cp "$ROOT/out/$BLOB" "$ROOT/backend/$BLOB"
cp "$ROOT/out/bootstrap" "$ROOT/stage/bootstrap"
cat > "$ROOT/config.json" <<EOF
{ "blobs": [ {
  "type": "bootstrap", "id": "bootstrap1", "domain_id": "d1",
  "config": {
    "id": "factory1",
    "backend_type": "localfs",
    "backend_config": { "dir": "$ROOT/backend" },
    "cache_type": "fanotify",
    "cache_config": { "work_dir": "$ROOT/stage" },
    "metadata_path": "$ROOT/stage/bootstrap"
  } } ] }
EOF
OFF=$(grep -abo "$MARK" "$ROOT/backend/$BLOB" | head -1 | cut -d: -f1)
[ -n "$OFF" ] || fail "marker not found in the blob"
OFF=$((OFF + 4))
echo "blob=$BLOB marker byte at $OFF"

step "case 1: corrupted backend byte"
flip "$ROOT/backend/$BLOB" "$OFF"
start_daemon
ERR=$(cat "$ROOT/mnt/hello.txt" 2>&1 >/dev/null)
echo "read hello.txt: ${ERR:-<no error>}"
case "$ERR" in *"Input/output error"*) ;; *) fail "corrupted chunk was not refused with EIO";; esac
MNT_RAND=$(sha256sum "$ROOT/mnt/random.bin" | awk '{print $1}')
[ "$MNT_RAND" = "$SRC_RAND" ] || fail "an intact file stopped reading correctly"
grep -q "digest value of chunk" "$LOG" || fail "no validation failure logged"
flip "$ROOT/backend/$BLOB" "$OFF"
MNT_HELLO=$(sha256sum "$ROOT/mnt/hello.txt" | awk '{print $1}')
[ "$MNT_HELLO" = "$SRC_HELLO" ] || fail "repaired backend still reads wrong ($MNT_HELLO)"
echo "case 1: EIO while corrupt, correct once repaired"

step "case 2: corrupted cache file, checked by the next daemon"
cat "$ROOT/mnt/random.bin" > /dev/null
stop_daemon
CACHE="$ROOT/stage/$BLOB.blob.data"
COFF=$(grep -abo "$MARK" "$CACHE" | head -1 | cut -d: -f1)
[ -n "$COFF" ] || fail "marker not found in the cache file"
flip "$CACHE" $((COFF + 4))
# As left by a daemon that did not validate: without the digest record, the next daemon cannot
# trust its ready chunks and checks them all.
rm "$CACHE.digests"
start_daemon
for _ in $(seq 100); do
  grep -q "checked every cached chunk of blob $BLOB against its digest" "$LOG" && break
  sleep 0.1
done
grep -q "checked every cached chunk of blob $BLOB against its digest" "$LOG" || fail "verification did not finish"
grep -q "fails validation" "$LOG" || fail "the corrupted cached chunk was not reported"
MNT_HELLO=$(sha256sum "$ROOT/mnt/hello.txt" | awk '{print $1}')
[ "$MNT_HELLO" = "$SRC_HELLO" ] || fail "revoked chunk reads wrong ($MNT_HELLO)"
echo "case 2: corrupted cached chunk revoked and fetched again"

stop_daemon

step "case 3: revoke after a takeover"
mkdir -p "$ROOT/takeover"
if [ -n "${SERVICE_TEST_BIN:-}" ]; then TEST=("$SERVICE_TEST_BIN"); else TEST=(cargo test -q -p nydus-service --lib --); fi
OUT=$(NYDUS_FANOTIFY_TEST_DIR="$ROOT/takeover" "${TEST[@]}" \
  fanotify::tests::takeover_revokes_a_corrupt_chunk_only_over_a_mount_that_opened_it_marked \
  --ignored --exact --nocapture 2>&1)
echo "$OUT" | tail -5
echo "$OUT" | grep -q "test result: ok. 1 passed" || fail "the takeover revoke test failed"
echo "case 3: a successor revokes only over a mount that opened the blob marked"

step "case 4: another chunk digest algorithm over the same cache"
"$NI" create --fs-version 6 --compressor none --digester "$OTHER_DIGESTER" --blob-id "$BLOB" \
  -B "$ROOT/rehashed" -D "$ROOT/rehashed.d" "$ROOT/src" >/dev/null || fail "nydus-image create --digester $OTHER_DIGESTER"
cmp "$ROOT/rehashed.d/$BLOB" "$ROOT/backend/$BLOB" || fail "the digest algorithm changed the blob"
start_daemon
cat "$ROOT/mnt/hello.txt" "$ROOT/mnt/random.bin" > /dev/null
sed "s#$ROOT/stage/bootstrap#$ROOT/rehashed#" "$ROOT/config.json" > "$ROOT/rehashed.json"
cp "$ROOT/stage/bootstrap" "$ROOT/first"
cp "$ROOT/rehashed" "$ROOT/stage/next" && mv "$ROOT/stage/next" "$ROOT/stage/bootstrap"
timeout 60 "$ND" singleton --config "$ROOT/rehashed.json" --fanotify "$ROOT/stage" \
  --fanotify-mountpoint "$ROOT/mnt2" > "$ROOT/second.log" 2>&1 &&
  fail "a second daemon with other digests ran on a cache in use"
grep -q "other chunk digests than the ones in use" "$ROOT/second.log" ||
  { cat "$ROOT/second.log"; fail "the second daemon failed for another reason"; }
echo 3 > /proc/sys/vm/drop_caches
[ "$(sha256sum "$ROOT/mnt/hello.txt" | awk '{print $1}')" = "$SRC_HELLO" ] ||
  fail "the refused daemon disturbed the live mount"
stop_daemon
flip "$CACHE" $((COFF + 4))
start_daemon
[ "$(sha256sum "$ROOT/mnt/hello.txt" | awk '{print $1}')" = "$SRC_HELLO" ] ||
  fail "a corrupt cached chunk was served under the new digests"
[ "$(sha256sum "$ROOT/mnt/random.bin" | awk '{print $1}')" = "$SRC_RAND" ] ||
  fail "random.bin reads wrong under the new digests"
grep -q "checked against digests of another algorithm" "$LOG" || fail "the cache was not rechecked"
stop_daemon
# Back to the first algorithm, with nothing in the backend: every chunk comes from the cache.
cp "$ROOT/first" "$ROOT/stage/next" && mv "$ROOT/stage/next" "$ROOT/stage/bootstrap"
truncate -s 0 "$ROOT/backend/$BLOB" && truncate -s "$(stat -c %s "$ROOT/rehashed.d/$BLOB")" "$ROOT/backend/$BLOB"
start_daemon
[ "$(sha256sum "$ROOT/mnt/hello.txt" | awk '{print $1}')" = "$SRC_HELLO" ] ||
  fail "intact cached chunks were not kept"
echo "case 4: refused while the cache is in use, then rechecked chunk by chunk"
stop_daemon

echo
echo "==== FANOTIFY FILL VALIDATION: PASS ===="
