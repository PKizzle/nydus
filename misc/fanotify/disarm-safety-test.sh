#!/usr/bin/env bash
# A blob whose mark is dropped while chunks of it are still holes must never serve those holes
# to a reader that needs them. Three images share one lower layer blob L1 and each upper layer
# deletes or replaces other files of it, so each image leaves other L1 chunks unreferenced:
#
#   A = L1 + L2a   drops f(4k) and big0, replaces f(4k+1)
#   B = L1 + L2b   drops f(4k+2) and dup1, replaces f(4k+1)
#   C = L1         references every chunk of L1, f(4k+1) included, which A and B never fill
#
# Each image runs in its own nydusd over one shared cache work dir, so all three read the very
# same L1 cache file. Per blob format (native chunks and zran):
#
#   1. A reads every file; its L1 mark must then drop (REQUIRE_DROP=1, the default), leaving the
#      chunks only B and C use unfilled while A's mount reads the file unmarked and with readahead.
#   2. B starts while A is still mounted. It must mark L1 before its mount reads it, and every
#      file of B, and again of A, must read back intact.
#   3. A and B stop; C starts on the same cache and must mark L1 and read every file intact.
#   4. A starts again on the cache C completed and reads every file intact.
#
# Then the same images (native chunks) go through the snapshotter, whose caches are per image:
# B borrows from A's cache with its holes, and C, staged under A's reference, must start on a
# wiped stage rather than on A's retained cache, with page cache sharing off and on
# (daemon::e2e_tests::images_sharing_a_disarmed_blob_read_intact).
#
# Every file is compared in full with its expected bytes, through cat, dd with 16 MiB reads,
# and, when MMAP_CAT is given, mmap(2) with and without MADV_WILLNEED/POSIX_FADV_WILLNEED, each
# after dropping the page cache. On a kernel with pages larger than 4 KiB, referenced and
# unreferenced chunks share pages. Any denied event fails the test.
#
#   NYDUS_IMAGE, NYDUSD  binaries
#   CARGO                runs `$CARGO test -p nydus-snapshotter --lib <test> -- <args>` (run-all.sh
#                        points it at a prebuilt test binary); default cargo
#   ROOT                 work dir on a fs with pre-content marks (ext4, not tmpfs)
#   MMAP_CAT             optional: misc/fanotify/mmap-cat.c, built
#   REQUIRE_DROP         1 (default): fail unless A's L1 mark drops, without which step 1 tests
#                        nothing; 0 only reports it, for a build that never drops such a mark
set -u
. "$(dirname "$0")/lib.sh"
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
ND="${NYDUSD:-./target/release/nydusd}"
R="${ROOT:-/var/tmp/disarm-safety}"
REQUIRE_DROP="${REQUIRE_DROP:-1}"
CARGO="${CARGO:-cargo}"

# procs <pattern>: pids whose command line contains <pattern>. Reads /proc directly, because the
# test guests ship no procps tools.
procs() {
  local f pid cmd
  for f in /proc/[0-9]*/cmdline; do
    pid=${f#/proc/}; pid=${pid%/cmdline}
    [ "$pid" = "$$" ] && continue
    cmd=$( { tr '\0' ' ' <"$f"; } 2>/dev/null) || continue
    case "$cmd" in *"$1"*) echo "$pid" ;; esac
  done
}
# kill_procs <pattern>: send SIGTERM to every process procs() finds.
kill_procs() {
  local pid
  for pid in $(procs "$1"); do kill "$pid" 2>/dev/null || true; done
}
stop_all() {
  for m in "$R"/*/mnt-*; do umount "$m" 2>/dev/null; done
  kill_procs "singleton --config $R/"
  sleep 1
}
fail() {
  echo "FAIL: $*"
  for l in "$R"/*/log-*; do [ -f "$l" ] && { echo "--- $l"; tail -15 "$l"; }; done
  echo "==== DISARM SAFETY: FAIL ===="
  stop_all
  exit 1
}

stop_all
rm -rf "$R"
mkdir -p "$R"
PAGE=$(sed -n 's/^KernelPageSize: *\([0-9]*\) kB/\1/p' /proc/self/smaps | head -1)
echo "host page size: ${PAGE:-?} KiB"

# Layers as directories; L1's files end inside, at and past 4K boundaries, so its chunks of
# different fates sit next to each other, several to a 16K or 64K page.
mkdir -p "$R/l1" "$R/l2a" "$R/l2b"
for i in $(seq 0 47); do head -c $(((i * 2731) % 9000 + 1)) /dev/urandom > "$R/l1/f$i"; done
head -c 300000 /dev/urandom > "$R/l1/big0"
head -c 200001 /dev/urandom > "$R/l1/big1"
head -c 5000 /dev/urandom > "$R/l1/dup0"
cp "$R/l1/dup0" "$R/l1/dup1"
for i in $(seq 0 4 47); do : > "$R/l2a/.wh.f$i"; done
: > "$R/l2a/.wh.big0"
for i in $(seq 2 4 47); do : > "$R/l2b/.wh.f$i"; done
: > "$R/l2b/.wh.dup1"
for i in $(seq 1 4 47); do
  head -c 777 /dev/urandom > "$R/l2a/f$i"
  head -c 1234 /dev/urandom > "$R/l2b/f$i"
done
# The trees each image must show.
for img in A B C; do mkdir -p "$R/want-$img"; cp -p "$R"/l1/* "$R/want-$img/"; done
for x in a b; do
  W="$R/want-$(echo $x | tr ab AB)"
  for f in "$R/l2$x"/.wh.*; do n=$(basename "$f"); rm -f "$W/${n#.wh.}"; done
  for f in "$R/l2$x"/f*; do cp -p "$f" "$W/"; done
done
for img in A B C; do echo "image $img: $(ls "$R/want-$img" | wc -l) files"; done
for l in l1 l2a l2b; do tar -C "$R/$l" -cf "$R/$l.tar" . || fail "tar $l"; done

# check <image> <mountpoint> <pass name>: every file of the image, in full, by every reader.
check() {
  local want="$R/want-$1" mnt=$2 what=$3 bad=0 f mode
  [ "$(ls "$mnt" | sort)" = "$(ls "$want" | sort)" ] || fail "$what: file list of image $1 differs"
  for mode in cat dd mmap willneed; do
    case $mode in
      mmap | willneed) [ -n "${MMAP_CAT:-}" ] || continue ;;
    esac
    sync && echo 3 > /proc/sys/vm/drop_caches
    for f in $(ls "$want"); do
      case $mode in
        cat) cat "$mnt/$f" ;;
        dd) dd if="$mnt/$f" bs=16M 2>/dev/null ;;
        mmap) "$MMAP_CAT" "$mnt/$f" ;;
        willneed) "$MMAP_CAT" -w "$mnt/$f" ;;
      esac > "$R/got" 2>/dev/null
      if ! cmp -s "$R/got" "$want/$f"; then
        echo "$what ($mode): $f of image $1 differs or failed to read:"
        cmp -l "$R/got" "$want/$f" 2>&1 | head -3
        bad=1
      fi
    done
  done
  [ "$bad" = 0 ] || fail "$what: image $1 read back wrong"
  echo "$what: image $1 intact ($(ls "$want" | wc -l) files)"
}

# start <name> <bootstrap>: a daemon over the shared cache, mounted at mnt-<name>.
start() {
  local n=$1 s="$D/stage-$1"
  rm -rf "$s"; mkdir -p "$s" "$D/mnt-$n"
  cp "$2" "$s/bootstrap"
  cat > "$D/cfg-$n.json" <<EOF
{ "blobs": [ { "type":"bootstrap","id":"b-$n","domain_id":"d-$n","config":{
  "id":"f-$n","backend_type":"localfs","backend_config":{"dir":"$D/backend"},
  "cache_type":"fanotify","cache_config":{"work_dir":"$D/cache"},
  "metadata_path":"$s/bootstrap" }}]}
EOF
  "$ND" singleton --config "$D/cfg-$n.json" --fanotify "$s" --fanotify-mountpoint "$D/mnt-$n" \
    --fanotify-threads 2 --log-level info >> "$D/log-$n" 2>&1 &
  for _ in $(seq 120); do grep -q " $D/mnt-$n erofs " /proc/mounts && return; sleep 1; done
  fail "image $n: EROFS not mounted"
}
stop() {
  umount "$D/mnt-$1" || fail "umount $1"
  kill_procs "singleton --config $D/cfg-$1.json"
  for _ in $(seq 30); do [ -n "$(procs "singleton --config $D/cfg-$1.json")" ] || return; sleep 1; done
  fail "daemon $1 did not exit"
}
# marked <name>: whether daemon <name>'s fanotify groups hold a mark on the L1 cache file.
marked() {
  local pid fd ino
  pid=$(procs "singleton --config $D/cfg-$1.json" | head -1)
  [ -n "$pid" ] || fail "daemon $1 is not running"
  ino=$(printf '%x' "$(stat -c %i "$D/cache/$L1.blob.data")")
  for fd in /proc/"$pid"/fd/*; do
    [ "$(readlink "$fd")" = "anon_inode:[fanotify]" ] || continue
    grep -q "^fanotify ino:$ino .*mask:100000 " /proc/"$pid"/fdinfo/"${fd##*/}" && return 0
  done
  return 1
}
blocks() { stat -c %b "$D/cache/$L1.blob.data"; }

build_native() {
  local l
  for l in l1 l2a l2b; do
    mkdir -p "$D/o-$l"
    "$NI" create --type tar-rafs --fs-version 6 --compressor none --chunk-size 0x1000 \
      -B "$D/boot-$l" -D "$D/o-$l" "$R/$l.tar" >/dev/null 2>&1 || fail "nydus-image create $l"
    cp "$D/o-$l"/* "$D/backend/"
  done
  L1=$(ls "$D/o-l1")
  local a b
  a=$(ls "$D/o-l2a"); b=$(ls "$D/o-l2b")
  "$NI" merge -B "$D/boot-A" --blob-digests "$L1,$a" "$D/boot-l1" "$D/boot-l2a" >/dev/null 2>&1 || fail "merge A"
  "$NI" merge -B "$D/boot-B" --blob-digests "$L1,$b" "$D/boot-l1" "$D/boot-l2b" >/dev/null 2>&1 || fail "merge B"
  "$NI" merge -B "$D/boot-C" --blob-digests "$L1" "$D/boot-l1" >/dev/null 2>&1 || fail "merge C"
}
build_zran() {
  local l b
  for l in l1 l2a l2b; do
    gzip -c "$R/$l.tar" > "$D/$l.tar.gz"
    eval "DG_$l=$(sha256sum "$D/$l.tar.gz" | awk '{print $1}')"
    mkdir -p "$D/o-$l"
    b=$("$NI" create --type targz-ref --fs-version 6 -D "$D/o-$l" "$D/$l.tar.gz" 2>&1 |
      sed -n 's/^meta blob path: //p')
    [ -f "$b" ] || fail "nydus-image create $l"
    eval "BT_$l=$b"
    cp "$D/$l.tar.gz" "$D/backend/$(eval echo \$DG_$l)"
    cp $(ls "$D/o-$l"/* | grep -v "$b") "$D/backend/"
  done
  L1=$DG_l1
  # shellcheck disable=SC2154
  "$NI" merge -B "$D/boot-A" --original-blob-ids "$DG_l1,$DG_l2a" "$BT_l1" "$BT_l2a" >/dev/null 2>&1 || fail "merge A"
  "$NI" merge -B "$D/boot-B" --original-blob-ids "$DG_l1,$DG_l2b" "$BT_l1" "$BT_l2b" >/dev/null 2>&1 || fail "merge B"
  "$NI" merge -B "$D/boot-C" --original-blob-ids "$DG_l1" "$BT_l1" >/dev/null 2>&1 || fail "merge C"
}

DROPS=""
for FORMAT in native zran; do
  echo; echo "======== $FORMAT ========"
  D="$R/$FORMAT"
  mkdir -p "$D/backend" "$D/cache"
  "build_$FORMAT"
  for img in A B C; do
    "$NI" check -B "$D/boot-$img" --blob-dir "$D/backend" >/dev/null || fail "nydus-image check $img"
  done

  # 1. A completes everything it references in L1.
  start A "$D/boot-A"
  marked A || fail "A did not mark L1, which nothing has filled yet"
  check A "$D/mnt-A" "$FORMAT/1 A cold"
  dropped=no
  for _ in $(seq 30); do marked A || { dropped=yes; break; }; sleep 1; done
  echo "$FORMAT/1: A's L1 mark dropped: $dropped; L1 cache blocks after A: $(blocks)"
  DROPS="$DROPS $FORMAT=$dropped"
  [ "$dropped" = yes ] || [ "$REQUIRE_DROP" = 0 ] || fail "A's L1 mark never dropped"
  check A "$D/mnt-A" "$FORMAT/1 A after the drop"

  # 2. B attaches to the cache A left holes in, while A is mounted.
  before=$(blocks)
  start B "$D/boot-B"
  marked B || fail "B did not mark L1, whose chunks only B uses are unfilled"
  check B "$D/mnt-B" "$FORMAT/2 B"
  [ "$(blocks)" -gt "$before" ] || fail "B filled nothing into L1: the case is vacuous"
  check A "$D/mnt-A" "$FORMAT/2 A beside B"

  # 3. A and B gone; C needs the chunks no one has filled.
  stop A; stop B
  before=$(blocks)
  start C "$D/boot-C"
  marked C || fail "C did not mark L1, whose replaced chunks are unfilled"
  check C "$D/mnt-C" "$FORMAT/3 C"
  [ "$(blocks)" -gt "$before" ] || fail "C filled nothing into L1: the case is vacuous"

  # 4. A again, on the cache C completed.
  start A "$D/boot-A"
  check A "$D/mnt-A" "$FORMAT/4 A restarted"
  stop A; stop C

  for l in "$D"/log-*; do grep -q "fanotify" "$l" || fail "$l logged nothing: the denial check below would be vacuous"; done
  if grep -E "no digest|failed to serve pre-content" "$D"/log-*; then
    fail "$FORMAT: events were denied"
  fi
done
echo; echo "======== snapshotter ========"
E="$R/e2e"
mkdir -p "$E/blobs"
cp "$R/native/backend"/* "$E/blobs/"
for img in A B C; do cp "$R/native/boot-$img" "$E/"; cp -a "$R/want-$img" "$E/"; done
ls "$R/native/o-l1" > "$E/L1"
NYDUS_IMAGE=$(realpath "$NI") NYDUS_E2E_ROOT="$E" NYDUS_E2E_REQUIRE_DROP="$REQUIRE_DROP" \
  run_one_test "the snapshotter read an image wrong" \
  "$CARGO" test -p nydus-snapshotter --lib daemon::e2e_tests::images_sharing_a_disarmed_blob_read_intact \
  -- --ignored --exact --nocapture
grep " $R/" /proc/self/mounts && fail "mount still present under $R"
echo "==== DISARM SAFETY: PASS (page size ${PAGE:-?} KiB; L1 mark dropped:$DROPS) ===="
