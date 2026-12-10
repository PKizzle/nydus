#!/usr/bin/env bash
# overlayfs upper directory reused over a different image.
# overlayfs records a copied-up file's origin as the lower filesystem's uuid plus its EROFS file
# handle (a nid), and resolves it again on the next mount. Two images whose nids name different
# files must therefore carry different uuids, or a kept upper directory resolves origins into
# the wrong image: ESTALE (index=on) or a copied-up file missing from readdir (xino=on).
# Builds images A and B whose nids shift by one file, exports both with `nydus-image export
# --block`, copies files up over A and remounts the same upper over B. With each option set the
# second mount must either show A's copied-up files and B's untouched one, or be refused.
set -u

# Requirements: Linux with EROFS + overlayfs, run as root (mount(2), loop devices), ROOT on a fs
# with trusted xattrs (not tmpfs on older kernels). Override via env, e.g. NYDUS_IMAGE=...
# ROOT=... BLOCK_SIZE=16384
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ROOT="${ROOT:-/var/tmp/overlay-upper-reuse}"
BLOCK_SIZE="${BLOCK_SIZE:-4096}"

step() { echo; echo "### $* ###"; }
cleanup() {
  sudo umount "$ROOT/merged" 2>/dev/null
  sudo umount "$ROOT/mA" "$ROOT/mB" 2>/dev/null
}
fail() { echo "FAIL: $*"; cleanup; echo; echo "==== OVERLAY UPPER REUSE: FAIL ===="; exit 1; }
uuid() { od -An -tx1 -j 1072 -N16 "$1" | tr -d ' \n'; }

step "reset dirs"
cleanup
rm -rf "$ROOT"
mkdir -p "$ROOT"/{A/data,B/data,oA,oB,mA,mB,merged}

step "build images (B has an extra entry sorted first, so every nid names another file)"
for f in f1 f2 f3; do echo "A-$f" > "$ROOT/A/data/$f"; done
for f in f0 f1 f2; do echo "B-$f" > "$ROOT/B/data/$f"; done
for i in A B; do
  "$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" \
    -B "$ROOT/o$i/bootstrap" -D "$ROOT/o$i" "$ROOT/$i" >/dev/null || fail "nydus-image create $i"
  "$NI" check -B "$ROOT/o$i/bootstrap" --blob-dir "$ROOT/o$i" >/dev/null || fail "nydus-image check $i"
  "$NI" export --block --bootstrap "$ROOT/o$i/bootstrap" --localfs-dir "$ROOT/o$i" \
    --output "$ROOT/$i.img" >/dev/null || fail "nydus-image export --block $i"
  sudo mount -t erofs -o loop,ro "$ROOT/$i.img" "$ROOT/m$i" || fail "EROFS loop mount $i"
done

check_case() { # <overlay options>
  local opts=$1 upper="$ROOT/upper-$1" work="$ROOT/work-$1" got want
  step "options [${opts:-defaults}]"
  mkdir -p "$upper" "$work"
  sudo mount -t overlay overlay \
    -o "lowerdir=$ROOT/mA,upperdir=$upper,workdir=$work${opts:+,$opts}" "$ROOT/merged" \
    || fail "[$opts] overlay mount over A"
  chmod 600 "$ROOT/merged/data/f1" && echo appended >> "$ROOT/merged/data/f2" \
    || fail "[$opts] copy-up over A"
  sudo umount "$ROOT/merged"
  if ! sudo mount -t overlay overlay \
    -o "lowerdir=$ROOT/mB,upperdir=$upper,workdir=$work${opts:+,$opts}" "$ROOT/merged" 2>&1; then
    echo "[$opts] remount over B refused (upper belongs to another lower)"
    return
  fi
  got=$(cd "$ROOT/merged/data" && ls 2>&1 | tr '\n' ' '; for f in *; do printf '%s=' "$f"; cat "$f" 2>&1 | tr '\n' '|'; echo; done)
  sudo umount "$ROOT/merged"
  want="f0 f1 f2 f0=B-f0|
f1=A-f1|
f2=A-f2|appended|"
  echo "$got"
  [ "$got" = "$want" ] || fail "[$opts] wrong view over B, want: $(echo "$want" | tr '\n' ' ')"
}
check_case ""
check_case "xino=on"
check_case "index=on"

step "superblock uuids"
UA=$(uuid "$ROOT/A.img"); UB=$(uuid "$ROOT/B.img")
echo "uuid A $UA, B $UB"
[ "$UA" != "$UB" ] || fail "images A and B share uuid $UA"
[ "$UA" != "00000000000000000000000000000000" ] || fail "all-zero uuid"
# The same input must still give a byte-identical bootstrap.
"$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" \
  -B "$ROOT/oA/bootstrap.again" -D "$ROOT/oA" "$ROOT/A" >/dev/null || fail "nydus-image create A again"
cmp -s "$ROOT/oA/bootstrap" "$ROOT/oA/bootstrap.again" || fail "rebuilding A changed its bootstrap"

cleanup
echo; echo "==== OVERLAY UPPER REUSE: PASS ===="
