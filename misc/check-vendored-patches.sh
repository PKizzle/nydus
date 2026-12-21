#!/usr/bin/env bash
# Fails unless every [patch.crates-io] entry in Cargo.toml is in use. A dependency bump that
# moves past a vendored version makes cargo drop the patch without an error: Cargo.lock gains a
# [[patch.unused]] entry and the build uses the unpatched crates.io copy. A second copy of a
# patched crate from another source (a git dependency) is not redirected either.
#
# Checks that Cargo.lock has no [[patch.unused]] entry, and that every resolved package named
# like a patched crate is the third_party/ copy. `cargo tree -i` cannot do the second check: it
# refuses to run when two copies exist, which is the case it has to catch.
set -euo pipefail
cd "$(dirname "$0")/.."

if grep -q '^\[\[patch.unused\]\]' Cargo.lock; then
  grep -A3 '^\[\[patch.unused\]\]' Cargo.lock
  echo "FAIL: Cargo.lock lists an unused patch"
  exit 1
fi

meta=$(mktemp)
trap 'rm -f "$meta"' EXIT
cargo metadata --locked --format-version 1 > "$meta"
python3 - "$meta" <<'EOF'
import json, os, sys, tomllib

patches = tomllib.load(open("Cargo.toml", "rb"))["patch"]["crates-io"]
packages = json.load(open(sys.argv[1]))["packages"]
failed = not patches
for name, spec in sorted(patches.items()):
    vendored = os.path.realpath(spec["path"])
    found = [p for p in packages if p["name"] == name]
    if not found:
        print(f"FAIL: {name} is patched but not in the dependency graph")
        failed = True
    for p in found:
        where = os.path.dirname(os.path.realpath(p["manifest_path"]))
        ok = where == vendored
        print(f"{name} {p['version']}: {p['source'] or os.path.relpath(where)}: {'ok' if ok else 'FAIL: not the vendored copy'}")
        failed |= not ok
sys.exit(failed)
EOF
echo "OK: every vendored patch is in use"
