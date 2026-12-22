#!/usr/bin/env bash
# Prints "true" when <tag> should be marked latest: a stable vX.Y.Z tag that is the highest such
# tag in <remote> (default: origin). A prerelease or a patch to an older line prints "false", so
# it never takes `latest` (GitHub release, image tag) away from the newest release.
set -euo pipefail

tag=${1:?usage: is-latest.sh <tag> [remote]}
remote=${2:-origin}
stable='^v[0-9]+\.[0-9]+\.[0-9]+$'

if ! [[ $tag =~ $stable ]]; then
  echo false
  exit 0
fi
highest=$(git ls-remote --tags --refs "$remote" | sed 's#.*refs/tags/##' |
  grep -E "$stable" | sort -V | tail -n1)
[ "$tag" = "$highest" ] && echo true || echo false
