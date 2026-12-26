#!/usr/bin/env bash
# List upstream pull requests that docs/upstream-tracking.md does not cover: merged into the given
# branches of dragonflyoss/nydus (default: main), not by dependabot, and not in an "Upstream" column.
#
# Usage: misc/upstream-untracked.sh [branch...]      needs an authenticated gh
set -euo pipefail
cd "$(dirname "$0")/.."

# The first table column only: other text may name a pull request that is not handled yet.
tracked=$(awk -F'|' '/^\| *#[0-9]/ { print $2 }' docs/upstream-tracking.md | grep -oE '[0-9]+' | sort -u)

for branch in "${@:-main}"; do
  # shortcut: the newest 1000 merges per branch, page through the API once a branch has more.
  prs=$(gh pr list -R dragonflyoss/nydus --state merged --base "$branch" --limit 1000 \
    --json number,title,mergedAt,author)
  if [ "$(jq length <<<"$prs")" -eq 0 ]; then
    echo "no merged pull requests found for upstream branch '$branch'" >&2
    exit 1
  fi
  jq -r --arg tracked "$tracked" '
    ($tracked | split("\n")) as $t
    | sort_by(.mergedAt)[]
    | select(.author.login != "app/dependabot" and (.number | tostring | IN($t[]) | not))
    | "#\(.number)\t\(.mergedAt[:10])\t\(.title)"' <<<"$prs"
done
