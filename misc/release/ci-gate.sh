#!/usr/bin/env bash
# Refuses a release whose commit has not passed CI. Waits for the CI runs on <sha> to finish, then
# fails unless "Smoke Test" succeeded on it and none of the other gating workflows that ran on it
# failed. A run of any event counts (push to a branch, or the pull request whose head it is).
#
# Usage: ci-gate.sh <sha>. Needs GH_TOKEN and GITHUB_REPOSITORY.
# CI_GATE_TIMEOUT (seconds, default 3 h) bounds the wait; CI_GATE_NO_RUN_GRACE (default 15 min) is
# how long to wait for a required workflow that has no run on <sha> at all.
set -euo pipefail

sha=${1:?usage: ci-gate.sh <sha>}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
required=("Smoke Test")
optional=("Fanotify VM" "musl-static")
start=$(date +%s)
deadline=$((start + ${CI_GATE_TIMEOUT:-10800}))
grace=$((start + ${CI_GATE_NO_RUN_GRACE:-900}))

# Prints ok, wait, none or fail for one workflow on $sha.
state() {
  jq -r --arg w "$1" '
    [.[] | select(.workflowName == $w)] as $r
    | if ($r | length) == 0 then "none"
      elif any($r[]; .conclusion == "success") then "ok"
      elif any($r[]; .status != "completed") then "wait"
      else "fail" end' <<<"$runs"
}

while :; do
  runs=$(gh run list -R "$repo" --commit "$sha" --limit 100 \
    --json workflowName,status,conclusion)
  pending=0
  for w in "${required[@]}"; do
    case $(state "$w") in
      ok) ;;
      # A run cancelled by a newer push to the branch lands here too.
      fail) echo "::error::$w did not pass on $sha. Re-run it, or run it on the tag (gh workflow run smoke.yml --ref <tag>), then re-run this job."
            exit 1 ;;
      none) if [ "$(date +%s)" -ge "$grace" ]; then
              echo "::error::$w never ran on $sha. Run it on the tag (gh workflow run smoke.yml --ref <tag>), then re-run this job."
              exit 1
            fi
            pending=1 ;;
      wait) pending=1 ;;
    esac
  done
  for w in "${optional[@]}"; do
    case $(state "$w") in
      fail) echo "::error::$w failed on $sha"; exit 1 ;;
      wait) pending=1 ;;
    esac
  done
  if [ "$pending" = 0 ]; then
    echo "CI passed on $sha"
    exit 0
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "::error::CI on $sha did not finish in time"
    exit 1
  fi
  sleep 60
done
