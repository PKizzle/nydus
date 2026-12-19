# Sourced by the scripts in this directory.

# Runs one test command and fails unless exactly one test ran and passed. A test filter that
# matches nothing (a renamed or moved test) exits 0 with "0 passed", so the exit code alone
# proves nothing. Calls the script's own fail() when it has one, so its cleanup still runs.
run_one_test() { # <what failed> <test command...>
  local what=$1 log
  shift
  log=$(mktemp)
  "$@" 2>&1 | tee "$log"
  if ! grep -q "test result: ok. 1 passed" "$log"; then
    rm -f "$log"
    if declare -F fail >/dev/null; then fail "$what (or it did not run)"; fi
    echo "FAIL: $what (or it did not run)"
    exit 1
  fi
  rm -f "$log"
}
