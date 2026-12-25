#!/usr/bin/env bash
# Runs the fuzz targets one after the other and prints a table at the end. See tests/README.md.
#
#   fuzz/run.sh smoke [target...]   a fixed number of runs per target, a fresh corpus, seed 1.
#                                   Repeatable. Needs the seeds (make fuzz-seeds).
#   fuzz/run.sh long  [target...]   a fixed time per target, on the kept corpus in fuzz/corpus.
#
# Environment:
#   FUZZ_RUNS      runs per target in smoke mode (default 20000)
#   FUZZ_SECONDS   seconds per target in long mode (default 300)
#   FUZZ_MAX_LEN   longest input in bytes (default 65536)
#   FUZZ_TIMEOUT   seconds before one input counts as a hang (default 10)
#   FUZZ_QUIET     non-empty: a failure prints the target and exit code only, and its log goes to
#                  fuzz/artifacts/<target>/fuzz.log. CI sets it, because its job log is public.
#   FUZZ_SEED      libFuzzer seed in long mode (default 1). The weekly workflow sets it from the
#                  date, so each week explores differently. Smoke mode always uses 1.
#
# Exit code: 0 when no target crashed, hung or ran out of memory, 1 otherwise. A crash leaves its
# input in fuzz/artifacts/<target>/. Nothing here touches the network.
set -uo pipefail

cd "$(dirname "$0")"

mode=${1:-}
case "$mode" in
  smoke | long) shift ;;
  *) echo "usage: fuzz/run.sh smoke|long [target...]" >&2; exit 2 ;;
esac

cargo fuzz --version >/dev/null 2>&1 || {
  echo "cargo-fuzz is not installed. Run: cargo install --locked cargo-fuzz --version 0.13.2" >&2
  exit 2
}

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  while IFS= read -r t; do targets+=("$t"); done < <(cargo fuzz list)
fi

runs=${FUZZ_RUNS:-20000}
seconds=${FUZZ_SECONDS:-300}
max_len=${FUZZ_MAX_LEN:-65536}
timeout=${FUZZ_TIMEOUT:-10}
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

status=0
rows=()
for t in "${targets[@]}"; do
  seeds="seeds/$t"
  mkdir -p "$seeds"
  if [ "$mode" = smoke ]; then
    corpus=$(mktemp -d)
    limit=(-runs="$runs")
    seed=1
  else
    seed=${FUZZ_SEED:-1}
    corpus="corpus/$t"
    mkdir -p "$corpus"
    limit=(-max_total_time="$seconds")
  fi
  echo "== $t ($mode, seed $seed)" >&2
  log="$logs/$t.log"
  cargo fuzz run "$t" "$corpus" "$seeds" -- \
    "${limit[@]}" -seed="$seed" -timeout="$timeout" -rss_limit_mb=2048 -max_len="$max_len" \
    -print_final_stats=1 >"$log" 2>&1
  code=$?
  # The last status line of libFuzzer: "#N DONE cov: C ft: F corp: K/..." or "#N pulse ...".
  line=$(grep -E '^#[0-9]+[[:space:]]+(DONE|pulse|REDUCE|NEW|INITED)' "$log" | tail -1)
  execs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log" | tail -1)
  cov=$(printf '%s' "$line" | sed -n 's/.*cov: \([0-9]*\).*/\1/p')
  ft=$(printf '%s' "$line" | sed -n 's/.*ft: \([0-9]*\).*/\1/p')
  corp=$(printf '%s' "$line" | sed -n 's/.*corp: \([0-9]*\).*/\1/p')
  result=ok
  if [ "$code" -ne 0 ]; then
    result="FAIL($code)"
    status=1
    if [ -n "${FUZZ_QUIET:-}" ]; then
      echo "---- $t failed (exit $code)" >&2
      mkdir -p "artifacts/$t" && cp "$log" "artifacts/$t/fuzz.log"
    else
      echo "---- $t failed (exit $code). What the fuzzer said:" >&2
      grep -E -A3 'panicked at|ERROR: (libFuzzer|AddressSanitizer)|timeout|out-of-memory|Failing input|^	artifacts/' "$log" | cut -c1-300 | head -30 >&2
    fi
  fi
  rows+=("$t|${execs:-?}|${cov:-?}|${ft:-?}|${corp:-?}|$result")
  [ "$mode" = smoke ] && rm -rf "$corpus"
done

echo
printf '%-18s %12s %8s %8s %8s  %s\n' target executions cov ft corpus result
for r in "${rows[@]}"; do
  IFS='|' read -r a b c d e f <<<"$r"
  printf '%-18s %12s %8s %8s %8s  %s\n' "$a" "$b" "$c" "$d" "$e" "$f"
done
exit "$status"
