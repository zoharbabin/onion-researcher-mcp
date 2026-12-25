#!/usr/bin/env bash
# Known-false cases: run.sh must FAIL when isolation is broken on purpose.
# Same compose project as run.sh (LEAK_PROJECT, see lib.sh), never the default one.
#
# Each override must fail the check it breaks, named here with the exact text run.sh prints.
# A failure of the stack or of the test itself (`FAIL cannot ...`) proves nothing and is refused.
set -u
. "$(dirname "$0")/lib.sh"

# want <override>: the FAIL lines (extended regex) of which at least one must appear.
want() {
  case "$1" in
    */bad-probe-egress.yaml) echo '^FAIL no TCP route to a public IPv4' ;;
    */bad-mcp-egress.yaml)   echo '^FAIL mcp network mode is none|^FAIL mcp route check' ;;
    *)                       echo '^$no override named in negative.sh$' ;;
  esac
}

status=0
for override in tests/leak/bad-probe-egress.yaml tests/leak/bad-mcp-egress.yaml; do
  # Recreate containers so the changed network set applies.
  LEAK_EXTRA_COMPOSE="$override" dc down -v --remove-orphans >/dev/null 2>&1
  out=$(LEAK_EXTRA_COMPOSE="$override" tests/leak/run.sh 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "FAIL leak check passed with $override (it must fail)"
    status=1
  elif printf '%s\n' "$out" | grep -q '^FAIL cannot'; then
    echo "FAIL leak check with $override hit a setup problem, so it proves nothing: $(printf '%s\n' "$out" | grep '^FAIL cannot' | head -n 1)"
    status=1
  elif ! printf '%s\n' "$out" | grep -Eq "$(want "$override")"; then
    echo "FAIL leak check failed with $override, but not on the check it breaks ($(want "$override"))"
    status=1
  else
    echo "ok   leak check fails with $override"
  fi
  LEAK_EXTRA_COMPOSE="$override" dc down -v --remove-orphans >/dev/null 2>&1
done
exit "$status"
