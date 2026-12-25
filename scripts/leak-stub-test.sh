#!/usr/bin/env bash
# Runs tests/leak/run.sh and negative.sh against a fake `docker` that logs every call and gives
# canned answers. No Docker, no network. Shows that the suite:
#   - only calls compose with `-p onion-researcher-ltest` and only reads networks of that project,
#   - prints an ok line for every check when the fake stack is clean,
#   - ends with `down -v` on every way out of run.sh and pcap.sh, also after a failed start, an
#     unhealthy `net`, a missing `net` and a TERM during the health wait,
#   - tries the Arti greeting and the canary fetch a fixed number of times, no more and no fewer,
#   - refuses a LEAK_PROJECT that could be a dev stack before any docker call,
#   - accepts a known-false override only when it fails the check it breaks, and rejects a stack
#     that did not start, an unreadable gateway and a failure of another check.
# Then it breaks the scripts (mutants) and requires this test to notice each one.
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0

mkdir -p "$tmp/bin"
# A sleep that does nothing, unless a case needs time to pass (a TERM during a wait).
cat >"$tmp/bin/sleep" <<'SH'
#!/bin/sh
[ -z "${FAKE_SLEEP_REAL:-}" ] || exec /bin/sleep 0.2
exit 0
SH
cat >"$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1" in
  compose)
    shift; all="$*"
    [ -z "${FAKE_IGNORE_OVERRIDE:-}" ] || all=${all//bad-/x-}
    while [ $# -gt 0 ]; do case "$1" in -p|-f) shift 2 ;; *) break ;; esac; done
    sub=$1; shift
    case "$sub" in
      up) [ -z "${FAKE_UP_FAIL:-}" ] || exit 1 ;;
      create) case "$all" in *bad-mcp-egress*) [ -n "${FAKE_NO_MODE_BREAK:-}" ] || echo default >"$FAKE_STATE/mode" ;; esac ;;
      ps) [ -n "${FAKE_NO_NET:-}" ] || echo abc123 ;;
      run)
        case "$*" in
          *"selftest --route-only"*)
            case "$all" in *bad-mcp-egress*) [ -n "${FAKE_NO_ROUTE_BREAK:-}" ] && echo "route check: ok" || echo "route check: FAILED" ;; *) echo "route check: ok" ;; esac ;;
          *selftest*)
            n=$(cat "$FAKE_STATE/selftest" 2>/dev/null || echo 0); echo $((n + 1)) >"$FAKE_STATE/selftest"
            [ "$n" -ge "${FAKE_SELFTEST_FAILS:-0}" ] || exit 1 ;;
          *printf*)
            n=$(cat "$FAKE_STATE/greeting" 2>/dev/null || echo 0); echo $((n + 1)) >"$FAKE_STATE/greeting"
            if [ -z "${FAKE_BAD_GREETING:-}" ] && [ "$n" -ge "${FAKE_GREETING_AFTER:-0}" ]; then echo 0500; else echo junk; fi ;;
          *1.1.1.1*|*8.8.8.8*) case "$all" in *bad-probe-egress*) exit 0 ;; *) exit 1 ;; esac ;;
          *) exit 1 ;;
        esac ;;
    esac ;;
  network)
    case "$*" in
      *Gateway*) case "$3" in *tor-ext) [ -n "${FAKE_NO_GW:-}" ] || echo 172.22.0.1 ;; esac ;;
      *Containers*) echo "arti net " ;;
      *.Id*) echo 0123456789abcdef ;;
    esac ;;
  inspect)
    case "$*" in
      # An empty container id is an error for the real docker too.
      *Health*) [ -n "${!#}" ] || exit 1; [ -z "${FAKE_UNHEALTHY:-}" ] && echo healthy || echo starting ;;
      *) cat "$FAKE_STATE/mode" 2>/dev/null || echo none ;;
    esac ;;
esac
exit 0
SH
chmod +x "$tmp/bin/sleep" "$tmp/bin/docker"

# sc <leak root> <script> [VAR=value ...]: runs it under the fake. Sets out, rc and log.
sc() {
  local root=$1 script=$2; shift 2
  log=$tmp/$tag.log; state=$tmp/$tag.state; rm -rf "$log" "$state"; mkdir -p "$state"
  out=$(env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_STATE="$state" "$@" "$root/tests/leak/$script" 2>&1)
  rc=$?
  [ -f "$log" ] || : >"$log"
}

# chk <name> <status>: a non-zero status means the case was not shown.
problems=0
chk() { if [ "$2" != 0 ]; then echo "  not shown: $1"; problems=$((problems + 1)); fi; }
yes() { [ "$1" = "$2" ] && echo 0 || echo 1; }

cnt() { cat "$state/$1" 2>/dev/null || echo 0; }
last_down() { tail -n 1 "$log" | grep -q '^compose -p onion-researcher-ltest .* down -v --remove-orphans$'; }

# audit <name> [pcap]: what the fake logged in the last run. pcap.sh also builds, runs and removes
# its own capture containers, so the "only" rule is relaxed and their names are checked instead.
audit() {
  chk "$1: every compose call is -p onion-researcher-ltest" \
    "$(awk '$1=="compose" && ($2!="-p" || $3!="onion-researcher-ltest") {b=1} END {exit b}' "$log"; echo $?)"
  chk "$1: only networks of the project are read" \
    "$(awk '$1=="network" && $3 !~ /^onion-researcher-ltest_/ {b=1} END {exit b}' "$log"; echo $?)"
  if [ "${2:-}" = pcap ]; then
    chk "$1: only capture containers of the project are removed or stopped" \
      "$(awk '($1=="rm" || $1=="stop") && $0 !~ /onion-researcher-ltest-pcap-(int|ext)/ {b=1} END {exit b}' "$log"; echo $?)"
  else
    chk "$1: only compose, network and inspect calls" \
      "$(awk '$1!="compose" && $1!="network" && $1!="inspect" {b=1} END {exit b}' "$log"; echo $?)"
  fi
  chk "$1: the name of a dev stack is not in the log" \
    "$(grep -qE 'onion-researcher([ _]|-(arti|net|mcp))' "$log"; yes $? 1)"
}

# suite <root>: every case against the copy of the scripts under <root>. Sets problems.
suite() {
  local r=$1 oks bad s
  problems=0
  tag=$(basename "$r")

  sc "$r" run.sh
  oks=$(printf '%s\n' "$out" | grep -c '^ok ')
  chk "clean stack: run.sh exits 0" "$rc"
  chk "clean stack: 11 ok lines (got $oks)" "$(yes "$oks" 11)"
  audit run.sh
  chk "clean stack: the last call is a down -v (the exit trap)" \
    "$(tail -n 1 "$log" | grep -q '^compose -p onion-researcher-ltest .* down -v'; echo $?)"

  sc "$r" run.sh FAKE_UP_FAIL=1
  chk "a stack that did not start is still removed" \
    "$([ "$rc" != 0 ] && tail -n 1 "$log" | grep -q '^compose -p onion-researcher-ltest .* down -v'; echo $?)"

  # The greeting is asked for 30 times: the 30th try passes, the 31st would be too late.
  sc "$r" run.sh FAKE_GREETING_AFTER=3
  chk "a greeting that comes on the 4th try passes" "$rc"
  sc "$r" run.sh FAKE_GREETING_AFTER=29
  chk "a greeting that comes on the 30th try passes" "$rc"
  sc "$r" run.sh FAKE_GREETING_AFTER=30
  chk "a greeting that comes on the 31st try fails" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL arti answers a SOCKS5 greeting'; echo $?)"
  chk "a greeting that never comes is asked for 30 times" "$(yes "$(cnt greeting)" 30)"
  sc "$r" run.sh FAKE_BAD_GREETING=1
  chk "a greeting that never comes fails" "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL arti answers a SOCKS5 greeting'; echo $?)"

  # The canary fetch (ONION_LIVE=1) is tried 4 times: the 4th try passes, the 5th would be too late.
  # Stopping at the first success also counts: 1 call when it works at once.
  sc "$r" run.sh ONION_LIVE=1 FAKE_SELFTEST_FAILS=0
  chk "a canary fetch that works at once: ok, 1 call (got $(cnt selftest))" \
    "$(printf '%s\n' "$out" | grep -q '^ok   mcp selftest fetches the canary' && [ "$(cnt selftest)" = 1 ]; echo $?)"
  sc "$r" run.sh ONION_LIVE=1 FAKE_SELFTEST_FAILS=2
  chk "a canary fetch that works on the 3rd try: ok, 3 calls (got $(cnt selftest))" \
    "$(printf '%s\n' "$out" | grep -q '^ok   mcp selftest fetches the canary' && [ "$(cnt selftest)" = 3 ]; echo $?)"
  sc "$r" run.sh ONION_LIVE=1 FAKE_SELFTEST_FAILS=3
  chk "a canary fetch that works on the 4th try: ok, 4 calls (got $(cnt selftest))" \
    "$(printf '%s\n' "$out" | grep -q '^ok   mcp selftest fetches the canary' && [ "$(cnt selftest)" = 4 ]; echo $?)"
  sc "$r" run.sh ONION_LIVE=1 FAKE_SELFTEST_FAILS=4
  chk "a canary fetch that would work on the 5th try fails, 4 calls (got $(cnt selftest))" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL mcp selftest fetches the canary' && [ "$(cnt selftest)" = 4 ]; echo $?)"
  sc "$r" run.sh ONION_LIVE=1 FAKE_SELFTEST_FAILS=99
  chk "a canary fetch that never works fails, 4 calls (got $(cnt selftest))" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL mcp selftest fetches the canary' && [ "$(cnt selftest)" = 4 ]; echo $?)"

  sc "$r" run.sh FAKE_NO_GW=1
  chk "unreadable gateway: run.sh fails" "$([ "$rc" != 0 ] && echo 0 || echo 1)"
  chk "unreadable gateway: says so" "$(printf '%s\n' "$out" | grep -q '^FAIL cannot read the gateway'; echo $?)"

  for bad in onion-researcher "onion-researcher-ltest x" "x-onion-researcher-ltest" "onion-researcher-ltest/x" \
             ONION-RESEARCHER-LTEST "onion-researcher-LTEST" "onion-researcher-ltest;x" "onion-researcher-ltest\$x" \
             $'onion-researcher-ltest\nx' "onion-researcher-ltes"; do
    for s in run.sh negative.sh; do
      sc "$r" "$s" "LEAK_PROJECT=$bad"
      chk "LEAK_PROJECT='$bad' is refused by $s before any docker call" \
        "$([ "$rc" != 0 ] && [ ! -s "$log" ] && echo 0 || echo 1)"
    done
  done
  sc "$r" run.sh LEAK_PROJECT=onion-researcher-ltest-2
  chk "LEAK_PROJECT=onion-researcher-ltest-2 is accepted" "$rc"

  sc "$r" negative.sh
  audit negative.sh
  chk "negative.sh accepts overrides that fail the check they break" \
    "$([ "$rc" = 0 ] && [ "$(printf '%s\n' "$out" | grep -c '^ok ')" = 2 ] && echo 0 || echo 1)"
  sc "$r" negative.sh FAKE_IGNORE_OVERRIDE=1
  chk "negative.sh rejects an override that breaks nothing" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q 'it must fail'; echo $?)"
  sc "$r" negative.sh FAKE_UP_FAIL=1
  chk "negative.sh rejects a stack that did not start" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q 'setup problem'; echo $?)"
  sc "$r" negative.sh FAKE_NO_GW=1
  chk "negative.sh rejects an unreadable gateway, even when the broken check fails too" \
    "$([ "$rc" != 0 ] && [ "$(printf '%s\n' "$out" | grep -c '^ok ')" = 0 ] && printf '%s\n' "$out" | grep -q 'setup problem'; echo $?)"
  # Each override is judged on its own, so loosening one pattern is seen.
  sc "$r" negative.sh
  chk "negative.sh accepts the probe override on its own line" \
    "$(printf '%s\n' "$out" | grep -q '^ok   leak check fails with tests/leak/bad-probe-egress.yaml$'; echo $?)"
  chk "negative.sh accepts the mcp override on its own line" \
    "$(printf '%s\n' "$out" | grep -q '^ok   leak check fails with tests/leak/bad-mcp-egress.yaml$'; echo $?)"
  sc "$r" negative.sh FAKE_IGNORE_OVERRIDE=1 FAKE_BAD_GREETING=1
  chk "negative.sh rejects a failure of another check (probe override)" \
    "$(printf '%s\n' "$out" | grep -q '^FAIL .*bad-probe-egress.yaml, but not on the check it breaks'; echo $?)"
  chk "negative.sh rejects a failure of another check (mcp override)" \
    "$(printf '%s\n' "$out" | grep -q '^FAIL .*bad-mcp-egress.yaml, but not on the check it breaks'; echo $?)"
  sc "$r" negative.sh FAKE_NO_MODE_BREAK=1
  chk "negative.sh accepts the mcp override when only the route check fails" \
    "$(printf '%s\n' "$out" | grep -q '^ok   leak check fails with tests/leak/bad-mcp-egress.yaml$'; echo $?)"
  sc "$r" negative.sh FAKE_NO_ROUTE_BREAK=1
  chk "negative.sh accepts the mcp override when only the network mode fails" \
    "$(printf '%s\n' "$out" | grep -q '^ok   leak check fails with tests/leak/bad-mcp-egress.yaml$'; echo $?)"

  # pcap.sh: every way out before the capture removes the stack, with `down -v` as the last call.
  sc "$r" pcap.sh FAKE_UP_FAIL=1
  audit pcap.sh pcap
  chk "pcap.sh: a stack that did not start fails and is removed" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL cannot start arti and net' && last_down; echo $?)"
  sc "$r" pcap.sh FAKE_UNHEALTHY=1
  audit pcap.sh pcap
  chk "pcap.sh: a net that never gets healthy fails and the stack is removed" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL cannot start: net is not healthy' && last_down; echo $?)"
  chk "pcap.sh: no capture container starts before net is healthy" \
    "$(grep -q '^run ' "$log"; yes $? 1)"
  sc "$r" pcap.sh FAKE_NO_NET=1
  audit pcap.sh pcap
  chk "pcap.sh: no net container fails at once and the stack is removed" \
    "$([ "$rc" != 0 ] && printf '%s\n' "$out" | grep -q '^FAIL cannot start: no net container' && last_down; echo $?)"
  chk "pcap.sh: no net container: the health check is never asked" \
    "$(grep -q Health "$log"; yes $? 1)"
  term_case "$r"
  audit pcap.sh pcap
  chk "pcap.sh: a TERM during the health wait exits 130 with down -v last (rc $rc)" \
    "$([ "$rc" = 130 ] && last_down; echo $?)"
}

# term_case <root>: pcap.sh with a net that is never healthy, and a TERM while it waits.
term_case() {
  log=$tmp/$tag.log; state=$tmp/$tag.state; rm -rf "$log" "$state"; mkdir -p "$state"; : >"$log"
  env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_STATE="$state" FAKE_UNHEALTHY=1 FAKE_SLEEP_REAL=1 \
    "$1/tests/leak/pcap.sh" >"$tmp/$tag.term.out" 2>&1 &
  local pid=$! i
  for i in $(seq 1 100); do grep -q Health "$log" && break; /bin/sleep 0.1; done
  kill -TERM "$pid" 2>/dev/null
  wait "$pid"; rc=$?
}

copy() { rm -rf "$tmp/$1"; mkdir -p "$tmp/$1/tests"; cp -R tests/leak "$tmp/$1/tests/leak"; }

suite .
if [ "$problems" != 0 ]; then echo "FAIL: the real scripts do not behave ($problems cases above)"; fail=1; fi

# mutant <name> <file> <text in the file> <replacement>: the suite must notice the change.
# Mutants run side by side. A problem is written to $tmp/<name>.res.
mutant() {
  (
    copy "$1"
    python3 -I - "$tmp/$1/tests/leak/$2" "$3" "$4" <<'PY' || { echo "mutant $1 does not apply" >"$tmp/$1.res"; exit 0; }
import sys
p, old, new = sys.argv[1:4]
s = open(p).read()
if old not in s:
    sys.exit(1)
open(p, "w").write(s.replace(old, new, 1))
PY
    suite "$tmp/$1" >"$tmp/$1.out" 2>&1
    [ "$problems" != 0 ] || echo "mutant $1 survives" >"$tmp/$1.res"
  ) &
}
# mutant_py <name> <file> <python on s, the text of the file>: the same, for an edit that moves text.
mutant_py() {
  (
    copy "$1"
    python3 -I - "$tmp/$1/tests/leak/$2" "$3" <<'PY' || { echo "mutant $1 does not apply" >"$tmp/$1.res"; exit 0; }
import sys
p, code = sys.argv[1:3]
ns = {"s": open(p).read()}
exec(code, ns)
open(p, "w").write(ns["s"])
PY
    suite "$tmp/$1" >"$tmp/$1.out" 2>&1
    [ "$problems" != 0 ] || echo "mutant $1 survives" >"$tmp/$1.res"
  ) &
}
mutant no-cannot-exclusion   negative.sh "elif printf '%s\n' \"\$out\" | grep -q '^FAIL cannot'; then" "elif false; then"
mutant no-wanted-line        negative.sh "elif ! printf '%s\n' \"\$out\" | grep -Eq \"\$(want \"\$override\")\"; then" "elif false; then"
mutant loose-probe-want      negative.sh "echo '^FAIL no TCP route to a public IPv4' ;;" "echo '^FAIL' ;;"
mutant loose-mcp-want        negative.sh "echo '^FAIL mcp network mode is none|^FAIL mcp route check' ;;" "echo '^FAIL' ;;"
mutant mcp-want-mode-only    negative.sh "echo '^FAIL mcp network mode is none|^FAIL mcp route check' ;;" "echo '^FAIL mcp network mode is none' ;;"
mutant mcp-want-route-only   negative.sh "echo '^FAIL mcp network mode is none|^FAIL mcp route check' ;;" "echo '^FAIL mcp route check' ;;"
mutant no-exit-cleanup       run.sh 'trap cleanup EXIT' ':'
mutant no-greeting-retry     run.sh 'seq 1 30' 'seq 1 1'
mutant no-selftest-retry     lib.sh 'for i in 1 2 3 4; do' 'for i in 1; do'
mutant selftest-5-tries      lib.sh 'for i in 1 2 3 4; do' 'for i in 1 2 3 4 5; do'
mutant selftest-50-tries     lib.sh 'for i in 1 2 3 4; do' 'for i in $(seq 1 50); do'
mutant selftest-any-worked   lib.sh $'    dc run --rm -T mcp selftest && return 0\n  done\n  return 1' $'    dc run --rm -T mcp selftest && got=1\n  done\n  [ "${got:-}" = 1 ]'
mutant greeting-4-tries      run.sh 'seq 1 30' 'seq 1 4'
mutant greeting-300-tries    run.sh 'seq 1 30' 'seq 1 300'
mutant pcap-no-net-check     pcap.sh '[ -n "$net_cid" ] || { echo "FAIL cannot start: no net container"; exit 1; }' ':'
mutant_py pcap-trap-after-wait pcap.sh '
a = s.index("work=\ntrap ")
b = s.index("dc down -v --remove-orphans >/dev/null 2>&1\ndc up")
blk = s[a:b]
s = s[:a] + s[b:]
i = s.index("br() {")
s = s[:i] + blk + s[i:]
'
mutant no-gateway-failure    run.sh '[ -n "$ext_gw" ] || bad "cannot read the gateway of $(net_name tor-ext)"' ':'
mutant no-project-guard      lib.sh 'if ! [[ $PROJECT =~' 'if false && ! [[ $PROJECT =~'
mutant no-p-in-dc            lib.sh 'docker compose -p "$PROJECT"' 'docker compose'
mutant default-network-name  run.sh '"$(net_name tor-int)" --format '"'"'{{range' '"onion-researcher_tor-int" --format '"'"'{{range'
mutant down-without-project  negative.sh 'LEAK_EXTRA_COMPOSE="$override" dc down -v --remove-orphans >/dev/null 2>&1
  out=' 'docker compose down >/dev/null 2>&1
  out='

wait
for f in "$tmp"/*.res; do [ -e "$f" ] || continue; echo "FAIL: $(cat "$f")"; fail=1; done

[ "$fail" = 0 ] && echo "leak-stub-test: all cases behave, all mutants die" || echo "leak-stub-test: FAILED"
exit "$fail"
