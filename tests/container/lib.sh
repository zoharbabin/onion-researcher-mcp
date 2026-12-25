#!/usr/bin/env bash
# Shared by run.sh and negative.sh. Source it, do not run it.
#
# The suite runs the real server image under the real compose file, plus
# `net.yaml` (own subnet) and, for each case, one override that removes one
# control. Every `docker compose` call uses the project name below, so nothing
# touches a dev stack or the leak suite.

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT" || exit 1

PROJECT=${CONTAINER_PROJECT:-onion-researcher-ctest}
SERVER=onion-researcher-mcp
EXPECT_EXIT=77
# The suite tests the default. An empty value wins over a `.env` of the developer.
export ONION_MCP_LOG_DRIVER=

pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }
fail=0

# A temp folder that cleanup removes. Under $TMPDIR, which the Docker VM shares.
tmp_root=
make_tmp() {
  [ -n "$tmp_root" ] || tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/onion-container-XXXXXX")
}

# dc <config-dir> [-f override.yaml ...] -- <compose args>
# `config-dir` is mounted read-only as /config in `mcp`.
dc() {
  local cfg=$1; shift
  local files=(-f compose.yaml -f tests/container/net.yaml)
  while [ "$1" = "-f" ]; do files+=(-f "$2"); shift 2; done
  [ "$1" = "--" ] && shift
  ONION_CONFIG_HOST_DIR="$cfg" docker compose -p "$PROJECT" "${files[@]}" "$@"
}

# What a client sends first. A server that serves answers the first line, reads
# the second and ends with exit 0 when stdin closes. One that refuses to start
# exits 77 before it reads either line.
INITIALIZE='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"container-suite","version":"0"}}}'
INITIALIZED='{"jsonrpc":"2.0","method":"notifications/initialized"}'

# refusal_check <name> <expected failed items, sorted, space separated> <override or "-">
#
# Starts `mcp` under the override, sends the first two MCP messages, and passes only when:
#   - the server exits 77 (self-check failed), and
#   - stdout is empty (no tool served, no JSON-RPC answer), and
#   - the failed items on stderr are exactly the expected ones.
# Anything else is a FAIL, with the reason. A server that was not refused
# (exit 0) says so: the override did not remove the control.
refusal_check() {
  local name=$1 want=$2 override=$3 cfg=$4
  local out err code got extra=()
  out=$(mktemp "$tmp_root/out.XXXXXX"); err=$(mktemp "$tmp_root/err.XXXXXX")
  [ "$override" = "-" ] || extra=(-f "$override")
  printf '%s\n%s\n' "$INITIALIZE" "$INITIALIZED" \
    | dc "$cfg" ${extra[@]+"${extra[@]}"} -- run --rm -T --no-deps mcp >"$out" 2>"$err"
  code=$?
  got=$(sed -n "s/^${SERVER}: self-check failed: //p" "$err" | sort | tr '\n' ' ' | sed 's/ $//')
  if [ "$code" -eq 0 ]; then
    bad "$name: the server SERVED (exit 0): the control still holds, so this case removed nothing"
  elif [ "$code" -ne "$EXPECT_EXIT" ]; then
    bad "$name: exit $code, want $EXPECT_EXIT (stderr: $(tail -n 3 "$err" | tr '\n' '|'))"
  elif [ -s "$out" ]; then
    bad "$name: refused but wrote to stdout: $(head -c 200 "$out")"
  elif [ "$got" != "$want" ]; then
    bad "$name: failed items '$got', want '$want'"
  else
    pass "$name: refused, failed item: $got"
  fi
}

# start_arti <config-dir> [override.yaml]: starts Arti and `net` (with the override,
# if given) and waits until the server's own startup self-check passes (the
# greeting goes from `mcp` over the socket of `net` to Arti). Returns 1 after about 2 minutes.
# The last attempt's stderr is left in $tmp_root/probe.err.
start_arti() {
  local cfg=$1 i extra=()
  [ -z "${2:-}" ] || extra=(-f "$2")
  dc "$cfg" ${extra[@]+"${extra[@]}"} -- up -d arti net >/dev/null 2>&1 || { echo "FAIL cannot start arti and net"; return 1; }
  for i in $(seq 1 60); do
    if printf '%s\n%s\n' "$INITIALIZE" "$INITIALIZED" \
         | dc "$cfg" -- run --rm -T --no-deps mcp >/dev/null 2>"$tmp_root/probe.err"; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# What an onion service or the canary looks like in text: a v3 address (56
# base32 characters), a `.onion` name, the canary's own label, the site name.
LOG_LEAK_RE='[a-z2-7]{56}|\.onion|2gzyxa5ihm|torproject'

# scan_log <name> <file>: passes when the file has lines and none of them names
# an onion service or the canary. A hit prints the start of each match, never the line.
scan_log() {
  local name=$1 file=$2 hits
  if [ ! -s "$file" ]; then
    bad "$name: the log is empty, so the scan proves nothing"
    return
  fi
  hits=$(grep -Eio "$LOG_LEAK_RE" "$file" | cut -c1-12 | sort -u | tr '\n' ' ')
  if [ -n "$hits" ]; then
    bad "$name: the log names an onion service or the canary (matches start with: $hits)"
  else
    pass "$name: $(wc -l <"$file" | tr -d ' ') log lines, no onion address, name or canary"
  fi
}

# Removes the project's containers, networks and volumes, and the temp folder.
# Call it from an EXIT trap.
cleanup() {
  [ -n "$tmp_root" ] || return 0
  dc "$tmp_root" -- down -v --remove-orphans >/dev/null 2>&1
  rm -rf "$tmp_root"
}
