#!/usr/bin/env bash
# Known-false cases for run.sh: its checks must FAIL when they should.
# Starts Arti (this connects to Tor). The only onion it contacts is the Tor
# Project canary (case 6).
#
#   1. An override that removes nothing (override-noop.yaml): the server serves,
#      so the check must say the control still holds.
#   2. A real override checked against the wrong item: the server refuses, but
#      for a different item, so the check must fail on the item list.
#   3. Arti running and no override, expecting a refusal: same as 1.
#   4. The log scan: logs that name the canary, a .onion name or the site, and an
#      empty log, must each be flagged. A clean log must pass.
#   5. The docker inspect check: a container with one setting broken must fail.
#   6. A real Arti run at debug level with sensitive logging on, after a canary
#      fetch: its log must be flagged. Shows the scan can see a real leak.
# Exits 0 only if every case is flagged.
set -u
. "$(dirname "$0")/lib.sh"

make_tmp
trap cleanup EXIT
trap 'exit 130' INT TERM

cfg_empty=$tmp_root/cfg-empty
mkdir -p "$cfg_empty"

dc "$cfg_empty" -- build >"$tmp_root/build.log" 2>&1 || { echo "FAIL images build"; tail -n 20 "$tmp_root/build.log"; exit 1; }
start_arti "$cfg_empty" || { echo "FAIL arti did not become ready"; tail -n 8 "$tmp_root/probe.err"; exit 1; }

status=0
# expect_flagged <description> <pattern the FAIL line must contain> <refusal_check args...>
expect_flagged() {
  local desc=$1 pattern=$2 msg; shift 2
  msg=$(refusal_check "$@")
  if printf '%s\n' "$msg" | grep -q "^FAIL .*${pattern}"; then
    echo "ok   $desc is flagged: $(printf '%s' "$msg" | head -n 1 | cut -c1-110)"
  else
    echo "FAIL $desc was NOT flagged (output: $msg)"
    status=1
  fi
}

expect_flagged "an override that removes nothing" "the control still holds" \
  "noop" "non_root" tests/container/override-noop.yaml "$cfg_empty"
expect_flagged "a refusal for the wrong item" "failed items 'non_root socks_greeting', want 'no_default_route'" \
  "root, wrong item" "no_default_route" tests/container/override-root.yaml "$cfg_empty"
expect_flagged "no override at all" "the control still holds" \
  "none" "non_root" "-" "$cfg_empty"

# Case 4. scan_log runs in a subshell, so its `bad` does not touch this script's state.
scan_text() { local f=$tmp_root/scan.txt; printf '%s' "$1" > "$f"; (scan_log "log" "$f"); }
expect_scan_flagged() {
  local desc=$1 text=$2 msg
  msg=$(scan_text "$text")
  if printf '%s\n' "$msg" | grep -q '^FAIL '; then
    echo "ok   $desc is flagged"
  else
    echo "FAIL $desc was NOT flagged (output: $msg)"; status=1
  fi
}
expect_scan_flagged "a log with the canary address" \
  "connecting to 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:80
"
expect_scan_flagged "a log with a .onion name" "fetch failed for example.onion
"
expect_scan_flagged "a log with the site name" "descriptor for www.torproject.org
"
expect_scan_flagged "a log with another v3 address" "x $(printf 'a%.0s' $(seq 1 56)) y
"
expect_scan_flagged "an empty log" ""
if scan_text "INFO bootstrapped 100%
" | grep -q '^ok   '; then echo "ok   a clean log passes"; else echo "FAIL a clean log was flagged"; status=1; fi

# Case 5. Break one setting at a time in the real containers' inspect output.
arti_cid=$(dc "$cfg_empty" -- ps -q arti | head -n 1)
dc "$cfg_empty" -- create mcp >/dev/null 2>&1
mcp_cid=$(dc "$cfg_empty" -- ps -a -q mcp | head -n 1)
net_cid=$(dc "$cfg_empty" -- ps -q net | head -n 1)
docker inspect "$arti_cid" > "$tmp_root/arti.inspect.json"
docker inspect "$net_cid" > "$tmp_root/net.inspect.json"
docker inspect "$mcp_cid" > "$tmp_root/mcp.inspect.json"
cat > "$tmp_root/mutate.py" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))[0]
hc = d["HostConfig"]
exec(sys.argv[2])
print(json.dumps([d]))
PY
# inspect_case <description> <service> <python edit of d and hc> <text the FAIL line must contain>
inspect_case() {
  local desc=$1 svc=$2 edit=$3 want=$4 out
  out=$(python3 -I "$tmp_root/mutate.py" "$tmp_root/$svc.inspect.json" "$edit" \
    | python3 -I tests/container/inspect_check.py --service "$svc" --profile "docker/seccomp/$svc.json")
  if printf '%s\n' "$out" | grep -q "^FAIL .*$want"; then echo "ok   $desc is flagged"; else
    echo "FAIL $desc was NOT flagged (output: $(printf '%s' "$out" | grep '^FAIL' | head -n 2))"; status=1; fi
}
for svc in arti net mcp; do
  python3 -I tests/container/inspect_check.py --service "$svc" --profile "docker/seccomp/$svc.json" \
    < "$tmp_root/$svc.inspect.json" >/dev/null || { echo "FAIL the unbroken $svc container fails the inspect check"; status=1; }
done
inspect_case "no custom seccomp profile"  arti 'hc["SecurityOpt"] = [o for o in hc["SecurityOpt"] if not o.startswith("seccomp=")]' "custom seccomp profile"
inspect_case "seccomp unconfined"         arti 'hc["SecurityOpt"] = ["no-new-privileges:true", "seccomp=unconfined"]' "custom seccomp profile"
inspect_case "another seccomp profile"    arti 'hc["SecurityOpt"] = ["no-new-privileges:true", "seccomp={\"defaultAction\":\"SCMP_ACT_ALLOW\"}"]' "custom seccomp profile"
inspect_case "writable root"              arti 'hc["ReadonlyRootfs"] = False' "read-only"
inspect_case "capability added"           arti 'hc["CapAdd"] = ["NET_RAW"]' "capabilities"
inspect_case "core dumps allowed"         arti 'hc["Ulimits"] = []' "core dumps are off"
inspect_case "published port"             arti 'hc["PortBindings"] = {"9150/tcp": [{"HostPort": "9150"}]}' "published port"
inspect_case "writable mount on mcp"      mcp  'd["Mounts"] = [{"Destination": "/config", "RW": True}]' "every mount is read-only"
inspect_case "network on mcp"             mcp  'hc["NetworkMode"] = "onion-researcher-ctest_tor-int"' "network mode is none"
inspect_case "writable mount on net"      net  'd["Mounts"] = [{"Destination": "/run/net", "RW": True}, {"Destination": "/config", "RW": True}]' "only writable mount"
inspect_case "no writable socket on net"  net  'd["Mounts"] = []' "only writable mount"
inspect_case "extra tmpfs on net"         net  'hc["Tmpfs"] = {"/tmp": "", "/data": ""}' "only tmpfs"
inspect_case "swap allowed on net"        net  'hc["MemorySwap"] = hc["Memory"] * 2' "no swap"
inspect_case "no swap cap on arti"        arti 'hc["MemorySwap"] = 0' "no swap"
inspect_case "no open-file cap on mcp"    mcp  'hc["Ulimits"] = [u for u in hc["Ulimits"] if u["Name"] != "nofile"]' "open files are capped"
inspect_case "huge open-file cap on net"  net  'hc["Ulimits"] = [{"Name": "core", "Soft": 0, "Hard": 0}, {"Name": "nofile", "Soft": 1048576, "Hard": 1048576}]' "open files are capped"
inspect_case "no log cap on arti"         arti 'hc["LogConfig"] = {"Type": "json-file", "Config": {}}' "log has a size cap"
inspect_case "a container log on mcp"     mcp  'hc["LogConfig"] = {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "3"}}' "keeps no container log"
inspect_case "an unhealthy net"           net  'd["State"]["Health"]["Status"] = "unhealthy"' "health check says healthy"
inspect_case "no health check on net"     net  'd["State"].pop("Health", None)' "health check says healthy"
inspect_case "extra tmpfs on mcp"         mcp  'hc["Tmpfs"] = {"/tmp": "", "/data": ""}' "only tmpfs"

# Case 6. Arti at debug level with sensitive logging on, then a canary fetch.
echo "== real leak: Arti at debug level with sensitive logging"
override=tests/container/override-arti-sensitive-log.yaml
if start_arti "$cfg_empty" "$override"; then
  dc "$cfg_empty" -f "$override" -- run --rm -T --no-deps mcp selftest >/dev/null 2>&1
  dc "$cfg_empty" -f "$override" -- logs --no-color arti > "$tmp_root/arti-debug.log" 2>&1
  msg=$( (scan_log "debug arti log" "$tmp_root/arti-debug.log") )
  if printf '%s\n' "$msg" | grep -q '^FAIL .*names an onion service'; then
    echo "ok   the debug log of a real canary fetch is flagged: $(printf '%s' "$msg" | sed 's/^FAIL //' | cut -c1-110)"
  else
    echo "FAIL the debug log of a real canary fetch was NOT flagged (output: $msg)"; status=1
  fi
else
  echo "FAIL Arti did not start with the debug override"; status=1
fi

[ "$status" -eq 0 ] && echo "container negative: all known-false cases flagged" || echo "container negative: FAILED"
exit "$status"
