#!/usr/bin/env bash
# Container suite for the startup self-check and the container hardening (plan
# section 18, controls CTR-02, CTR-03, DAT-01, DAT-03). Exits 0 only if every
# check holds. Every service runs under their own seccomp profile
# (docker/seccomp/*.json), so a pass here means the real workload fits it.
#
# Needs Docker. It builds both images and starts Arti and `net`, which connects to the
# Tor network. The only onion it contacts is the Tor Project canary
# (www.torproject.org, pinned in the server). Takes a few minutes: Arti
# bootstraps from an empty volume. Not part of `make verify`.
#
#   1. Baseline, every control in place (`mcp` has no network, `net` fetches): the server starts (items 1 to 4 and 6),
#      answers initialize and onion_status, reports Tor ready, fetches the
#      canary through onion_fetch, and its audit trail verifies.
#   2. The logs: after the canary fetch, neither the Arti log nor the server's
#      stderr names an onion service or the canary.
#   3. `docker inspect` of the three containers: the custom seccomp profile is the
#      one in the container, plus the other settings (inspect_check.py).
#   4. A profile without `connect` makes the server refuse: the profile is applied.
#   5. One control removed at a time (tests/container/override-*.yaml): the
#      server must exit 77, write nothing to stdout, and name exactly that item.
#   6. Arti stopped: the server refuses (item 4).
# tests/container/negative.sh shows that these checks fail when they should.
set -u
. "$(dirname "$0")/lib.sh"

make_tmp
trap cleanup EXIT
trap 'exit 130' INT TERM

cfg_empty=$tmp_root/cfg-empty
cfg_canary=$tmp_root/cfg-canary
mkdir -p "$cfg_empty" "$cfg_canary"
# The canary on the allowlist, so onion_fetch may read it (strict mode).
printf '[[allow]]\nhost = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"\n' \
  > "$cfg_canary/policy.toml"

echo "== build images"
dc "$cfg_empty" -- build >"$tmp_root/build.log" 2>&1 \
  && pass "images build" || { bad "images build (see below)"; tail -n 20 "$tmp_root/build.log"; exit 1; }

echo "== baseline: every control in place"
if start_arti "$cfg_empty"; then
  pass "mcp starts with every control in place (items 1 to 4 and 6)"
else
  bad "mcp did not start with every control in place"
  tail -n 8 "$tmp_root/probe.err"
  dc "$cfg_empty" -- logs --tail 20 arti 2>&1 | tail -n 20
  exit 1
fi
# The start event of the last probe: items 1 to 4 and 6 pass, the canary is pending.
start_checks='"checks":{"non_root":"pass","no_capabilities":"pass","no_new_privileges":"pass","seccomp_filter":"pass","read_only_root":"pass","no_default_route":"pass","socks_greeting":"pass","tor_canary":"pending","policy_parses":"pass"}'
if grep -qF "\"reason\":\"startup\"" "$tmp_root/probe.err" && grep -qF "$start_checks" "$tmp_root/probe.err"; then
  pass "audit: the startup self_check event lists every item"
else
  bad "audit: no startup self_check event with the expected items"
fi

session_err=$tmp_root/session.err
if ONION_CONFIG_HOST_DIR="$cfg_canary" python3 -I tests/container/mcp_session.py \
     --stderr-file "$session_err" -- \
     docker compose -p "$PROJECT" -f compose.yaml -f tests/container/net.yaml \
     run --rm -T --no-deps mcp; then
  pass "baseline MCP session (status, Tor ready, canary fetch)"
else
  bad "baseline MCP session"
  dc "$cfg_empty" -- logs --tail 20 arti 2>&1 | tail -n 20
fi
grep -q 'self-check failed' "$session_err" && bad "baseline session reported a failed self-check"
if grep -qF '"reason":"canary_pass"' "$session_err"; then
  pass "audit: the canary pass is recorded"
else
  bad "audit: no canary_pass event in the session trail"
fi
if dc "$cfg_empty" -- run --rm -T --no-deps mcp audit-verify - <"$session_err" >/dev/null 2>"$tmp_root/verify.err"; then
  pass "audit-verify accepts the session trail"
else
  bad "audit-verify rejects the session trail: $(tail -n 2 "$tmp_root/verify.err" | tr '\n' '|')"
fi

echo "== no onion address or canary in any log (control DAT-03)"
# The baseline session fetched the canary through Arti. Arti logs at its normal
# level and `mcp` logs its audit trail. Neither may name the onion service.
dc "$cfg_empty" -- logs --no-color arti >"$tmp_root/arti.log" 2>&1
scan_log "arti log after a canary fetch" "$tmp_root/arti.log"
scan_log "mcp stderr after a canary fetch" "$session_err"

echo "== settings the daemon holds (docker inspect)"
# The health check of `net` runs every 30 s after a 40 s start period. Wait for its first verdict.
net_cid=$(dc "$cfg_empty" -- ps -q net 2>/dev/null | head -n 1)
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$net_cid" 2>/dev/null)" = healthy ] && break
  sleep 2
done
dc "$cfg_empty" -- create mcp >/dev/null 2>&1
for svc in arti net mcp; do
  cid=$(dc "$cfg_empty" -- ps -a -q "$svc" 2>/dev/null | head -n 1)
  if [ -z "$cid" ]; then bad "$svc: no container to inspect"; continue; fi
  if out=$(docker inspect "$cid" | python3 -I tests/container/inspect_check.py --service "$svc" --profile "docker/seccomp/$svc.json"); then
    printf '%s\n' "$out"
  else
    printf '%s\n' "$out"; fail=1
  fi
done

echo "== plugin form: other working folder, --project-directory and -f"
# .claude-plugin/plugin.json starts the server this way. The profile path in
# compose.yaml must resolve against the project directory, not the working folder.
plugin_out=$(cd "$tmp_root" && ONION_CONFIG_HOST_DIR="$cfg_empty" docker compose -p "$PROJECT" \
  --project-directory "$ROOT" -f "$ROOT/compose.yaml" -f "$ROOT/tests/container/net.yaml" \
  run --rm -T --no-deps mcp --version 2>&1)
if printf '%s' "$plugin_out" | grep -q '^onion-researcher-mcp '; then
  pass "the server starts under its profile when compose runs from another folder"
else
  bad "plugin form: $(printf '%s' "$plugin_out" | tail -n 3 | tr '\n' '|')"
fi

echo "== the seccomp profile is enforced"
# The same profile without `connect`: the server cannot greet Arti, so it must refuse (item 4).
python3 -I - docker/seccomp/mcp.json "$tmp_root/mcp-no-connect.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
for e in p["syscalls"]:
    e["names"] = [n for n in e["names"] if n != "connect"]
p["syscalls"] = [e for e in p["syscalls"] if e["names"]]
json.dump(p, open(sys.argv[2], "w"))
PY
printf 'services:\n  mcp:\n    security_opt: !override\n      - no-new-privileges:true\n      - seccomp=%s\n' \
  "$tmp_root/mcp-no-connect.json" > "$tmp_root/override-no-connect.yaml"
refusal_check "profile without connect"          "socks_greeting"    "$tmp_root/override-no-connect.yaml" "$cfg_empty"

echo "== one control removed at a time"
d=tests/container
# A root `mcp` has no capabilities (cap_drop ALL), so it has no DAC override. It cannot enter the
# 0700 folder of the socket of `net`, which is owned by the image user. So `socks_greeting` fails
# too. That is the socket working as a second lock, not a second fault.
refusal_check "runs as root"                     "non_root socks_greeting" "$d/override-root.yaml"     "$cfg_empty"
refusal_check "capability added back"            "no_capabilities"   "$d/override-cap-add.yaml"        "$cfg_empty"
refusal_check "writable root file system"        "read_only_root"    "$d/override-rw-rootfs.yaml"      "$cfg_empty"
refusal_check "no-new-privileges removed"        "no_new_privileges" "$d/override-no-new-privs.yaml"   "$cfg_empty"
refusal_check "seccomp filter removed"           "seccomp_filter"    "$d/override-no-seccomp.yaml"     "$cfg_empty"
refusal_check "extra network with a route out"   "no_default_route"  "$d/override-route-out.yaml"      "$cfg_empty"

echo "== Arti missing"
dc "$cfg_empty" -- stop arti >/dev/null 2>&1
refusal_check "arti stopped"                     "socks_greeting"    "-"                               "$cfg_empty"

[ "$fail" -eq 0 ] && echo "container: all checks passed" || echo "container: FAILED"
exit "$fail"
