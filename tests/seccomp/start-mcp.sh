#!/usr/bin/env bash
# The real mcp image starts under the real docker/seccomp/mcp.json (control DAT-01 support).
# Needs Docker and the image `onion-researcher/mcp:dev`. No Tor, no network at run time.
#
# An earlier build shipped an image that died at start with exit 139: tokio's signal driver wanted
# `socketpair`, which the mcp profile does not allow. Only `verify-release` ran the image under
# the profile, and it ran after the release. This test runs it on every pull request.
#
#   A. `mcp` with no `net`: the self-check fails closed with exit 77 (not a crash, not 139)
#   B. `selftest --route-only` with no Arti: ends with a plain exit code below 128
#   C. `--version` prints the name and exits 0
#   D. the in-process sandbox (Landlock) is applied under the profile: stderr says `enforced`.
#      A kernel with no Landlock says `unavailable` and the case is skipped, unless
#      ONION_REQUIRE_LANDLOCK_TEST=1 (then it fails)
#   E. a profile without the three Landlock calls plus ONION_SANDBOX_REQUIRE=1: exit 77, and the
#      reason is the sandbox (known-false: the server must not start unsandboxed)
#   F. ONION_SANDBOX_REQUIRE with a bad value: exit 78
#   G. `net-serve` under docker/seccomp/net.json, with no Arti to dial: fails closed with 77 (not 139)
set -u
cd "$(dirname "$0")/../.."
IMG=${MCP_IMAGE:-onion-researcher/mcp:dev}
fail=0
pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

PROFILE=${PROFILE:-docker/seccomp/mcp.json}
run() { # run <args...>: the image under the profile, no network, nothing to write
  docker run --rm -i --read-only --cap-drop ALL --user 65532:65532 \
    --security-opt no-new-privileges:true --security-opt "seccomp=$PROFILE" \
    --network none --ulimit core=0 -e ONION_NET_SOCKET=/run/net/fetch.sock ${RUN_ARGS:-} "$IMG" "$@"
}

printf '' | run mcp >/dev/null 2>"${TMPDIR:-/tmp}/start-mcp.err"; code=$?
if [ "$code" = 77 ]; then pass "A mcp without Arti fails closed with 77"; else bad "A mcp exit $code, want 77"; fi

run selftest --route-only >/dev/null 2>&1 </dev/null; code=$?
if [ "$code" -lt 128 ]; then pass "B selftest ends with exit $code"; else bad "B selftest crashed with $code"; fi

out=$(run --version 2>&1 </dev/null); code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q '^onion-researcher-mcp '; then pass "C --version"; else bad "C --version exit $code"; fi

# D. The sandbox is applied before the self-check, so it shows even with no Arti.
if grep -q 'sandbox: landlock enforced' "${TMPDIR:-/tmp}/start-mcp.err"; then
  pass "D the in-process sandbox is enforced under the profile"
elif grep -q 'sandbox: landlock unavailable' "${TMPDIR:-/tmp}/start-mcp.err" && [ "${ONION_REQUIRE_LANDLOCK_TEST:-}" != 1 ]; then
  echo "SKIPPED D this kernel has no Landlock, so the sandbox is NOT tested here. This is not a pass (set ONION_REQUIRE_LANDLOCK_TEST=1 to fail instead)"
else
  bad "D the sandbox is not enforced: $(grep 'sandbox:' "${TMPDIR:-/tmp}/start-mcp.err" | head -n 1)"
fi

# E. Known-false: the same profile minus the Landlock calls. The sandbox cannot be applied, so
# a required sandbox must stop the start, and say why.
nolandlock=$(mktemp "${TMPDIR:-/tmp}/mcp-nolandlock-XXXXXX.json")
python3 -I -c "
import json, sys
p = json.load(open(sys.argv[1]))
for e in p['syscalls']:
    e['names'] = [n for n in e['names'] if not n.startswith('landlock_')]
json.dump(p, open(sys.argv[2], 'w'))" docker/seccomp/mcp.json "$nolandlock"
printf '' | PROFILE=$nolandlock RUN_ARGS="-e ONION_SANDBOX_REQUIRE=1" run mcp >/dev/null 2>"${TMPDIR:-/tmp}/start-mcp.err"; code=$?
rm -f "$nolandlock"
if [ "$code" = 77 ] && grep -q 'refusing to start: the sandbox is required' "${TMPDIR:-/tmp}/start-mcp.err" \
   && ! grep -q 'self-check failed' "${TMPDIR:-/tmp}/start-mcp.err"; then
  pass "E a required sandbox that cannot be applied stops the start with 77"
else
  bad "E exit $code, want 77 with the sandbox as the reason"
fi

# F. A typo in the option is a settings error.
printf '' | RUN_ARGS="-e ONION_SANDBOX_REQUIRE=yes" run mcp >/dev/null 2>"${TMPDIR:-/tmp}/start-mcp.err"; code=$?
if [ "$code" = 78 ]; then pass "F a bad ONION_SANDBOX_REQUIRE value exits 78"; else bad "F exit $code, want 78"; fi

# G. `net-serve` needs a folder it can write its socket in, and an Arti address. With none to
# answer (no network at all here) the self-check of `net-serve` fails closed.
printf '' | PROFILE=docker/seccomp/net.json RUN_ARGS="-e ONION_SOCKS_ADDR=10.199.0.2:9150 --tmpfs /run/net:uid=65532,gid=65532,mode=0700" \
  run net-serve >/dev/null 2>"${TMPDIR:-/tmp}/start-mcp.err"; code=$?
if [ "$code" = 77 ]; then pass "G net-serve under net.json fails closed with 77 when Arti is gone"; else bad "G net-serve exit $code, want 77"; fi

rm -f "${TMPDIR:-/tmp}/start-mcp.err"
[ "$fail" = 0 ] && echo "start-mcp: all checks passed"
exit "$fail"
