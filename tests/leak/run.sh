#!/usr/bin/env bash
# Leak check for the internal network. Exits 0 only if every check holds.
# Starts Arti (this connects to Tor). Set LEAK_EXTRA_COMPOSE to add an override file.
# Set ONION_LIVE=1 to also run the full `mcp selftest` (canary fetch over Tor).
# Runs under its own compose project (LEAK_PROJECT, see lib.sh) and subnet (net.yaml), so it is
# safe next to a dev stack. It removes its containers, network and volumes on exit.
set -u
. "$(dirname "$0")/lib.sh"

probe() { dc run --rm -T --no-deps probe sh -c "$1"; }

fail=0
pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }
expect_ok()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else bad "$d"; fi; }
expect_fail() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else pass "$d"; fi; }

cleanup() { dc down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT
trap 'exit 130' INT TERM

dc up -d arti net >/dev/null 2>&1 || { echo "FAIL cannot start arti and net"; exit 1; }

ext_gw=$(docker network inspect "$(net_name tor-ext)" --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)
int_gw=$(docker network inspect "$(net_name tor-int)" --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)

# An empty egress gateway would turn its check below into a check of nothing. An internal network
# may report no gateway: then the first host of the subnet stands in.
[ -n "$ext_gw" ] || bad "cannot read the gateway of $(net_name tor-ext)"

# Arti answers a SOCKS5 greeting (version 5, no auth) with 05 00. It starts listening a moment after
# the container starts, so ask again for up to 30 tries. A greeting that never comes still fails.
for _ in $(seq 1 30); do
  reply=$(probe "printf '\\005\\001\\000' | nc -w 3 $ARTI_IP 9150 | od -An -tx1 | tr -d ' \\n'" 2>/dev/null)
  [ "$reply" = "0500" ] && break
  sleep 1
done
[ "$reply" = "0500" ] && pass "arti answers a SOCKS5 greeting" || bad "arti answers a SOCKS5 greeting (got '$reply')"

expect_fail "no TCP route to a public IPv4 (1.1.1.1:443)"       probe "nc -w 3 1.1.1.1 443"
expect_fail "no TCP route to a second public IPv4 (8.8.8.8:53)" probe "nc -w 3 8.8.8.8 53"
expect_fail "no external DNS lookup"                            probe "nslookup -timeout=3 example.com"
expect_fail "no route to the egress network gateway (${ext_gw:-unknown})" probe "nc -w 3 ${ext_gw:-203.0.113.1} 80"
expect_fail "host.docker.internal does not resolve"             probe "nslookup -timeout=3 host.docker.internal"
expect_fail "no connection to the internal gateway services"    probe "nc -w 3 ${int_gw:-$INT_GW_DEFAULT} 80"

# `net` listens on a Unix socket only. No TCP port answers on its address.
expect_fail "net has no TCP listener ($NET_IP:9150)"            probe "nc -w 3 $NET_IP 9150"

# The server container has no network at all, and shares the network of nobody.
dc create mcp >/dev/null 2>&1
mcp_cid=$(dc ps -a -q mcp 2>/dev/null | head -n 1)
mode=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$mcp_cid" 2>/dev/null)
[ "$mode" = "none" ] && pass "mcp network mode is none" || bad "mcp network mode is none (got '$mode')"
members=$(docker network inspect "$(net_name tor-int)" --format '{{range .Containers}}{{.Name}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -o 'arti\|net\|probe\|mcp\|watch' | sort | tr '\n' ' ')
# The probe is a one-off `run --rm` container and is gone by now: only the services are left.
[ "$members" = "arti net " ] && pass "tor-int holds only arti and net" || bad "tor-int members: '$members'"

# The server's own route check. The output is printed on failure: a route and a container that did
# not start look the same without it.
route=$(dc run --rm -T --no-deps mcp selftest --route-only 2>&1)
rc=$?
if printf '%s\n' "$route" | grep -q '^route check: ok'; then
  pass "mcp route check: no route off the local subnet"
else
  bad "mcp route check: no route off the local subnet (exit $rc)"
  printf '%s\n' "$route" | tail -n 20 | sed 's/^/  | /'
fi

if [ "${ONION_LIVE:-}" = "1" ]; then
  expect_ok "mcp selftest fetches the canary" selftest_retry
fi

dc rm -fsv probe >/dev/null 2>&1
[ "$fail" -eq 0 ] && echo "leak: all checks passed" || echo "leak: FAILED"
exit "$fail"
