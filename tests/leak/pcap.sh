#!/usr/bin/env bash
# Packet capture on both compose bridges while `mcp selftest` runs (live, uses Tor).
# `mcp` has no network: the fetching container on tor-int is `net`, and MCP_IP below is its address.
# Runs under its own compose project and subnet (lib.sh, net.yaml), so it is safe next to a dev stack.
# Needs a Linux Docker engine (the Docker VM on macOS works). Run manually.
# Requires: `make up` is NOT needed; this script starts arti itself.
#
# Passes only when:
#   - every packet the mcp container sends or receives on tor-int is to or from arti
#   - the mcp container's address and MAC never appear on the egress bridge
#   - mcp sends no DNS (port 53) and no packet to any other peer
#
# The capture container runs with host networking and NET_RAW. It is a test
# tool, not a compose service, and is removed when the script ends.
set -u
. "$(dirname "$0")/lib.sh"

MCP_IP=$NET_IP  # `net`: the only container besides arti on tor-int
IMG=onion-researcher/pcap:dev

docker build -q -t "$IMG" -f - . >/dev/null <<'DOCKERFILE' || { echo "FAIL cannot build capture image"; exit 1; }
FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache tcpdump
DOCKERFILE

# The trap comes before the first start, so a failed start or the wait below also removes the stack.
# It must work while `work` and the capture containers do not exist yet.
work=
trap 'docker rm -f "$PROJECT-pcap-int" "$PROJECT-pcap-ext" >/dev/null 2>&1; [ -z "$work" ] || rm -rf "$work"; dc down -v --remove-orphans >/dev/null 2>&1' EXIT
trap 'exit 130' INT TERM

dc down -v --remove-orphans >/dev/null 2>&1
dc up -d arti net >/dev/null 2>&1 || { echo "FAIL cannot start arti and net"; exit 1; }
# Wait for the health check of `net` (the greeting from Arti), up to 3 minutes. Each run starts
# with an empty Arti volume, so a fixed sleep is not enough.
net_cid=$(dc ps -q net 2>/dev/null | head -n 1)
[ -n "$net_cid" ] || { echo "FAIL cannot start: no net container"; exit 1; }
for _ in $(seq 1 60); do
  [ "$(docker inspect --format '{{.State.Health.Status}}' "$net_cid" 2>/dev/null)" = "healthy" ] && break
  sleep 3
done
[ "$(docker inspect --format '{{.State.Health.Status}}' "$net_cid" 2>/dev/null)" = "healthy" ] \
  || { echo "FAIL cannot start: net is not healthy after 3 minutes"; exit 1; }

br() { echo "br-$(docker network inspect "$(net_name "$1")" --format '{{.Id}}' | cut -c1-12)"; }
int_br=$(br tor-int)
ext_br=$(br tor-ext)
work=$(mktemp -d)

cap() { # name bridge
  docker run -d --rm --name "$1" --net=host --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$work:/cap" "$IMG" tcpdump -nn -U -i "$2" -w "/cap/$1.pcap" >/dev/null
}
cap "$PROJECT-pcap-int" "$int_br"
cap "$PROJECT-pcap-ext" "$ext_br"
sleep 2

selftest_retry 2>&1 | sed 's/^/selftest: /'
sel=${PIPESTATUS[0]}
sleep 2
docker stop "$PROJECT-pcap-int" "$PROJECT-pcap-ext" >/dev/null 2>&1

rd() { docker run --rm -v "$work:/cap" "$IMG" tcpdump -nn -e -r "/cap/$1.pcap" 2>/dev/null; }

fail=0
[ "$sel" -eq 0 ] && echo "ok   selftest passed during capture" || { echo "FAIL selftest failed"; fail=1; }

rd "$PROJECT-pcap-int" > "$work/int.txt"
rd "$PROJECT-pcap-ext" > "$work/ext.txt"
echo "info int bridge packets: $(wc -l < "$work/int.txt" | tr -d ' ')  ext bridge packets: $(wc -l < "$work/ext.txt" | tr -d ' ')"

python3 -I tests/leak/pcap_judge.py "$work/int.txt" "$work/ext.txt" "$MCP_IP" "$ARTI_IP" || fail=1

[ "$fail" -eq 0 ] && echo "pcap: all checks passed" || echo "pcap: FAILED"
exit "$fail"
