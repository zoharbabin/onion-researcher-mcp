#!/usr/bin/env bash
# Shared by run.sh, negative.sh and pcap.sh. Source it, do not run it.
#
# The suite runs under its own compose project and subnet (net.yaml), so it runs next to a dev
# stack and never touches it. Every `docker compose` call goes through `dc`, which sets `-p`.
# scripts/check-leak-project.py fails `make verify` if a script here calls compose without `-p`
# or names the default project.

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT" || exit 1

PROJECT=${LEAK_PROJECT:-onion-researcher-ltest}
# The suite runs `down -v --remove-orphans` on its project. Refuse any name that could be a dev
# stack (the default project is `onion-researcher`), before the first docker call.
if ! [[ $PROJECT =~ ^onion-researcher-ltest[a-z0-9_-]*$ ]]; then
  echo "FAIL LEAK_PROJECT must match ^onion-researcher-ltest[a-z0-9_-]*\$ (got '$PROJECT'): the suite removes the volumes of its project" >&2
  exit 1
fi

# dc <compose args>: LEAK_EXTRA_COMPOSE adds one more override file.
dc() {
  local files=(-f compose.yaml -f tests/leak/net.yaml -f tests/leak/probe.yaml)
  [ -z "${LEAK_EXTRA_COMPOSE:-}" ] || files+=(-f "$LEAK_EXTRA_COMPOSE")
  docker compose -p "$PROJECT" "${files[@]}" "$@"
}

# selftest_retry: `mcp selftest` fetches the canary once, with a 60 s deadline. On an empty Arti
# volume (each run starts with one) Arti may still be bootstrapping, so the first try can run out
# of time. Try up to 4 times. The condition is the canary fetch itself, not a longer sleep.
# It retries on any non-zero exit. The route-only check (run.sh) and the pcap judge (pcap.sh) still
# see every try, because the judge reads the whole capture. A retry can hide a one-time wrong
# canary answer. That is accepted: the check here is about the network, not the canary page.
selftest_retry() {
  local i
  for i in 1 2 3 4; do
    dc run --rm -T mcp selftest && return 0
  done
  return 1
}

# net_name <network>: the Docker name of a compose network of this project.
net_name() { echo "${PROJECT}_$1"; }

# addr_of <file> <service>: the ipv4_address of a service in an override file.
addr_of() {
  awk -v svc="$2" '
    /^[A-Za-z]/ { cur = "" }
    /^  [A-Za-z0-9_-]+:[ ]*$/ { cur = $1; sub(/:$/, "", cur) }
    cur == svc && $1 == "ipv4_address:" { print $2; exit }
  ' "$1"
}

ARTI_IP=$(addr_of tests/leak/net.yaml arti)
NET_IP=$(addr_of tests/leak/net.yaml net)
for a in "$ARTI_IP" "$NET_IP"; do
  case "$a" in
    ""|*[!0-9.]*) echo "FAIL cannot read the arti and net addresses from tests/leak/net.yaml"; exit 1 ;;
  esac
done

# The first host address of the internal subnet, where Docker puts the gateway of a bridge. An
# internal network may report no gateway, so run.sh falls back to this address.
SUBNET=$(sed -n 's/^ *- subnet: *//p' tests/leak/net.yaml)
INT_GW_DEFAULT=${SUBNET%.*}.1
case "$INT_GW_DEFAULT" in
  *[!0-9.]*|.1) echo "FAIL cannot read the subnet from tests/leak/net.yaml"; exit 1 ;;
esac
