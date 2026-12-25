#!/usr/bin/env bash
# Live run: the real server under the real compose stack, against the real Tor network.
# Opt-in. Needs ONION_LIVE=1, Docker and `make images`. Never part of `make verify` or CI.
#
#   ONION_LIVE=1 tests/live/run.sh        (or: ONION_LIVE=1 make test-live)
#
# Scenarios (tests/live/live_run.py, hunt scenarios in tests/live/hunt_live.py): strict mode,
# discover mode with a scripted client, search, resilience and latency, the HTTPS certificate check of
# `onion_verify` (port 443 of a few Tor Project services), the O-10 index checks (tests/live/o10_live.py),
# `onion_hunt` (phase 4:
# happy path, nothing found, mixed sources, engagement gates, person run tagged, Arti stopped
# during a hunt, latency and memory), and the audit trail. The Arti log and a packet capture are
# judged here. The only onions contacted are the Tor Project's own services from
# https://onion.torproject.org/, the two hosts of the `[o10-extra]` section of pinned_hosts.txt, and,
# only when `untrusted` is named, the sources the operator lists in the gitignored file
# config/untrusted-live.toml (AGENTS.md "Tor traffic"). Open mode is never enabled.
#
# Own compose project (`onion-researcher-live`) and subnet (tests/live/net.yaml), so it runs next
# to a dev stack and the other suites. Config folders live under $TMPDIR, which the Docker VM
# must share. Everything it starts is removed on exit, also after a failure.
#
# A SIGKILL skips the EXIT cleanup below and leaves $TMPDIR/onion-container-* (policy copy with the
# operator hosts, Arti log, mcp stderr). Delete them by hand, see tests/README.md.
#
# Environment:
#   ONION_LIVE_OUT   File that receives the JSON lines (no address in them). Default: none.
#   ONION_LIVE_PCAP  0 skips the packet capture. Default 1 (needs a Linux Docker engine and `apk`
#                    access to build the capture image once). With `untrusted` in ONION_LIVE_ONLY the
#                    bridge capture to a file is never started (it would hold onion names and page
#                    bytes on disk). Only the per-window SYN counts, printed to stdout, run.
#   ONION_LIVE_ONLY  Comma list of scenarios: strict, discover, search, resilience, cert, hunt (or hunt_a,
#                    hunt_c, hunt_d, hunt_e, hunt_f, hunt_i, hunt_j, hunt_k, hunt_l, hunt_declare), evidence, omg_live, o10, tls_onion, untrusted, audit.
#                   Default all except `untrusted`. `untrusted` reads the operator file config/untrusted-live.toml
#                   (gitignored, example: examples/untrusted-live.example.toml) and refuses with exit 2 if it is
#                   missing, bad, or names a host that its policy file does not allow.
set -u
. "$(dirname "$0")/../container/lib.sh"

if [ "${ONION_LIVE:-}" != "1" ]; then
  echo "refusing to run: this suite uses the Tor network. Run it as: ONION_LIVE=1 $0" >&2
  exit 2
fi

PROJECT=${LIVE_PROJECT:-onion-researcher-live}
PCAP_IMG=onion-researcher/pcap:dev
MCP_IP=10.199.78.3  # the `net` service: the only one on tor-int that dials Arti (`mcp` has no network)
ARTI_IP=10.199.78.2
# lib.sh scans for any v3 address (this covers the engine host and every other onion), `.onion`,
# and the canary labels. The engine's name is added.
LOG_LEAK_RE="$LOG_LEAK_RE|vormweb"

dc() {
  local cfg=$1; shift
  [ "$1" = "--" ] && shift
  ONION_CONFIG_HOST_DIR="$cfg" docker compose -p "$PROJECT" -f compose.yaml -f tests/live/net.yaml "$@"
}

built_pcap_image=0
cleanup() {
  docker rm -f pcap-live-int pcap-live-ext pcap-live-win >/dev/null 2>&1
  [ -n "$tmp_root" ] || return 0
  dc "$tmp_root" -- down -v --remove-orphans >/dev/null 2>&1
  # One-off `mcp` containers that a killed driver left behind.
  docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | xargs docker rm -f >/dev/null 2>&1
  [ "$built_pcap_image" -eq 1 ] && docker rmi "$PCAP_IMG" >/dev/null 2>&1
  rm -rf "$tmp_root"
}
make_tmp
trap cleanup EXIT
trap 'exit 130' INT TERM

for img in onion-researcher/mcp:dev onion-researcher/arti:dev; do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "FAIL image $img is missing: run \`make images\` first" >&2; exit 1; }
done

# Preconditions that need no container: pinned hosts, the clearnet list, the denylist snapshot.
python3 -I tests/live/live_run.py --preflight --only "${ONION_LIVE_ONLY:-strict}" || exit 2

cfg0=$tmp_root/cfg-start
mkdir -p "$cfg0"
echo "== start Arti (project $PROJECT)"
if start_arti "$cfg0"; then
  pass "arti is up and the server's start-up self-check passes"
else
  bad "arti did not come up"
  dc "$cfg0" -- logs --tail 20 arti 2>&1 | tail -n 20
  exit 1
fi

# What to capture. With `untrusted` selected, no capture is written to disk: a pcap holds the SOCKS
# CONNECT (the onion name) and page bytes. Only the per-window SYN counter runs, and it prints
# counts to stdout. (`o10_checks.capture_plan` decides, and an offline test holds it.)
run_only=${ONION_LIVE_ONLY:-strict,discover,search,resilience,cert,hunt,evidence,omg_live,o10,tls_onion,audit}
plan=$(python3 -I tests/live/o10_checks.py capture-plan "$run_only" "${ONION_LIVE_PCAP:-1}") || exit 2
bridge_write=0; window=0
case "$plan" in
  "bridge_write=1 window=1") bridge_write=1; window=1 ;;
  "bridge_write=0 window=1") window=1 ;;
  "bridge_write=0 window=0") ;;
  *) echo "live: bad capture plan" >&2; exit 2 ;;
esac
[ "$bridge_write" -eq 1 ] || [ "$window" -eq 0 ] || \
  echo "info no capture is written to disk in this run (untrusted sources); window counts only"

pcap=0
wcap=0
if [ "$window" -eq 1 ]; then
  if ! docker image inspect "$PCAP_IMG" >/dev/null 2>&1; then
    if docker build -q -t "$PCAP_IMG" -f - . >/dev/null 2>&1 <<'DOCKERFILE'
FROM alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache tcpdump
DOCKERFILE
    then built_pcap_image=1; fi
  fi
  if docker image inspect "$PCAP_IMG" >/dev/null 2>&1; then
    wcap=1
    if [ "$bridge_write" -eq 1 ]; then
      br() { echo "br-$(docker network inspect "${PROJECT}_$1" --format '{{.Id}}' | cut -c1-12)"; }
      mkdir -p "$tmp_root/cap"
      for pair in "pcap-live-int $(br tor-int)" "pcap-live-ext $(br tor-ext)"; do
        set -- $pair
        docker run -d --rm --name "$1" --net=host --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
          -v "$tmp_root/cap:/cap" "$PCAP_IMG" tcpdump -nn -U -i "$2" -w "/cap/$1.pcap" >/dev/null && pcap=1
      done
      sleep 2
    fi
  else
    echo "info packet capture skipped: the capture image could not be built here"
  fi
fi

echo "== scenarios"
compose_json=$(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \
  docker compose -p "$PROJECT" -f compose.yaml -f tests/live/net.yaml)
args=(--compose "$compose_json" --tmp "$tmp_root" --only "$run_only"
  --mcp-ip "$MCP_IP" --arti-ip "$ARTI_IP")
# With a capture image the hunt scenarios also count new connections to Arti per window.
[ "$wcap" -eq 1 ] && args+=(--pcap-image "$PCAP_IMG")
[ -n "${ONION_LIVE_OUT:-}" ] && args+=(--out "$ONION_LIVE_OUT")
# In the background, so that a signal reaches it: the driver closes its sessions on SIGTERM.
python3 -I tests/live/live_run.py "${args[@]}" --blocked-file "$tmp_root/blocked" &
driver=$!
trap 'kill -TERM "$driver" 2>/dev/null; wait "$driver" 2>/dev/null; exit 130' INT TERM
wait "$driver"
code=$?
trap 'exit 130' INT TERM
[ "$code" -eq 0 ] || fail=1
[ "$code" -ne 2 ] || { echo "live: the driver refused to run" >&2; exit 2; }
blocked=$(cat "$tmp_root/blocked" 2>/dev/null)

echo "== no onion address or name in the Arti log"
dc "$tmp_root" -- logs --no-color arti >"$tmp_root/arti.log" 2>&1
scan_log "arti log after the live run" "$tmp_root/arti.log"

if [ "$pcap" -eq 1 ]; then
  echo "== packet capture on both bridges"
  sleep 2
  docker stop pcap-live-int pcap-live-ext >/dev/null 2>&1
  rd() { docker run --rm -v "$tmp_root/cap:/cap" "$PCAP_IMG" tcpdump -nn -e -r "/cap/$1.pcap" 2>/dev/null; }
  rd pcap-live-int >"$tmp_root/int.txt"
  rd pcap-live-ext >"$tmp_root/ext.txt"
  echo "info int bridge packets: $(wc -l <"$tmp_root/int.txt" | tr -d ' ')  ext bridge packets: $(wc -l <"$tmp_root/ext.txt" | tr -d ' ')"
  python3 -I tests/leak/pcap_judge.py "$tmp_root/int.txt" "$tmp_root/ext.txt" "$MCP_IP" "$ARTI_IP" || fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "live: FAILED"
elif [ "${blocked:-0}" -gt 0 ]; then
  echo "live: passed with $blocked blocked (all listed as expected in live_run.py)"
else
  echo "live: all checks passed"
fi
exit "$fail"
