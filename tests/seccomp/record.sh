#!/usr/bin/env bash
# Records which syscalls each service makes, as input for docker/seccomp/*.json.
# Test-only tooling. Not part of `make verify`, and nothing here enters an image.
#
# How: the built binaries are copied out of the two images into a Debian
# "recorder" image that has strace (tests/seccomp/Dockerfile.recorder). They run
# there as UID 65532 with no capabilities, no-new-privileges, a read-only root
# and the same kind of networks as compose.yaml, so the server self-check
# passes. As in compose.yaml (P7-1), `mcp` runs with no network and reaches Arti
# through `net-serve`, which runs in its own container on the internal network.
# The socket of `net` is in a shared volume, read-only for `mcp`. Each workload
# runs under `strace -f`. The syscall names go to
# tests/seccomp/recorded/<service>.<arch>.txt (arch of the Docker daemon).
#
# Needs Docker and Tor (Arti bootstraps and the Tor Project canary is fetched,
# and nothing else). Takes several minutes. Run `docker compose build` first.
# Run it again on each architecture you ship, then tests/seccomp/gen-profile.py.
#
# A recording on a host with a vDSO clock path never shows `clock_gettime` (user space answers it).
# A host without one (an hpet clocksource, gVisor) makes the real call. gen-profile.py adds it
# to every profile from CLOCK_READ, and scripts/check-seccomp.py requires it. Do not read a missing
# clock call in a recording as "not needed".
set -eu
cd "$(dirname "$0")/../.."

ARCH=$(docker version --format '{{.Server.Arch}}')
REC=onion-researcher-seccomp-recorder:tmp
P=sc-rec
EXT=$P-ext
INT=$P-int
SUBNET=10.199.88.0/29
ARTI_IP=10.199.88.2
NET_IP=10.199.88.3
FAKE_IP=10.199.88.4
CANARY=2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion
INITIALIZE='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"seccomp-recorder","version":"0"}}}'
INITIALIZED='{"jsonrpc":"2.0","method":"notifications/initialized"}'
work=

cleanup() {
  docker rm -f "$P-arti" "$P-net" "$P-fake" "$P-fill" "$P-src-mcp" "$P-src-arti" >/dev/null 2>&1 || true
  docker network rm "$EXT" "$INT" >/dev/null 2>&1 || true
  docker volume rm "$P-bin" "$P-cfg" "$P-out" "$P-arti" "$P-run" "$P-run2" >/dev/null 2>&1 || true
  [ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
cleanup
work=$(mktemp -d "${TMPDIR:-/tmp}/seccomp-rec-XXXXXX")

echo "== recorder image, networks, volumes"
docker build -q -t "$REC" -f tests/seccomp/Dockerfile.recorder tests/seccomp >/dev/null
docker network create "$EXT" >/dev/null
docker network create --internal --subnet "$SUBNET" "$INT" >/dev/null
for v in bin cfg out arti run run2; do docker volume create "$P-$v" >/dev/null; done

# Binaries and config go in through a helper container. The images have no shell.
docker create --name "$P-src-mcp" onion-researcher/mcp:dev >/dev/null
docker create --name "$P-src-arti" onion-researcher/arti:dev >/dev/null
docker cp "$P-src-mcp:/onion-researcher-mcp" "$work/mcp"
docker cp "$P-src-arti:/usr/local/bin/arti" "$work/arti"
cp docker/arti/arti.toml "$work/arti.toml"
mkdir "$work/cfg"
printf '[[allow]]\nhost = "%s"\n' "$CANARY" > "$work/cfg/policy.toml"
docker create --name "$P-fill" -v "$P-bin:/opt/rec" -v "$P-cfg:/config" "$REC" true >/dev/null
docker cp "$work/mcp" "$P-fill:/opt/rec/mcp"
docker cp "$work/arti" "$P-fill:/opt/rec/arti"
docker cp "$work/arti.toml" "$P-fill:/opt/rec/arti.toml"
docker cp tests/seccomp/fake_origin.py "$P-fill:/opt/rec/fake_origin.py"
docker cp "$work/cfg/." "$P-fill:/config/"
# docker cp keeps the host UID. Arti refuses a config file with a foreign owner.
docker run --rm --user 0 -v "$P-bin:/opt/rec" -v "$P-cfg:/config" -v "$P-out:/out" \
  -v "$P-arti:/var/lib/arti" -v "$P-run:/run/net" -v "$P-run2:/run/net2" "$REC" sh -c '
  chown -R 0:0 /opt/rec /config
  # The socket folders of `net`: its own user writes them, as the named volume of compose.yaml.
  chown 65532:65532 /run/net /run/net2 && chmod 0700 /run/net /run/net2
  # A throwaway key for the fake origin on port 443. Nothing trusts it.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj /CN=fake.invalid -keyout /opt/rec/tls.key -out /opt/rec/tls.crt 2>/dev/null
  chmod 0644 /opt/rec/tls.key /opt/rec/tls.crt
  chmod 1777 /out
  mkdir -p /var/lib/arti/cache /var/lib/arti/state
  chown -R 65532:65532 /var/lib/arti && chmod -R 0700 /var/lib/arti'

# The same limits as compose.yaml, plus the default Docker seccomp profile
# (needed: strace uses ptrace, and the self-check wants a seccomp filter).
common=(--user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges:true
        --ulimit core=0 --tmpfs /tmp:size=64m,noexec,nosuid,nodev
        -v "$P-bin:/opt/rec:ro" -v "$P-out:/out")
STRACE=(strace -f -qq -s 0)

start_arti() { # <label>
  docker create --name "$P-arti" --network "$INT" --ip "$ARTI_IP" "${common[@]}" \
    -v "$P-arti:/var/lib/arti" "$REC" \
    "${STRACE[@]}" -o "/out/arti.$1.trace" /opt/rec/arti proxy -c /opt/rec/arti.toml \
    -o "proxy.socks_listen=\"$ARTI_IP:9150\"" \
    -o application.permit_debugging=true >/dev/null
  # Arti's process hardening refuses to run under a tracer, so it is off here.
  # Its two calls (prctl PR_SET_DUMPABLE, setrlimit CORE via prlimit64) are not
  # recorded. They are listed in EXTRA in gen-profile.py, from the secmem-proc source.
  docker network connect "$EXT" "$P-arti"
  docker start "$P-arti" >/dev/null
}
stop_arti() { # SIGTERM to the process, as `docker stop` would send it
  docker exec "$P-arti" pkill -TERM -x arti
  docker wait "$P-arti" >/dev/null
  docker rm "$P-arti" >/dev/null
}
# mcp_run <label> [docker flags] -- <mcp args>
mcp_run() {
  local label=$1; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done
  shift
  docker run --rm --name "$P-mcp-$label" --network none "${common[@]}" \
    -e "ONION_NET_SOCKET=/run/net/fetch.sock" -v "$P-run:/run/net:ro" \
    -v "$P-cfg:/config:ro" ${flags[@]+"${flags[@]}"} "$REC" \
    "${STRACE[@]}" -o "/out/mcp.$label.trace" /opt/rec/mcp "$@"
}
# start_net <label> <socks address> <socket volume>: `net-serve` under strace on the internal network.
# The container runs until stop_net.
start_net() {
  docker create --name "$P-net" --network "$INT" --ip "$NET_IP" "${common[@]}" \
    -e "ONION_SOCKS_ADDR=$2" -e "ONION_NET_SOCKET=/run/net/fetch.sock" -v "$3:/run/net" "$REC" \
    "${STRACE[@]}" -o "/out/net.$1.trace" /opt/rec/mcp net-serve >/dev/null
  docker start "$P-net" >/dev/null
}
stop_net() { # SIGTERM to the process, as `docker stop` would send it
  docker exec "$P-net" pkill -TERM -x mcp
  docker wait "$P-net" >/dev/null
  docker rm "$P-net" >/dev/null
}

echo "== arti, cold state: wait until the server self-check passes"
start_arti cold
start_net main "$ARTI_IP:9150" "$P-run"
ready=0
for i in $(seq 1 60); do
  if printf '%s\n%s\n' "$INITIALIZE" "$INITIALIZED" | mcp_run probe -i -- mcp >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 2
done
[ "$ready" = 1 ] || { echo "FAIL: the server never started under the recorder" >&2; exit 1; }

echo "== mcp: version, help, route check"
mcp_run version -- --version >/dev/null
mcp_run help -- --help >/dev/null
mcp_run route -- selftest --route-only >/dev/null 2>&1

echo "== mcp: MCP session (initialize, status, canary fetch)"
# A Tor fetch can time out. Retry: the last run overwrites the trace, and only a
# run that fetched the canary counts.
ok=0
for try in 1 2 3; do
  if python3 -I tests/container/mcp_session.py --stderr-file "$work/session.err" -- \
    docker run -i --rm --name "$P-mcp-session" --network none "${common[@]}" \
      -e "ONION_NET_SOCKET=/run/net/fetch.sock" -v "$P-run:/run/net:ro" -v "$P-cfg:/config:ro" "$REC" \
      "${STRACE[@]}" -o /out/mcp.session.trace /opt/rec/mcp mcp; then ok=1; break; fi
  echo "session attempt $try failed"
done
[ "$ok" = 1 ] || { echo "FAIL: no session fetched the canary" >&2; exit 1; }

echo "== mcp: audit-verify"
mcp_run verify -i -- audit-verify - < "$work/session.err" >/dev/null

echo "== mcp: selftest (canary fetch), repeated and fresh"
mcp_run selftest -- selftest --repeat 2 >/dev/null 2>&1
mcp_run selftest-fresh -- selftest --fresh >/dev/null 2>&1

echo "== arti: stop, then warm start on the same state, fetch again (net keeps running)"
stop_arti
start_arti warm
for i in $(seq 1 90); do
  if mcp_run warm -- selftest >/dev/null 2>&1; then break; fi
  sleep 2
done
stop_arti
stop_net

echo "== mcp: wider session against a local fake origin (big, gzip, chunked, redirects, refusals)"
# No Tor traffic: the fake plays the SOCKS proxy and every page, including the canary.
docker run -d --name "$P-fake" --network "$INT" --ip "$FAKE_IP" --user 65532:65532 --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true -v "$P-bin:/opt/rec:ro" "$REC" \
  python3 -I /opt/rec/fake_origin.py 9150 >/dev/null
sleep 2
# A second `net` points at the fake. The socket is in the second volume.
start_net hostile "$FAKE_IP:9150" "$P-run2"
python3 -I tests/seccomp/session_hostile.py --stderr-file "$work/hostile.err" -- \
  docker run -i --rm --name "$P-mcp-hostile" --network none "${common[@]}" \
    -e "ONION_NET_SOCKET=/run/net/fetch.sock" -v "$P-run2:/run/net:ro" -v "$P-cfg:/config:ro" "$REC" \
    "${STRACE[@]}" -o /out/mcp.hostile.trace /opt/rec/mcp mcp
stop_net
docker rm -f "$P-fake" >/dev/null

echo "== collect"
docker rm -f "$P-fill" >/dev/null
docker create --name "$P-fill" -v "$P-out:/out" "$REC" true >/dev/null
mkdir "$work/traces"
docker cp "$P-fill:/out/." "$work/traces"
python3 -I tests/seccomp/gen-profile.py names --arch "$ARCH" --out tests/seccomp/recorded "$work/traces"
