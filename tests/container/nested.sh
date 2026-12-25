#!/usr/bin/env bash
# Runs the compose stack under gVisor or under rootless Docker, inside a Docker daemon of its own.
# Task P7-2. Not part of `make verify`. Needs Docker, the images `onion-researcher/mcp:dev` and
# `onion-researcher/arti:dev` (`make images`, or MCP_IMAGE and ARTI_IMAGE name other tags), and the Tor network (Arti bootstraps and only the
# Tor Project canary is fetched).
#
#   tests/container/nested.sh gvisor     mcp and watch under runsc-uds (compose.gvisor.yaml). The
#                                        sandbox must be `unavailable`: gVisor has no Landlock.
#                                        runsc is registered as `runsc-uds` with `--host-uds=open`, so a sandboxed
#                                        process can open the unix socket of `net` (see below).
#   tests/container/nested.sh rootless   the stack under rootless Docker. The sandbox must be
#                                        `enforced`, with ONION_SANDBOX_REQUIRE=1.
#
# How: a PRIVILEGED container runs a second Docker daemon (docker:27-dind, or
# docker:27-dind-rootless). Your own daemon is not changed, and no runtime is installed on it.
# The inner daemon has no published port. The container and its volumes are removed on exit.
# Both modes start `arti` and `net` and wait for `net` to be healthy, because since the split fetcher
# `mcp` reaches Tor only through the unix socket of `net`. `scripts/check-nested.py` (in `make verify`)
# fails when this script stops doing so, or registers runsc without `--host-uds=open`.
# Rootless on Ubuntu 24.04: the host needs `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`,
# or the inner daemon fails with "fork/exec /proc/self/exe: operation not permitted". The script does
# not change host settings. Revert with the same command and `=1`.
# For gVisor the runsc release is downloaded from storage.googleapis.com and its SHA-512 is checked
# before use. Everything in the archive goes to /usr/local/bin: it holds a `gvisor-bin/` folder next
# to `runsc`, and a release fails without it. The driver is tests/container/mcp_session.py (the same
# checks as `make test-container` baseline: status, Tor ready, canary fetch).
set -u
cd "$(dirname "$0")/../.."
mode=${1:-}
case "$mode" in gvisor|rootless) ;; *) echo "usage: $0 gvisor|rootless" >&2; exit 2 ;; esac
command -v docker >/dev/null 2>&1 || { echo "nested: Docker is needed" >&2; exit 1; }
MCP_IMG=${MCP_IMAGE:-onion-researcher/mcp:dev}
ARTI_IMG=${ARTI_IMAGE:-onion-researcher/arti:dev}
for img in "$MCP_IMG" "$ARTI_IMG"; do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "nested: image $img is missing, run make images" >&2; exit 1; }
done

NAME=onion-nested-$mode-$$
tmp=$(mktemp -d)
fail=0
cleanup() { docker rm -f -v "$NAME" >/dev/null 2>&1; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$mode" = gvisor ]; then
  arch=$(docker version --format '{{.Server.Arch}}')
  case "$arch" in arm64) garch=aarch64 ;; amd64) garch=x86_64 ;; *) echo "nested: no gVisor build for $arch" >&2; exit 1 ;; esac
  url=https://storage.googleapis.com/gvisor/releases/release/latest/$garch
  mkdir -p "$tmp/dl" "$tmp/gv"
  curl -sSfL -m 600 -o "$tmp/dl/gvisor.tar.bz2" "$url/gvisor.tar.bz2" -o "$tmp/dl/gvisor.tar.bz2.sha512" "$url/gvisor.tar.bz2.sha512" || { echo "nested: download failed" >&2; exit 1; }
  want=$(cut -d' ' -f1 "$tmp/dl/gvisor.tar.bz2.sha512")
  got=$(shasum -a 512 "$tmp/dl/gvisor.tar.bz2" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "nested: gVisor download does not match its SHA-512" >&2; exit 1; }
  tar -xjf "$tmp/dl/gvisor.tar.bz2" -C "$tmp/gv"
  docker create --name "$NAME" --privileged -e DOCKER_TLS_CERTDIR= docker:27-dind >/dev/null || exit 1
  docker cp "$tmp/gv/." "$NAME:/usr/local/bin/" || exit 1
  # `--host-uds=open` lets a sandboxed process open an existing unix socket on a host mount. `mcp`
  # and `watch` need it for the socket of `net`. It cannot be passed to `--add-runtime`, so the
  # runtime goes in daemon.json, under the name `runsc-uds` that compose.gvisor.yaml uses. Only the `net-run` volume is mounted into `mcp` and `watch`.
  mkdir -p "$tmp/etc/docker"
  printf '{"runtimes":{"runsc-uds":{"path":"/usr/local/bin/runsc","runtimeArgs":["--host-uds=open"]}}}\n' > "$tmp/etc/docker/daemon.json"
  docker cp "$tmp/etc/docker" "$NAME:/etc/" || exit 1
  inner() { docker exec -i -w /opt/repo "$NAME" "$@"; }
  files="-f compose.yaml -f compose.gvisor.yaml"
  want_sandbox=unavailable
  extra_env=""
else
  docker create --name "$NAME" --privileged -e DOCKER_TLS_CERTDIR= docker:27-dind-rootless >/dev/null || exit 1
  inner() { docker exec -i -e DOCKER_HOST=unix:///run/user/1000/docker.sock -w /home/rootless/repo "$NAME" "$@"; }
  files="-f compose.yaml"
  want_sandbox=enforced
  extra_env="-e ONION_SANDBOX_REQUIRE=1"
fi
docker start "$NAME" >/dev/null || exit 1

echo "== wait for the inner Docker daemon"
ready=0
for _ in $(seq 1 60); do
  if [ "$mode" = rootless ]; then
    docker exec -e DOCKER_HOST=unix:///run/user/1000/docker.sock "$NAME" docker info >/dev/null 2>&1 && { ready=1; break; }
  else
    docker exec "$NAME" docker info >/dev/null 2>&1 && { ready=1; break; }
  fi
  sleep 2
done
[ "$ready" = 1 ] || { echo "FAIL the inner daemon did not start"; docker logs "$NAME" 2>&1 | tail -n 5; exit 1; }

repo=/opt/repo
[ "$mode" = rootless ] && repo=/home/rootless/repo
docker exec -u root "$NAME" mkdir -p "$repo/config" || exit 1
for f in compose.yaml compose.gvisor.yaml; do docker cp "$f" "$NAME:$repo/$f" || exit 1; done
docker cp docker "$NAME:$repo/docker" || exit 1
# The canary on the allowlist, so onion_fetch may read it. World readable: under rootless the
# container user is not the owner of a bind-mounted file (see the operator guide).
printf '[[allow]]\nhost = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"\n' > "$tmp/policy.toml"
docker cp "$tmp/policy.toml" "$NAME:$repo/config/policy.toml" || exit 1
docker exec -u root "$NAME" sh -c "chmod 755 $repo/config && chmod 644 $repo/config/policy.toml" || exit 1
[ "$mode" = rootless ] && docker exec -u root "$NAME" chown -R rootless:rootless "$repo"

echo "== load the images"
docker save "$MCP_IMG" "$ARTI_IMG" | inner docker load >/dev/null || { echo "FAIL image load"; exit 1; }
inner docker tag "$MCP_IMG" onion-researcher/mcp:dev && inner docker tag "$ARTI_IMG" onion-researcher/arti:dev || { echo "FAIL image tag"; exit 1; }

echo "== start Arti and net, run one MCP session ($mode)"
# `mcp` has no network. It reaches Arti only through the unix socket of `net`.
# shellcheck disable=SC2086
inner docker compose $files up -d --no-build arti net >/dev/null 2>&1 || { echo "FAIL compose up arti net"; exit 1; }
# The health check of `net` gives its first verdict after the start period (40 s).
net_health=""
for _ in $(seq 1 60); do
  # shellcheck disable=SC2086
  net_cid=$(inner docker compose $files ps -q net 2>/dev/null | head -n 1)
  net_health=$(inner docker inspect -f '{{.State.Health.Status}}' "$net_cid" 2>/dev/null)
  [ "$net_health" = healthy ] && break
  sleep 2
done
# shellcheck disable=SC2086
[ "$net_health" = healthy ] || { echo "FAIL net is not healthy (last state: ${net_health:-unknown})"; inner docker compose $files logs --tail 5 net arti 2>&1 | tail -n 10; exit 1; }
if [ "$mode" = rootless ]; then
  exec_args=(docker exec -i -e DOCKER_HOST=unix:///run/user/1000/docker.sock -w "$repo" "$NAME")
else
  exec_args=(docker exec -i -w "$repo" "$NAME")
fi
# shellcheck disable=SC2086
if python3 -I tests/container/mcp_session.py --sandbox "$want_sandbox" --stderr-file "$tmp/session.err" -- \
     "${exec_args[@]}" docker compose $files run --rm -T --no-deps $extra_env mcp; then
  echo "ok   $mode: stack runs, sandbox is $want_sandbox, canary fetched"
else
  echo "FAIL $mode: session"; fail=1
fi
grep -v '^{' "$tmp/session.err" | head -n 6

if [ "$mode" = gvisor ]; then
  echo "== a required sandbox must stop the server under gVisor (known-false)"
  # shellcheck disable=SC2086
  code=$(printf '' | inner docker compose $files run --rm -T --no-deps -e ONION_SANDBOX_REQUIRE=1 mcp >/dev/null 2>"$tmp/req.err"; echo $?)
  if [ "$code" = 77 ] && grep -q 'the sandbox is required' "$tmp/req.err"; then
    echo "ok   ONION_SANDBOX_REQUIRE=1 under gVisor exits 77"
  else
    echo "FAIL required sandbox under gVisor: exit $code"; fail=1
  fi
fi

[ "$fail" = 0 ] && echo "nested $mode: all checks passed"
exit "$fail"
