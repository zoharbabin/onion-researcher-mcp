#!/usr/bin/env bash
# The real arti image starts under the real docker/seccomp/arti.json. Needs Docker and the image
# `onion-researcher/arti:dev` (or ARTI_IMAGE). No Tor traffic: bootstrap is deferred and the
# container has no network. It runs on every pull request (`make test-seccomp`), because the
# release workflow starts the image only after the tag.
#
#   A. `arti --version` under the profile prints the name and exits 0
#   B. `arti proxy` with bootstrap deferred, with the hardening flags of compose.yaml (read-only,
#      all capabilities dropped, user 65532, no-new-privileges, state on a tmpfs), starts, listens
#      on the SOCKS address and keeps running
#   Known-false (each must be rejected by the same check):
#   C. an image with no binary
#   D. an image whose binary cannot start (a dynamic program, and the image has no loader)
#   E. the real image under the profile without `bind`: Arti cannot listen
#   F. the real image killed right after it listens: the final "still running" check must fail
set -u
cd "$(dirname "$0")/../.."
IMG=${ARTI_IMAGE:-onion-researcher/arti:dev}
PROFILE=docker/seccomp/arti.json
BUSYBOX=busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
P=onion-arti-start-neg
NAME=onion-arti-start-$$
fail=0
pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/start-arti-XXXXXX")
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; docker rmi -f "$P:missing" "$P:broken" >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# arti_starts <image> <profile> [kill]: prints why and returns 1 when the image does not start under the
# profile. With a third argument the container is killed right after it listens, which is what an
# image that listens and then exits looks like (known-false case F).
arti_starts() {
  local img=$1 profile=$2 out i
  out=$(docker run --rm --security-opt "seccomp=$profile" --network none --entrypoint /usr/local/bin/arti "$img" --version 2>&1)
  if [ $? -ne 0 ] || ! printf '%s' "$out" | grep -q '^Arti '; then
    echo "--version failed: $(printf '%s' "$out" | head -n 1)"; return 1
  fi
  docker rm -f "$NAME" >/dev/null 2>&1
  if ! docker run -d --name "$NAME" --read-only --cap-drop ALL --user 65532:65532 \
      --security-opt no-new-privileges:true --security-opt "seccomp=$profile" \
      --network none --ulimit core=0 \
      --tmpfs /tmp:size=64m,noexec,nosuid,nodev --tmpfs /var/lib/arti:size=64m,uid=65532,gid=65532 \
      "$img" -o application.defer_bootstrap=true -o 'proxy.socks_listen="127.0.0.1:9150"' >/dev/null 2>"$tmp/run.err"; then
    echo "docker run failed: $(tail -n 1 "$tmp/run.err")"; return 1
  fi
  for i in $(seq 1 20); do
    docker logs "$NAME" 2>&1 | grep -q 'Bootstrapping deferred' && break
    [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ] || break
    sleep 1
  done
  if ! docker logs "$NAME" 2>&1 | grep -q 'Listening on 127.0.0.1:9150'; then
    echo "it did not listen: $(docker logs "$NAME" 2>&1 | tail -n 1)"; docker rm -f "$NAME" >/dev/null 2>&1; return 1
  fi
  docker logs "$NAME" 2>&1 | grep -q 'Bootstrapping deferred' || { echo "no 'Bootstrapping deferred' line"; docker rm -f "$NAME" >/dev/null 2>&1; return 1; }
  [ -z "${3:-}" ] || docker kill "$NAME" >/dev/null 2>&1
  sleep 2
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
    echo "it exited after the start: $(docker logs "$NAME" 2>&1 | tail -n 1)"; docker rm -f "$NAME" >/dev/null 2>&1; return 1
  fi
  docker rm -f "$NAME" >/dev/null 2>&1
  return 0
}

if why=$(arti_starts "$IMG" "$PROFILE"); then
  pass "A and B the arti image starts under $PROFILE, listens, and keeps running"
else
  bad "A and B the arti image does not start under the profile: $why"
fi

printf 'FROM scratch\nUSER 65532:65532\nENTRYPOINT ["/usr/local/bin/arti", "proxy"]\n' | docker build -q -t "$P:missing" - >/dev/null \
  || { echo "FAIL cannot build the stub image"; exit 1; }
if why=$(arti_starts "$P:missing" "$PROFILE"); then bad "C an image with no binary was accepted"; else pass "C an image with no binary is rejected ($why)"; fi

printf 'FROM %s\nCOPY --from=%s /bin/busybox /usr/local/bin/arti\n' "$IMG" "$BUSYBOX" | docker build -q -t "$P:broken" - >/dev/null \
  || { echo "FAIL cannot build the stub image"; exit 1; }
if why=$(arti_starts "$P:broken" "$PROFILE"); then bad "D an image whose binary cannot start was accepted"; else pass "D an image whose binary cannot start is rejected ($why)"; fi

python3 -I - "$PROFILE" "$tmp/no-bind.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
for e in p["syscalls"]:
    e["names"] = [n for n in e["names"] if n != "bind"]
p["syscalls"] = [e for e in p["syscalls"] if e["names"]]
json.dump(p, open(sys.argv[2], "w"))
PY
if why=$(arti_starts "$IMG" "$tmp/no-bind.json"); then bad "E the image started under a profile without bind"; else pass "E the profile is applied: without bind the image does not start ($why)"; fi

if why=$(arti_starts "$IMG" "$PROFILE" kill); then bad "F a container that exits right after it listens was accepted"; else pass "F a container that listens and then exits is rejected ($why)"; fi

[ "$fail" -eq 0 ] && echo "start-arti: all checks passed" || echo "start-arti: FAILED"
exit "$fail"
