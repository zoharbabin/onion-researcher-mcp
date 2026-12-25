#!/usr/bin/env bash
# Shows check-leak-project.py accepts tests/leak and rejects each way a leak script could touch the
# default compose project or share a subnet. Each case is a copy of tests/leak with one edit.
set -u
cd "$(dirname "$0")/.."
python3 -I scripts/check-leak-project.py >/dev/null || { echo "FAIL: the repo's tests/leak is rejected"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0

# mk <case> <python statements; f(name) reads a leak file, w(name, text) writes it, add(line) appends to run.sh>
mk() {
  local d=$tmp/$1
  mkdir -p "$d/tests/container" "$d/tests/live"
  cp -R tests/leak "$d/tests/leak"
  cp tests/container/net.yaml "$d/tests/container/net.yaml"
  cp tests/live/net.yaml "$d/tests/live/net.yaml"
  python3 -I - "$d/tests/leak" "$2" <<'PY'
import os, sys
d = sys.argv[1]
def f(n): return open(os.path.join(d, n)).read()
def w(n, t): open(os.path.join(d, n), "w").write(t)
def add(line, n="run.sh"): w(n, f(n) + "\n" + line + "\n")
exec(sys.argv[2])
PY
}
ok()  { # name, edit: must be accepted
  mk "$1" "$2"
  python3 -I scripts/check-leak-project.py --root "$tmp/$1" >/dev/null 2>&1 || { echo "FAIL: rejected: $1"; fail=1; }
}
rej() { # name, edit, rule that must be named
  mk "$1" "$2"
  local out; out=$(python3 -I scripts/check-leak-project.py --root "$tmp/$1" 2>&1 >/dev/null); local rc=$?
  if [ "$rc" = 0 ]; then echo "FAIL: accepted: $1"; fail=1
  elif ! printf '%s' "$out" | grep -qF "[$3]"; then echo "FAIL: $1 rejected, but not by rule $3: $out"; fail=1; fi
}

ok  comment-names-default       'w("run.sh", f("run.sh") + "\n# not onion-researcher_tor-int, not 10.199.0.2, docker compose down\n")'
ok  continued-line-has-project  'w("run.sh", f("run.sh") + "\ndocker compose \\\n  -p \"$PROJECT\" down\n")'

ok  two-commands-both-have-project 'add("docker compose -p \"$PROJECT\" up -d && docker -H unix:///x.sock compose -p \"$PROJECT\" down")'
ok  compose-p-then-ps           'add("out=$(docker compose -p \"$PROJECT\" ps -q net)")'

rej compose-second-has-no-p     'add("docker compose -p \"$PROJECT\" up -d; docker compose down -v")' compose-project
rej compose-first-has-no-p      'add("docker compose down; docker compose -p \"$PROJECT\" up -d")' compose-project
rej compose-p-after-a-pipe      'add("docker compose down | cat; echo -p \"$PROJECT\"")' compose-project
rej compose-global-flag         'add("docker -H unix:///x.sock compose down")' compose-project
rej compose-global-flag-long    'add("docker --context other compose down -v")' compose-project
rej and-then-project            'add("docker compose down && docker compose -p \"$PROJECT\" up")' compose-project
rej pipe-then-project           'add("docker compose down | docker compose -p \"$PROJECT\" ps")' compose-project
rej command-word-backticks      'add("`which docker` compose down -v")' docker-variable
rej command-word-substitution   'add("$(which docker) compose down -v")' docker-variable
rej command-word-quoted         'add("\"docker\" compose down -v")' docker-variable
rej command-word-single-quoted  "add(\"'docker' compose down -v\")" docker-variable
rej project-name-prefix-only    'add("docker compose -p \"$PROJECT_OTHER\" down -v")' compose-project
rej variable-path-then-rm       'add("D=/usr/bin/docker; $D rm -f abc")' docker-variable
rej variable-from-command-v     'add("D=$(command -v docker)")' docker-variable
rej variable-from-which         'add("D=`which docker`")' docker-variable
rej variable-then-system-prune  'add("$D system prune -af")' docker-variable
rej variable-then-exec          'add("$D exec abc true")' docker-variable
rej quoted-subcommand           'add("docker \"compose\" down -v")' docker-variable
rej variable-subcommand         'add("docker $sub down -v")' docker-variable
rej docker-in-a-variable        'add("d=docker; $d compose down -v")' docker-variable
rej docker-in-a-quoted-variable 'add("DOCKER=\"docker\"")' docker-variable
rej variable-before-network     'add("$DOCKER network rm \"$(net_name tor-int)\"")' docker-variable
rej image-verb                  'add("docker image rm somebody")' container-name
rej container-verb              'add("docker container rm -f somebody")' container-name
rej system-verb                 'add("docker system df")' container-name
rej compose-no-project          'add("docker compose up -d arti net")' compose-project
rej compose-down-no-project     'add("docker compose -f compose.yaml -f tests/leak/probe.yaml down >/dev/null 2>&1", "negative.sh")' compose-project
rej compose-continued-no-project 'w("run.sh", f("run.sh") + "\ndocker compose \\\n  down\n")' compose-project
rej compose-hyphen-form         'add("docker-compose down")' compose-project
rej compose-literal-default     'add("docker compose -p onion-researcher down")' compose-project
rej compose-other-flag-p        'add("docker compose -f x.yaml -p other down")' compose-project
rej project-default-in-lib      's = f("lib.sh"); assert "onion-researcher-ltest" in s; w("lib.sh", s.replace("onion-researcher-ltest", "onion-researcher"))' default-project
rej default-network-name        'add("docker network inspect onion-researcher_tor-int")' default-project
rej default-container-name      'add("docker exec onion-researcher-arti-1 true")' default-project
rej default-net-container       'add("x=onion-researcher-net-1")' default-project
rej default-volume              'add("docker volume rm onion-researcher_state")' default-project
rej default-subnet-in-script    'add("nc -w 3 10.199.0.2 9150")' default-subnet
rej default-subnet-in-net-yaml  's = f("net.yaml"); w("net.yaml", s.replace("10.199.81.0/29", "10.199.0.0/29"))' default-subnet
rej network-not-from-project    'add("docker network inspect tor-int")' network-name
rej volume-not-from-project     'add("docker volume ls")' network-name
rej container-not-from-project  'add("docker rm -f somebody")' container-name
rej docker-stop-not-ours        'add("docker stop somebody")' container-name
rej docker-prune                'add("docker system prune -f")' container-name
rej literal-address-in-script   'add("nc -w 3 10.199.81.2 9150")' literal-address
rej subnet-of-container-suite   's = f("net.yaml"); w("net.yaml", s.replace("10.199.81.0/29", "10.199.77.0/29"))' subnet-clash
rej subnet-of-live-suite        's = f("net.yaml"); w("net.yaml", s.replace("10.199.81.0/29", "10.199.78.0/29"))' subnet-clash
rej subnet-80-is-reserved       's = f("net.yaml"); w("net.yaml", s.replace("10.199.81.0/29", "10.199.80.0/29"))' subnet-clash
rej subnet-line-missing         'w("net.yaml", f("net.yaml").replace("subnet:", "range:"))' subnet-clash

[ "$fail" = 0 ] && echo "leak-project-check-test: all cases behave" || echo "leak-project-check-test: FAILED"
exit "$fail"
