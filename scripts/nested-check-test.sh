#!/usr/bin/env bash
# Shows scripts/check-nested.py accepts the repo and rejects each way the nested suite or the
# gVisor docs could regress. Each case edits a copy of the files. The first case is the nested.sh
# of an earlier build (only `arti` started, no wait for `net`, `--add-runtime` without the flag).
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
FILES="tests/container/nested.sh docs/how-to/gvisor-and-rootless.md README.md tests/README.md docs/limits.md docs/explanation/threat-model.md compose.gvisor.yaml"

python3 -I scripts/check-nested.py >/dev/null 2>&1 || { echo "FAIL: the repo fails its own gate"; fail=1; }

copy_to() { # <root>
  local f
  for f in $FILES; do mkdir -p "$1/$(dirname "$f")"; cp "$f" "$1/$f"; done
}

# edit_file <path> <python: change s>
edit_file() {
  python3 -I - "$1" "$2" <<'PY'
import sys
path, edit = sys.argv[1], sys.argv[2]
s = open(path).read()
before = s
exec(edit)
assert s != before, "the edit changed nothing"
open(path, "w").write(s)
PY
}

# mutate <name> <file> <python: change s> <expected message>: must be rejected, for that reason
mutate() {
  local name=$1 file=$2 edit=$3 want=$4 root=$tmp/$1 err
  copy_to "$root"
  edit_file "$root/$file" "$edit" || { echo "FAIL: $name: the edit did not apply"; fail=1; return; }
  if err=$(python3 -I scripts/check-nested.py --root "$root" 2>&1 >/dev/null); then
    echo "FAIL: accepted: $name"; fail=1
  elif ! printf '%s' "$err" | grep -qF -- "$want"; then
    echo "FAIL: $name rejected for another reason: $err"; fail=1
  fi
}

# accept <name> <file> <python: change s>: a harmless change that must still pass
accept() {
  local name=$1 file=$2 edit=$3 root=$tmp/$1 err
  copy_to "$root"
  edit_file "$root/$file" "$edit" || { echo "FAIL: $name: the edit did not apply"; fail=1; return; }
  err=$(python3 -I scripts/check-nested.py --root "$root" 2>&1 >/dev/null) || { echo "FAIL: rejected: $name: $err"; fail=1; }
}

N=tests/container/nested.sh
D=docs/how-to/gvisor-and-rootless.md

# The old script: the defects together. Every one must be named.
old_root=$tmp/v090
copy_to "$old_root"
python3 -I - tests/container/nested.sh "$old_root/$N" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
s = s.replace(" arti net >/dev/null", " arti >/dev/null")
s = s.replace("State.Health.Status", "State.Status")
s = s.replace('printf \'{"runtimes"', 'printf \'{"runtimez"')
s = s.replace("docker:27-dind >/dev/null || exit 1", "docker:27-dind --add-runtime runsc=/usr/local/bin/runsc >/dev/null || exit 1", 1)
open(sys.argv[2], "w").write(s)
PY
err=$(python3 -I scripts/check-nested.py --root "$old_root" 2>&1 >/dev/null) && { echo "FAIL: accepted: the old nested.sh"; fail=1; }
for want in "up-net" "wait-healthy" "no-add-runtime" "runsc-json"; do
  printf '%s' "$err" | grep -qF -- "$want" || { echo "FAIL: the old nested.sh was not rejected by $want"; fail=1; }
done

# What nested.sh starts and waits for.
mutate no-net          $N 's = s.replace(" arti net >/dev/null", " arti >/dev/null")' "up-net"
mutate no-arti         $N 's = s.replace(" arti net >/dev/null", " net >/dev/null")' "up-net"
mutate net-substring   $N 's = s.replace(" arti net >/dev/null", " arti netx >/dev/null")' "up-net"
mutate no-health-read  $N 's = s.replace("State.Health.Status", "State.Status")' "wait-healthy"
mutate no-health-cmp   $N 's = s.replace("[ \"$net_health\" = healthy ] && break", "break")' "wait-healthy"
mutate no-fail-branch  $N 's = s.replace("FAIL net is not healthy", "net state")' "FAIL net is not healthy"
mutate fail-branch-ok  $N 's = s.replace("(last state: ${net_health:-unknown})\"; inner docker compose $files logs --tail 5 net arti 2>&1 | tail -n 10; exit 1;", "(last state: ${net_health:-unknown})\";")' "FAIL net is not healthy"
mutate loop-one-try    $N 's = s.replace("for _ in $(seq 1 60); do\n  # shellcheck disable=SC2086\n  net_cid", "for _ in $(seq 1 1); do\n  # shellcheck disable=SC2086\n  net_cid")' "wait-bound"
mutate loop-too-short  $N 's = s.replace("for _ in $(seq 1 60); do\n  # shellcheck disable=SC2086\n  net_cid", "for _ in $(seq 1 5); do\n  # shellcheck disable=SC2086\n  net_cid")' "wait-bound"
mutate loop-unbounded  $N 's = s.replace("for _ in $(seq 1 60); do\n  # shellcheck disable=SC2086\n  net_cid", "while true; do\n  # shellcheck disable=SC2086\n  net_cid")' "wait-bound"
mutate loop-no-sleep   $N 's = s.replace("  [ \"$net_health\" = healthy ] && break\n  sleep 2\ndone\n# shellcheck disable=SC2086\n[ \"$net_health\"", "  [ \"$net_health\" = healthy ] && break\ndone\n# shellcheck disable=SC2086\n[ \"$net_health\"")' "wait-sleep"
mutate loop-sleep-zero $N 's = s.replace("  [ \"$net_health\" = healthy ] && break\n  sleep 2\n", "  [ \"$net_health\" = healthy ] && break\n  sleep 0\n")' "wait-sleep"
mutate waits-on-arti   $N 's = s.replace("ps -q net 2>/dev/null | head -n 1)\n  net_health", "ps -q arti 2>/dev/null | head -n 1)\n  net_health")' "wait-on-net"

# What nested.sh registers in the inner daemon.
mutate add-runtime     $N 's = s.replace("docker:27-dind >/dev/null || exit 1", "docker:27-dind --add-runtime runsc=/usr/local/bin/runsc >/dev/null || exit 1", 1)' "no-add-runtime"
mutate daemon-no-flag  $N "s = s.replace(',\"runtimeArgs\":[\"--host-uds=open\"]', '')" "runtimeArgs is None"
mutate daemon-uds-all  $N 's = s.replace("--host-uds=open", "--host-uds=all")' "runtimeArgs"
mutate daemon-uds-none-open $N 's = s.replace("[\"--host-uds=open\"]", "[\"--host-uds=none,--host-uds=open\"]")' "runtimeArgs"
mutate daemon-two-args $N 's = s.replace("[\"--host-uds=open\"]", "[\"--debug\",\"--host-uds=open\"]")' "runtimeArgs"
mutate daemon-typo-key $N 's = s.replace("runtimeArgs", "runtimeargs")' "runtimeArgs is None"
mutate daemon-bad-json $N 's = s.replace("\"]}}}\\n", "\"]}}\\n")' "not valid JSON"
mutate daemon-renamed  $N 's = s.replace("\"runsc-uds\":{", "\"gvisor\":{")' "no runtimes.runsc-uds object"
mutate daemon-plain-runsc $N 's = s.replace("\"runsc-uds\":{", "\"runsc\":{")' "no runtimes.runsc-uds object"
mutate daemon-no-path  $N 's = s.replace("\"path\":\"/usr/local/bin/runsc\",", "")' "path"
mutate daemon-rel-path $N 's = s.replace("\"path\":\"/usr/local/bin/runsc\"", "\"path\":\"runsc\"")' "path"
mutate no-cp-etc       $N 's = s.replace("  docker cp \"$tmp/etc/docker\" \"$NAME:/etc/\" || exit 1\n", "")' "runsc-copy"
mutate cp-elsewhere    $N 's = s.replace("\"$NAME:/etc/\"", "\"$NAME:/tmp/\"")' "runsc-copy"
mutate json-elsewhere  $N 's = s.replace("> \"$tmp/etc/docker/daemon.json\"", "> \"$tmp/daemon.json\"")' "runsc-copy"
mutate compose-plain-runsc compose.gvisor.yaml 's = s.replace("runtime: runsc-uds", "runtime: runsc")' "runtime-name"
mutate compose-one-plain compose.gvisor.yaml 's = s.replace("  watch:\n    runtime: runsc-uds", "  watch:\n    runtime: runsc")' "runtime-name"
mutate compose-no-runtime compose.gvisor.yaml 's = s.replace("    runtime: runsc-uds\n", "")' 'has no `runtime:` line'

# The docs and the override.
mutate doc-json-no-flag $D 's = s.replace("\"runtimeArgs\":[\"--host-uds=open\"]", "\"runtimeArgs\":[]")' "runtimeArgs"
mutate doc-json-bad    $D 's = s.replace("\"--host-uds=open\"]}}}\n```", "\"--host-uds=open\"]}}\n```")' "not valid JSON"
mutate doc-json-typo   $D 's = s.replace("\"runtimeArgs\"", "\"runtimeargs\"")' "runtimeArgs"
mutate doc-json-name   $D 's = s.replace("{\"runtimes\":{\"runsc-uds\":", "{\"runtimes\":{\"runsc-x\":")' "no runtimes.runsc-uds object"
mutate doc-json-plain  $D 's = s.replace("{\"runtimes\":{\"runsc-uds\":", "{\"runtimes\":{\"runsc\":")' "no runtimes.runsc-uds object"
mutate doc-no-json     $D 's = s.replace("```json", "```text").replace("\"runtimes\"", "runtimes")' "has no json block"
mutate doc-install     $D 's = s.replace("```bash\nsudo systemctl restart docker", "```bash\nsudo runsc install\nsudo systemctl restart docker")' "runsc install"
mutate doc-uds-all     $D 's = s.replace("```bash\nsudo systemctl restart docker", "```bash\nsudo runsc install -- --host-uds=all\nsudo systemctl restart docker")' "host-uds=all"
mutate readme-install  tests/README.md 's = s + "\n```bash\nsudo runsc install\n```\n"' "runsc install"
mutate limits-no-flag  docs/limits.md 's = s.replace("--host-uds=open", "the uds flag")' "docs/limits.md does not name"
mutate threat-no-flag  docs/explanation/threat-model.md 's = s.replace("--host-uds=open", "the uds flag")' "docs/explanation/threat-model.md does not name"
mutate compose-no-flag compose.gvisor.yaml 's = s.replace("--host-uds=open", "the uds flag")' "compose.gvisor.yaml does not name"
# A warning sentence is not a command.
accept doc-warning     $D 's = s.replace("Keep the name `runsc-uds`", "Do not use `sudo runsc install` alone. Keep the name `runsc-uds`")'

[ "$fail" = 0 ] && echo "nested-check-test: all cases passed"
exit "$fail"
