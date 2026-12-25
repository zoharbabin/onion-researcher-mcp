#!/usr/bin/env bash
# Shows that scripts/check-hardening.py passes the repo and fails when one
# hardening setting is removed. Each case edits a copy of the source files.
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

python3 -I scripts/check-hardening.py >/dev/null 2>&1 || { echo "FAIL: the repo fails its own gate"; fail=1; }

# mutate <name> <file> <python: replace s with the edited text> <expected message>
mutate() {
  local name=$1 file=$2 edit=$3 want=$4 root=$tmp/$1 err
  mkdir -p "$root/docker/mcp" "$root/docker/arti" "$root/crates"
  cp Cargo.toml compose.yaml "$root/"
  cp docker/mcp/Dockerfile "$root/docker/mcp/"
  cp docker/arti/Dockerfile docker/arti/arti.toml "$root/docker/arti/"
  for c in crates/*/Cargo.toml; do mkdir -p "$root/$(dirname "$c")"; cp "$c" "$root/$c"; done
  cp -R crates/server/src "$root/crates/server/src"
  python3 -I - "$root/$file" "$edit" <<'PY'
import sys
path, edit = sys.argv[1], sys.argv[2]
s = open(path).read()
before = s
exec(edit)
assert s != before, "the edit changed nothing"
open(path, "w").write(s)
PY
  if err=$(python3 -I scripts/check-hardening.py --root "$root" 2>&1 >/dev/null); then
    echo "FAIL: accepted: $name"; fail=1
  elif ! printf '%s' "$err" | grep -qF -- "$want"; then
    echo "FAIL: $name rejected for another reason: $err"; fail=1
  fi
}

mutate unsafe-warn      Cargo.toml  's = s.replace("unsafe_code = \"forbid\"", "unsafe_code = \"warn\"")' "unsafe_code"
mutate unsafe-missing   Cargo.toml  's = s.replace("unsafe_code = \"forbid\"\n", "")' "unsafe_code"
mutate panic-unwind     Cargo.toml  's = s.replace("panic = \"abort\"", "panic = \"unwind\"")' "panic must be"
mutate panic-missing    Cargo.toml  's = s.replace("panic = \"abort\"\n", "")' "panic must be"
mutate overflow-off     Cargo.toml  's = s.replace("overflow-checks = true", "overflow-checks = false")' "overflow-checks"
mutate overflow-missing Cargo.toml  's = s.replace("overflow-checks = true\n", "")' "overflow-checks"
mutate crate-no-lints   crates/core/Cargo.toml 's = s.replace("[lints]\nworkspace = true", "")' "crates/core/Cargo.toml"
mutate debug-build      docker/mcp/Dockerfile 's = s.replace("cargo auditable build --release", "cargo auditable build")' "--release"
mutate no-harden        docker/arti/Dockerfile 's = s.replace("vanguards,", "vanguards,").replace("harden,", "")' "harden"
mutate permit-debugging docker/arti/arti.toml 's = s.replace("permit_debugging = false", "permit_debugging = true")' "permit_debugging"
mutate bitflags-macro   crates/server/src/sandbox.rs 's = s.replace("AccessFs::ReadFile | AccessFs::ReadDir\n", "make_bitflags!(AccessFs::{ReadFile | ReadDir})\n")' "make_bitflags"
mutate bitflags-import  crates/server/src/sandbox.rs 's = "use landlock::make_bitflags;\n" + s' "make_bitflags"
mutate core-dumps-on    compose.yaml 's = s.replace("    core: 0", "    core: 1000000")' "ulimits.core"

[ "$fail" = 0 ] && echo "hardening-check: ok"
exit "$fail"
