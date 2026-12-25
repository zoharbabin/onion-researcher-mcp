#!/usr/bin/env bash
# Shows that docker/licenses/collect.sh writes the licence texts and rejects what has none.
# Fake crates, toolchain folder and libc.a. No network, no Docker.
set -u
cd "$(dirname "$0")/.." || exit 1
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
fail=0

# libc <version>: an ar archive with the one member the collector reads. Written by hand, since the
# ar of macOS drops a member that is not an object file.
libc() {
  { printf '!<arch>\n%-16s%-12s%-6s%-6s%-8s%-10s`\n' version.lo 0 0 0 644 "$((${#1} + 1))"
    printf '%s\0' "$1"
    [ $(((${#1} + 1) % 2)) = 0 ] || printf '\n'
  } > "$out/t/libc.a"
}

# A fresh tree: a copy of the real collector with its own list of crates without a licence file.
setup() {
  rm -rf "$out/t"
  mkdir -p "$out/t/reg/index/withtext-1.0.0/third_party" "$out/t/reg/index/nofile-2.0.0" \
    "$out/t/path/own" "$out/t/rust/licenses"
  cp -R docker/licenses "$out/t/collect"
  printf 'nofile|MIT OR Apache-2.0|Apache-2.0\nown|MIT|project\n' > "$out/t/collect/no-licence-file.txt"
  echo "licence of withtext" > "$out/t/reg/index/withtext-1.0.0/LICENSE-MIT"
  echo "licence of the bundled C code" > "$out/t/reg/index/withtext-1.0.0/third_party/COPYING"
  echo "not a text" > "$out/t/reg/index/withtext-1.0.0/license.rs"
  printf 'authors = [\n    "Some Author",\n]\n' > "$out/t/reg/index/nofile-2.0.0/Cargo.toml"
  echo "licence of this project" > "$out/t/project"
  echo "std notices" > "$out/t/rust/COPYRIGHT-library.html"
  for f in Apache-2.0 MIT LLVM-exception; do echo "standard $f text" > "$out/t/rust/licenses/$f.txt"; done
  libc 1.2.5
  printf '%s\n' \
    'withtext v1.0.0;MIT;https://example.org/w' \
    'withtext v1.0.0 (*);MIT;https://example.org/w' \
    'nofile v2.0.0;MIT OR Apache-2.0;https://example.org/n' \
    "own v0.1.0 ($out/t/path/own);MIT;" > "$out/t/crates"
}
run() {
  sh "$out/t/collect/collect.sh" --crates "$out/t/crates" --out "$out/t/out" --libc-a "$out/t/libc.a" \
    --project-license "$out/t/project" --registry "$out/t/reg" --rust-doc "$out/t/rust" > "$out/log" 2>&1
}

setup
if ! run; then echo "FAIL: good input rejected"; cat "$out/log"; fail=1; fi
text="$out/t/out/THIRD-PARTY.txt"
for want in "licence of withtext" "licence of the bundled C code" "standard Apache-2.0 text" \
  "licence of this project" "Some Author" "musl as a whole" "The LLVM Project" "withtext 1.0.0 | MIT"; do
  grep -qF "$want" "$text" || { echo "FAIL: the output lacks: $want"; fail=1; }
done
grep -qF "not a text" "$text" && { echo "FAIL: a source file went in as a licence text"; fail=1; }
[ "$(grep -c '^withtext 1.0.0 | ' "$text")" = 1 ] || { echo "FAIL: a repeated crate is listed twice"; fail=1; }
[ -s "$out/t/out/rust-std-COPYRIGHT.html" ] || { echo "FAIL: no standard library notices"; fail=1; }

# reject <name> <expected message> <command that breaks the tree>
reject() {
  setup
  (cd "$out/t" && eval "$3") || { echo "FAIL: the mutant $1 was not built"; fail=1; return; }
  if run; then echo "FAIL: accepted: $1"; fail=1
  elif ! grep -qF "$2" "$out/log"; then echo "FAIL: $1: rejected for another reason: $(head -n 3 "$out/log")"; fail=1; fi
}
reject "a crate with no licence file and no line" "withtext 1.0.0 has no licence text" \
  'rm -r reg/index/withtext-1.0.0/LICENSE-MIT reg/index/withtext-1.0.0/third_party'
reject "a crate with only a NOTICE file" "withtext 1.0.0 has no licence text" \
  'cd reg/index/withtext-1.0.0 && rm -r third_party && mv LICENSE-MIT NOTICE'
reject "a crate with an empty licence file" "withtext 1.0.0 has no licence text" \
  'cd reg/index/withtext-1.0.0 && rm -r third_party && : > LICENSE-MIT'
reject "a listed crate with another licence now" "says 'MIT OR Apache-2.0'" \
  'sed "s/^\(nofile v2.0.0\);MIT OR Apache-2.0;/\1;GPL-3.0;/" crates > c && mv c crates'
reject "a listed text that is not there" "is missing or empty" \
  'sed "s/|Apache-2.0$/|gone.txt/" collect/no-licence-file.txt > c && mv c collect/no-licence-file.txt'
reject "a crate with no source folder" "no source folder for nofile 2.0.0" 'rm -r reg/index/nofile-2.0.0'
reject "an empty crate list" "the crate list is missing or empty" ': > crates'
reject "a musl version with no notice" "the linked musl is 1.9.9" \
  'libc 1.9.9'
reject "no standard library notices" "no COPYRIGHT-library.html" 'rm rust/COPYRIGHT-library.html'

[ "$fail" = 0 ] && echo "collect-licences: ok (known-false cases rejected)"
exit "$fail"
