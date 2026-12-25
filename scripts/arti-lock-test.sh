#!/usr/bin/env bash
# Known-false cases for scripts/check-arti-lock.py. No network, no Docker.
set -u
cd "$(dirname "$0")/.." || exit 1
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
fail=0

# case <name> <file> <python expression on the text `s`>: the gate must reject the changed copy.
case_() {
  rm -rf "$out/r"; mkdir -p "$out/r/docker/arti"
  cp docker/arti/Dockerfile docker/arti/Cargo.lock docker/arti/lock-changes.txt "$out/r/docker/arti/"
  python3 -I -c '
import re, sys
p, expr = sys.argv[1:3]
s = open(p).read()
t = eval(expr)
assert t != s, "mutant changed nothing"
open(p, "w").write(t)
' "$out/r/docker/arti/$2" "$3" || { echo "FAIL: the mutant $1 was not built"; fail=1; return; }
  if python3 -I scripts/check-arti-lock.py --root "$out/r" >/dev/null 2>&1; then echo "FAIL: accepted: $1"; fail=1; fi
}

python3 -I scripts/check-arti-lock.py >/dev/null || { echo "FAIL: the real lock is rejected"; fail=1; }
case_ "another crate moved" Cargo.lock 're.sub(r"(name = \"anyhow\"\nversion = \")[^\"]*", r"\g<1>9.9.9", s)'
case_ "another checksum changed" Cargo.lock 're.sub(r"(name = \"anyhow\"\n.*\n.*\nchecksum = \")..", r"\g<1>zz", s)'
case_ "a crate added" Cargo.lock 's + "\n[[package]]\nname = \"extra\"\nversion = \"1.0.0\"\n"'
case_ "a crate removed" Cargo.lock 're.sub(r"\[\[package\]\]\nname = \"anyhow\"\n(.+\n)*\n", "", s)'
case_ "a listed crate moved again" Cargo.lock 's.replace("version = \"1.0.157\"", "version = \"1.0.158\"")'
case_ "a listed change dropped from the list" lock-changes.txt 're.sub(r"^serde_json .*\n", "", s, flags=re.M)'
case_ "a change that is not a patch update" lock-changes.txt 's.replace(" 1.0.157 ", " 1.1.0 ")'
case_ "ARTI_VERSION moved without a new lock" Dockerfile 's.replace("ARG ARTI_VERSION=", "ARG ARTI_VERSION=9")'
case_ "version moved in the list only" lock-changes.txt 're.sub(r"^arti .*$", "arti 9.9.9", s, flags=re.M)'
case_ "a wrong published hash" lock-changes.txt 're.sub(r"(published-lock-sha256 )..", r"\g<1>00", s)'

[ "$fail" = 0 ] && echo "arti-lock: known-false cases rejected"
exit "$fail"
