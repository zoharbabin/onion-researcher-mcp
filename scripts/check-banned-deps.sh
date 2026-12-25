#!/usr/bin/env bash
# Fails if the dependency tree contains a crate from a banned family.
# cargo-deny bans exact names only, so prefix families are checked here.
# Read-only. Safe to run any time.
set -euo pipefail

banned='^(arti|tor|hickory|trust-dns)-'
own='^onion-researcher-'

names=$(cargo tree --workspace --all-features --locked --prefix none --format '{p}' \
  | awk '{print $1}' | sort -u)

hits=$(printf '%s\n' "$names" | grep -Ev "$own" | grep -E "$banned" || true)

if [ -n "$hits" ]; then
  echo "banned dependency families found:" >&2
  printf '  %s\n' $hits >&2
  exit 1
fi
# The test fakes must never ship in the server binary.
if cargo tree -e normal -p onion-researcher-mcp --locked --prefix none --format '{p}' | grep -q '^onion-researcher-testkit'; then
  echo "testkit is a normal dependency of the server binary" >&2
  exit 1
fi
# The fuzz crate (P7-3) is outside the workspace, with its own manifest and lockfile, so the
# `cargo tree` above does not see it. check-fuzz.sh reads both files and runs the same family
# rules, and checks that the fuzz engine stays out of the main lockfile.
"$(dirname "$0")/check-fuzz.sh"
echo "banned-deps: ok ($(printf '%s\n' "$names" | wc -l | tr -d ' ') crates checked)"
