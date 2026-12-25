#!/usr/bin/env bash
# Shows that check-release-notes.sh passes the real notes and rejects notes that lose a required part.
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
scripts/check-release-notes.sh >/dev/null || { echo "FAIL: the current notes are rejected"; fail=1; }
ver=$(awk '/^\[workspace.package\]/{p=1; next} /^\[/{p=0} p && /^version = /{gsub(/"/, "", $3); print $3; exit}' Cargo.toml)
notes=docs/releases/v$ver.md
mut() { # name sed-expression
  sed "$2" "$notes" > "$tmp/$1.md"
  if scripts/check-release-notes.sh "$tmp/$1.md" >/dev/null 2>&1; then echo "FAIL: accepted notes without: $1"; fail=1; fi
}
mut not-verified '/^## Not verified yet$/d'
mut limits '/^## Limits and open questions$/d'
# Known-false: the heading stays, the list does not. An empty body, and a body with prose and no bullet.
awk '/^## /{p = ($0 == "## Not verified yet")} !p || /^## /' "$notes" > "$tmp/empty-body.md"
awk '/^## /{p = ($0 == "## Not verified yet")} !(p && /^- /)' "$notes" > "$tmp/no-bullets.md"
for c in empty-body no-bullets; do
  grep -q '^## Not verified yet$' "$tmp/$c.md" || { echo "FAIL: the case $c lost its heading"; fail=1; }
  if scripts/check-release-notes.sh "$tmp/$c.md" >/dev/null 2>&1; then echo "FAIL: accepted a Not verified yet section with $c"; fail=1; fi
done
# A bullet in another section must not count.
awk '/^## /{p = ($0 == "## Not verified yet")} !(p && /^- /)' "$notes" | sed 's/^## Limits and open questions$/&\n- a bullet in another section/' > "$tmp/other-section.md"
if scripts/check-release-notes.sh "$tmp/other-section.md" >/dev/null 2>&1; then echo "FAIL: a bullet in another section counted"; fail=1; fi
mut tag-mode 's/denylist = "tag"/denylist = other/g'
mut child-abuse 's/[Cc]hild abuse/child/g'
mut offence 's/offence/problem/g'
: > "$tmp/empty.md"
if scripts/check-release-notes.sh "$tmp/empty.md" >/dev/null 2>&1; then echo "FAIL: accepted an empty file"; fail=1; fi
if scripts/check-release-notes.sh "$tmp/none.md" >/dev/null 2>&1; then echo "FAIL: accepted a missing file"; fail=1; fi
[ "$fail" = 0 ] && echo "release-notes-check: ok"
exit "$fail"
