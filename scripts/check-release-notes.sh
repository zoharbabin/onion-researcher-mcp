#!/usr/bin/env bash
# The release notes of the current version must exist, and keep the two parts an operator must not
# miss: the "Not verified yet" list and the operator risk sentence for denylist tag mode.
# Usage: check-release-notes.sh [notes-file]. With no argument it reads docs/releases/v<version>.md,
# where the version is the workspace version in Cargo.toml.
set -u
cd "$(dirname "$0")/.."
f=${1:-}
if [ -z "$f" ]; then
  ver=$(awk '/^\[workspace.package\]/{p=1; next} /^\[/{p=0} p && /^version = /{gsub(/"/, "", $3); print $3; exit}' Cargo.toml)
  [ -n "$ver" ] || { echo "release-notes: no workspace version in Cargo.toml"; exit 1; }
  f=docs/releases/v$ver.md
fi
fail=0
[ -s "$f" ] || { echo "release-notes: $f is missing or empty"; exit 1; }
grep -q '^## Not verified yet$' "$f" || { echo "release-notes: $f has no heading 'Not verified yet'"; fail=1; }
# The list must have at least one bullet: the body of the section, up to the next "## " heading.
awk '/^## /{p = ($0 == "## Not verified yet"); next} p && /^- /{n++} END{exit n > 0 ? 0 : 1}' "$f" || { echo "release-notes: the 'Not verified yet' section of $f has no bullet"; fail=1; }
grep -q '^## Limits and open questions$' "$f" || { echo "release-notes: $f has no heading 'Limits and open questions'"; fail=1; }
# The risk sentence: it names the tag mode, says the list includes child abuse services, and says reading such text can be an offence.
grep -q 'denylist = "tag"' "$f" || { echo "release-notes: $f does not name denylist = \"tag\""; fail=1; }
grep -qi 'child abuse' "$f" || { echo "release-notes: $f does not say the denylist includes child abuse services"; fail=1; }
grep -qi 'offence' "$f" || { echo "release-notes: $f does not say reading such text can be an offence"; fail=1; }
[ "$fail" = 0 ] && echo "release-notes: ok ($f)"
exit "$fail"
