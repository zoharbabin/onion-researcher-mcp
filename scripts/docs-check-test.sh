#!/usr/bin/env bash
# Shows that scripts/check-docs.py accepts a sound set of docs and rejects a broken link, a
# missing anchor, a missing image and a control matrix that does not match controls.toml.
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

mk() {
  local d=$tmp/$1
  mkdir -p "$d/docs/compliance" "$d/compliance" "$d/config"
  printf '%s\n' \
    'current_phase = 0' \
    '[[control]]' \
    'id = "NET-01"' \
    'title = "No network"' \
    'statement = "x"' \
    'plan = "1"' \
    'phase = 0' \
    'status = "enforced"' \
    'checks = ["test:a_test", "manual:tests/run.sh"]' > "$d/compliance/controls.toml"
  printf '%s\n' \
    '# Title' \
    '' \
    '## The `[x]` table, a part' \
    '' \
    '<img src="docs/logo.svg" alt="">' \
    '[ok](docs/page.md) [anchor](docs/page.md#two-1) [here](#the-x-table-a-part)' \
    '[web](https://example.com/nothing)' \
    '```text' \
    '[not a link](gone.md)' \
    '```' \
    'Code `[not a link](gone.md)` too.' > "$d/README.md"
  printf '%s\n' '# Page' '' '## Two' '' '## Two' > "$d/docs/page.md"
  printf '%s\n' '# Index' > "$d/docs/compliance/README.md"
  : > "$d/docs/logo.svg"
  # An operator folder is never read.
  printf '%s\n' '[gone](gone.md)' > "$d/config/notes.md"
  python3 -I scripts/check-docs.py --root "$d" --write > /dev/null 2>&1
}

check() { # case want message
  local out code
  out=$(python3 -I scripts/check-docs.py --root "$tmp/$1" 2>&1)
  code=$?
  if [ "$code" != "$2" ] || ! printf '%s' "$out" | grep -qF -- "$3"; then
    echo "FAIL $1: exit $code, wanted $2 with: $3" >&2
    printf '%s\n' "$out" >&2
    fail=1
  fi
}

mk clean
check clean 0 "docs: ok"

mk link
echo '[gone](docs/nope.md)' >> "$tmp/link/README.md"
check link 1 "no such file: docs/nope.md"

mk anchor
echo '[gone](docs/page.md#three)' >> "$tmp/anchor/README.md"
check anchor 1 "no such heading: docs/page.md#three"

mk image
rm "$tmp/image/docs/logo.svg"
check image 1 "no such file: docs/logo.svg"

mk title
sed -i.bak 's/No network"/Other words"/' "$tmp/title/compliance/controls.toml"
check title 1 "control-matrix.md is out of date"

mk edited
echo 'by hand' >> "$tmp/edited/docs/compliance/control-matrix.md"
check edited 1 "control-matrix.md is out of date"

# A workflow that only someone can start is listed by hand. With a push trigger it is a check.
wf() { # case trigger-lines column
  local d=$tmp/$1 row
  mk "$1"
  mkdir -p "$d/.github/workflows"
  printf '%b' "name: v\n$2jobs: {}\n" > "$d/.github/workflows/v.yml"
  sed -i.bak 's/^checks = .*/checks = ["workflow:v.yml:verify"]/' "$d/compliance/controls.toml"
  python3 -I scripts/check-docs.py --root "$d" --write > /dev/null 2>&1
  row=$(grep '^| NET-01 ' "$d/docs/compliance/control-matrix.md")
  case "$3:$row" in
    hand:*'| enforced |  | <details>'*) ;;
    checks:*'| enforced | <details>'*'</details> |  |') ;;
    *) echo "FAIL $1: wanted the workflow under $3: $row" >&2; fail=1 ;;
  esac
}
wf dispatch 'on:\n  workflow_dispatch:\n    inputs:\n      tag:\n        type: string\n' hand
wf inline 'on: [workflow_dispatch]\n' hand
wf pushed 'on:\n  push:\n    tags: ["v*"]\n  workflow_dispatch:\n' checks
wf weekly 'on:\n  # weekly\n  schedule:\n    - cron: "1 1 * * 1"\n' checks

mk missing
rm "$tmp/missing/docs/compliance/control-matrix.md"
check missing 1 "control-matrix.md is out of date"

[ "$fail" = 0 ] && echo "docs check test: ok"
exit "$fail"
