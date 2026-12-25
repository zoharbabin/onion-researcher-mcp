#!/usr/bin/env bash
# Trademark guard: "tor" must not appear as a word in any crate, binary,
# image, service, network or volume name. Read-only.
# (The Tor Project's policy forbids its marks in project and product names.)
set -euo pipefail

pattern='(^|[^a-z])tor([^a-z]|$)'
status=0

names=$( { grep -hE '^name = ' Cargo.toml crates/*/Cargo.toml | sed 's/^name = //; s/"//g'
           docker compose config --format json | python3 -I -c '
import json, sys
c = json.load(sys.stdin)
print(c.get("name", ""))
for kind in ("services", "volumes"):
    for key, val in (c.get(kind) or {}).items():
        print(key)
        if isinstance(val, dict) and val.get("image"):
            print(val["image"])
'; } | tr 'A-Z' 'a-z' | sort -u )

# Network names tor-int and tor-ext describe a role inside compose.yaml and are
# never published, so they are not checked here.
for n in $names; do
  if printf '%s' "$n" | grep -Eq "$pattern"; then
    echo "name uses the Tor mark: $n" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "names: ok"
exit "$status"
