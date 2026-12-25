#!/usr/bin/env bash
# First-run setup on the host. Safe to run again.
#
#   1. Makes the config folder.
#   2. Writes a starter policy.toml (strict) when there is none. It never overwrites one.
#   3. Fetches the abuse denylist into <config folder>/denylist/. A new run refreshes it.
#   4. Warns when the server could not read the folder.
#
# The config folder is ONION_CONFIG_HOST_DIR when set. Else it is `config/` next to this script when
# compose.release.yaml is there (a release), else ~/.config/onion-researcher (the plugin).
#
# A release ships this file, fetch-denylist.sh and policy.example.toml side by side.
#
# Usage: setup.sh [--from <file>]
#   --from <file>  use a list you saved yourself, when the download is blocked
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
fail() { echo "setup: $*" >&2; exit 1; }
if [ $# != 0 ] && { [ $# != 2 ] || [ "$1" != "--from" ]; }; then
  echo "usage: setup.sh [--from <file>]" >&2
  exit 2
fi
if [ -n "${ONION_CONFIG_HOST_DIR:-}" ]; then
  cfg=$ONION_CONFIG_HOST_DIR
elif [ -f "$here/compose.release.yaml" ]; then
  cfg="$here/config"
else
  cfg=${HOME:?}/.config/onion-researcher
fi

[ -f "$here/fetch-denylist.sh" ] || fail "put fetch-denylist.sh next to setup.sh"
example="$here/policy.example.toml"
[ -f "$example" ] || example="$here/../examples/policy.example.toml"
[ -f "$example" ] || fail "put policy.example.toml next to setup.sh"
[ ! -d "$cfg/policy.toml" ] || fail "$cfg/policy.toml is a folder"

# The server runs as another user in its container and must read what is made here.
if [ ! -d "$cfg" ]; then
  mkdir -p "$cfg"
  chmod 0755 "$cfg"
fi
if [ -e "$cfg/policy.toml" ] || [ -L "$cfg/policy.toml" ]; then
  echo "setup: kept $cfg/policy.toml" >&2
else
  cp "$example" "$cfg/policy.toml"
  chmod 0644 "$cfg/policy.toml"
  echo "setup: wrote $cfg/policy.toml (strict mode, one allowed host: the Tor Project website)" >&2
fi
bash "$here/fetch-denylist.sh" ${1+"$@"} "$cfg/denylist"

# The server is UID 65532: it needs `x` for others on each folder and `r` on each file. What was
# there before this run is not changed, only reported.
warn=
needs() { # <path> <others bit> <mode that fixes it>
  [ -e "$1" ] || return 0
  [ -n "$(find -H "$1" -prune -perm "-$2")" ] && return 0
  printf 'setup: WARNING: the server (UID 65532) may not be able to read %s. Fix: chmod %s %q\n' "$1" "$3" "$1" >&2
  warn=1
}
needs "$cfg" 001 0755
needs "$cfg/denylist" 001 0755
# The two list files need no check: fetch-denylist.sh has just written them with mode 0644.
for f in policy.toml engagement.toml monitors.toml; do
  needs "$cfg/$f" 004 0644
done
if [ -n "$warn" ]; then
  echo "setup: done, but fix the warnings above before you start a session." >&2
else
  echo "setup: done. Start a new session and ask for onion_status." >&2
fi
