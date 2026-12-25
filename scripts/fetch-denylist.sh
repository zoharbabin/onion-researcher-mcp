#!/usr/bin/env bash
# Fetches the abuse denylist snapshot (plan 8.1). No image holds it: the operator fetches it into
# the config folder (owner decision, 2026-12-22). `scripts/setup.sh` is the usual way to run this.
#
# Usage: scripts/fetch-denylist.sh [--from <file>] [outdir]
#   --from <file>  check and install a list you downloaded yourself. No network.
#   outdir         default: <config folder>/denylist, with the config folder that setup.sh uses.
#                  It holds only the two files below
#
# One clearnet request over HTTPS to the operator of Ahmia's abuse hash list. This is not Tor
# traffic and it runs on the host, never inside the server. Writes two files:
#
#   denylist.txt    the list as served: one lower case MD5 of a host per line
#   denylist.meta   fetched_at=<Unix seconds> and sha256=<64 hex> of denylist.txt. With --from,
#                   the time is the modification time of the file
#
# Checks before anything is written to <outdir>:
#   1. HTTPS only, also for redirects (curl --proto =https --proto-redir =https).
#   2. At most 8 MiB. The body is cut at 8 MiB + 1 byte, and more than 8 MiB fails.
#   3. Every non-empty line is 32 lower case hex characters, and at least 30000 different
#      lines. The real list has about 60000. The server itself calls a list of 1000 trusted,
#      which is too low for a download: a truncated or hijacked one should fail here.
#   4. When DENYLIST_CHECK is set, that command runs on the snapshot as
#      `$DENYLIST_CHECK --min-entries 30000 <denylist.txt> <denylist.meta>`. Example:
#      DENYLIST_CHECK="cargo run -q --locked --bin onion-researcher-mcp -- denylist-check"
#
# The server checks the hash, every line and its own floor again at each start.
# An old snapshot is replaced only when every check passes. The two files are replaced together: the
# new pair is built in a new folder, which is then renamed into place. On a failure the old pair
# stays. Running it again refreshes the list.
#
# Env: DENYLIST_URL overrides the source (must be https://, used by the tests with a fake curl).
set -euo pipefail

url="${DENYLIST_URL-https://ahmia.fi/blacklist/banned/}"
max_bytes=8388608
min_entries=30000
here=$(cd "$(dirname "$0")" && pwd)

fail() { echo "fetch-denylist: $*" >&2; exit 1; }
usage() { echo "usage: fetch-denylist.sh [--from <file>] [outdir]" >&2; exit 2; }

from=
if [ "${1:-}" = "--from" ]; then
  [ -n "${2:-}" ] || usage
  from=$2
  shift 2
fi
[ $# -le 1 ] || usage
if [ -n "${1:-}" ]; then
  out=$1
elif [ -n "${ONION_CONFIG_HOST_DIR:-}" ]; then
  out=$ONION_CONFIG_HOST_DIR/denylist
elif [ -f "$here/compose.release.yaml" ]; then
  out=$here/config/denylist
else
  out=${HOME:?}/.config/onion-researcher/denylist
fi
# `link/` is not seen as a symlink.
while [ "$out" != / ] && [ "${out%/}" != "$out" ]; do out=${out%/}; done

# What to do when the download is blocked, for example by a proxy that answers 403.
manual=
if [ -z "$from" ]; then
  case "$url" in
    https://*) ;;
    *) fail "the source must be an https:// URL" ;;
  esac
  # This script with the same folder: `setup.sh` could fill another one (`make denylist` sets it
  # only for its own run). `%q` keeps any folder name usable in a shell.
  by_hand=$(printf 'bash %q --from <file> %q' "$here/fetch-denylist.sh" "$out")
  manual=". By hand: open $url in a browser, save it as a text file, then run: $by_hand"
else
  [ -f "$from" ] && [ -r "$from" ] || fail "cannot read the file given with --from"
fi

mkdir -p "$out"
# The folder behind a symlink is replaced where it is, and keeps its own mode.
real=$(cd "$out" && pwd -P)
for name in denylist.txt denylist.meta; do
  [ ! -d "$real/$name" ] || fail "$out/$name is a folder"
done
other=$(ls -A "$real" | { grep -Evx 'denylist\.txt|denylist\.meta|\.DS_Store' || true; })
[ -z "$other" ] || fail "$out holds other files. Give the denylist folder or an empty one"
tmp=$(mktemp -d "$(dirname "$real")/.denylist.XXXXXX")
# Interrupted between the two renames: put the old folder back.
cleanup() {
  [ -d "$real" ] || [ ! -d "$tmp/old" ] || mv "$tmp/old" "$real"
  rm -rf "$tmp"
}
trap cleanup EXIT

# `head` cuts the body, so a server that sends more than the cap cannot fill the disk. Without
# pipefail the status of curl is read from PIPESTATUS, so the size check can name its own error.
curl_rc=0
if [ -z "$from" ]; then
  set +o pipefail
  curl --fail --silent --show-error \
    --proto '=https' --proto-redir '=https' --max-redirs 3 \
    --max-filesize "$max_bytes" --connect-timeout 20 --max-time 120 \
    --retry 3 --retry-delay 5 \
    --header 'Accept: text/plain' \
    "$url" | head -c "$((max_bytes + 1))" > "$tmp/denylist.txt"
  curl_rc=${PIPESTATUS[0]}
  set -o pipefail
else
  head -c "$((max_bytes + 1))" < "$from" > "$tmp/denylist.txt"
fi

what=download
[ -z "$from" ] || what=file
size=$(wc -c < "$tmp/denylist.txt" | tr -d '[:space:]')
[ "$size" -le "$max_bytes" ] || fail "the $what is larger than $max_bytes bytes"
[ "$curl_rc" = 0 ] || fail "download failed (curl exit $curl_rc)$manual"
[ "$size" -gt 0 ] || fail "the $what is empty$manual"

# Lines may end in CRLF and the file may start with a BOM, as in core::denylist. Blank lines are
# skipped. The bytes are written with $'..' so BSD sed and GNU sed read the same pattern.
export LC_ALL=C
bom=$'\xEF\xBB\xBF'
cr=$'\r'
lines() { sed -e "1s/^$bom//" -e "s/$cr\$//" "$tmp/denylist.txt"; }
# `grep` exits 1 when it selects nothing, which is the good case here.
bad=$(lines | { grep -Ev '^[0-9a-f]{32}$|^$' || true; } | wc -l | tr -d '[:space:]')
[ "$bad" = 0 ] || fail "$bad line(s) are not a 32 character lower case hex hash$manual"
entries=$(lines | { grep -E '^[0-9a-f]{32}$' || true; } | sort -u | wc -l | tr -d '[:space:]')
[ "$entries" -ge "$min_entries" ] || fail "only $entries different entries, expected at least $min_entries"

if command -v sha256sum > /dev/null 2>&1; then
  sum=$(sha256sum "$tmp/denylist.txt" | cut -d' ' -f1)
else
  sum=$(shasum -a 256 "$tmp/denylist.txt" | cut -d' ' -f1)
fi
# A file saved by hand is as old as the file, not as this run.
if [ -z "$from" ]; then fetched_at=$(date +%s); else fetched_at=$(date -r "$from" +%s); fi
printf 'fetched_at=%s\nsha256=%s\n' "$fetched_at" "$sum" > "$tmp/denylist.meta"

if [ -n "${DENYLIST_CHECK:-}" ]; then
  read -r -a check <<< "$DENYLIST_CHECK"
  "${check[@]}" --min-entries "$min_entries" "$tmp/denylist.txt" "$tmp/denylist.meta" > /dev/null \
    || fail "the check command refused the snapshot"
fi

# `cp -p` of the old folder keeps its mode. Its two files are then replaced in the copy.
cp -Rp "$real" "$tmp/new"
mv -f "$tmp/denylist.txt" "$tmp/denylist.meta" "$tmp/new/"
chmod 0644 "$tmp/new/denylist.txt" "$tmp/new/denylist.meta"
# The server runs as another user in its container and must read the folder.
[ -L "$out" ] || chmod 0755 "$tmp/new"
mv "$real" "$tmp/old" || fail "cannot replace $out"
mv "$tmp/new" "$real" || fail "cannot replace $out"
echo "fetch-denylist: wrote $out/denylist.txt ($entries entries, $size bytes) and denylist.meta" >&2
