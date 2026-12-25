#!/usr/bin/env bash
# Tests scripts/setup.sh, scripts/fetch-denylist.sh and `denylist-check` with a fake curl on PATH.
# No network. Everything is written under a temp folder, never under the real ~/.config.
#   - the good lists are written, with a matching meta file
#   - known-false downloads and sources are refused and write nothing, and an old snapshot stays
#   - curl gets exactly the flags that keep it on HTTPS across redirects (a script that allows
#     http for redirects must fail this test)
#   - a list of 5000 entries is refused by the download, though the server would trust it
#   - a blocked download names the manual way, and `--from` checks and installs a local file
#   - setup.sh makes the folder and a starter policy, never overwrites one, and the server reads
#     the list from the folder it wrote
# Needs cargo (the last cases run the server binary).
set -euo pipefail

# The physical path: `make` reports it, also when the repo is reached through a symlink.
root=$(cd "$(dirname "$0")/.." && pwd -P)
script="$root/scripts/fetch-denylist.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

# A curl that records its arguments and prints the body in $FAKE_BODY (or fails).
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$CURL_ARGS"
[ -z "${FAKE_CURL_EXIT:-}" ] || exit "$FAKE_CURL_EXIT"
cat "$FAKE_BODY"
# A transfer that breaks after the body came: it passes every content check.
exit "${FAKE_CURL_LATE_EXIT:-0}"
EOF
chmod +x "$work/bin/curl"
export CURL_ARGS="$work/curl-args"
export PATH="$work/bin:$PATH"

status=0
bad() { echo "fetch-denylist-test: $*" >&2; status=1; }

sha() { if command -v sha256sum > /dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# n distinct lines of 32 lower case hex characters.
hexlines() { awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) printf "%032x\n", i }'; }

# run <case> <expect: ok|fail> [env assignments...] : runs the script into a fresh folder.
run() {
  local name=$1 want=$2
  shift 2
  out="$work/out-$name"
  rm -rf "$out"
  mkdir -p "$out"
  echo "old" > "$out/denylist.txt"
  echo "old" > "$out/denylist.meta"
  local got=ok
  env "$@" "$script" "$out" > /dev/null 2> "$work/err-$name" || got=fail
  if [ "$got" != "$want" ]; then
    bad "$name: wanted $want, got $got: $(cat "$work/err-$name")"
    return
  fi
  if [ "$want" = fail ]; then
    [ "$(cat "$out/denylist.txt")" = old ] || bad "$name: a failed run replaced the old snapshot"
    [ "$(cat "$out/denylist.meta")" = old ] || bad "$name: a failed run replaced the old meta file"
    [ -z "$(ls -A "$out" | grep -v '^denylist\.')" ] || bad "$name: a failed run left files behind"
  fi
  [ -z "$(find "$work" -maxdepth 1 -name '.denylist.*')" ] || bad "$name: a work folder was left behind"
}

# The download floor. The real list has about 60000 entries.
floor=30000
hexlines "$floor" > "$work/good.txt"
hexlines "$((floor - 1))" > "$work/small.txt"
hexlines 5000 > "$work/five-thousand.txt"
hexlines 999 > "$work/tiny.txt"
{ printf '\xEF\xBB\xBF'; hexlines "$((floor + 200))" | sed 's/$/\r/'; printf '\r\n\r\n'; } > "$work/crlf.txt"
{ hexlines "$((floor / 2))"; hexlines "$((floor / 2))"; } > "$work/dups.txt"
{ hexlines "$floor"; echo "00000000000000000000000000000G00"; } > "$work/badchar.txt"
{ hexlines "$floor"; echo "0000000000000000000000000000000A"; } > "$work/upper.txt"
{ hexlines "$floor"; echo "000000000000000000000000000000000"; } > "$work/long.txt"
{ hexlines "$floor"; echo "0000000000000000000000000000000"; } > "$work/short.txt"
{ hexlines "$floor"; echo "00000000000000000000000000000000 # note"; } > "$work/comment.txt"
printf '<html><body>Rate limited</body></html>\n' > "$work/html.txt"
: > "$work/empty.txt"
hexlines 280000 > "$work/huge.txt"
[ "$(wc -c < "$work/huge.txt")" -gt 8388608 ] || bad "test setup: the huge list is not over 8 MiB"
# Just under and just over the size cap, with only distinct lines. 8388608 / 33 = 254200.2
hexlines 254200 > "$work/cap-ok.txt"
hexlines 254201 > "$work/cap-over.txt"
[ "$(wc -c < "$work/cap-ok.txt")" -le 8388608 ] || bad "test setup: cap-ok is over 8 MiB"

check="cargo run -q --locked --bin onion-researcher-mcp -- denylist-check"

# Known-good.
run good ok FAKE_BODY="$work/good.txt" DENYLIST_CHECK="$check"
run crlf-bom ok FAKE_BODY="$work/crlf.txt" DENYLIST_CHECK="$check"
run cap-ok ok FAKE_BODY="$work/cap-ok.txt"
for f in good crlf-bom; do
  out="$work/out-$f"
  [ -s "$out/denylist.txt" ] || bad "$f: no list written"
  meta=$(cat "$out/denylist.meta")
  printf '%s\n' "$meta" | sed -n 1p | grep -Eq '^fetched_at=[0-9]+$' || bad "$f: fetched_at is wrong: $meta"
  [ "$(printf '%s\n' "$meta" | sed -n 2p)" = "sha256=$(sha "$out/denylist.txt")" ] || bad "$f: sha256 is wrong: $meta"
  [ "$(printf '%s\n' "$meta" | wc -l | tr -d ' ')" = 2 ] || bad "$f: meta should have two lines"
done
cmp -s "$work/good.txt" "$work/out-good/denylist.txt" || bad "good: the list was changed"

# The request is HTTPS only, also across redirects, and capped. `flags_problems` reads the
# arguments the fake curl recorded, one per line, and prints what is wrong. A flag and its value
# must be neighbours: `--proto-redir` followed by `=https,http` is not `=https`.
flags_problems() {
  local args=$1 flag want
  for flag in '--proto =https' '--proto-redir =https' '--max-filesize 8388608' '--max-redirs 3'; do
    want=${flag#* }
    flag=${flag%% *}
    printf '%s\n' "$args" | awk -v f="$flag" -v w="$want" '$0 == f { getline v; if (v == w) ok = 1 } END { exit !ok }' \
      || echo "curl was not given exactly: $flag $want"
  done
  for want in '--fail' '--max-time' 'https://ahmia.fi/blacklist/banned/'; do
    printf '%s\n' "$args" | grep -Fxq -- "$want" || echo "curl was not given $want"
  done
  # No flag may widen the protocols: a second --proto or --proto-redir, or an http value.
  [ "$(printf '%s\n' "$args" | grep -cx -- '--proto')" = 1 ] || echo "--proto is given more than once"
  [ "$(printf '%s\n' "$args" | grep -cx -- '--proto-redir')" = 1 ] || echo "--proto-redir is given more than once"
  printf '%s\n' "$args" | grep -Eq '^(=?https?,|.*,http)' && echo "a protocol list includes http"
  printf '%s\n' "$args" | grep -Eq -- '^(--location-trusted|--insecure|-k|--proto-default|--ssl-no-revoke)$' && echo "curl was given an unsafe flag"
  return 0
}
problems=$(flags_problems "$(cat "$CURL_ARGS")")
[ -z "$problems" ] || bad "the real script: $problems"

# Known-false: scripts that let a redirect go to http, or widen --proto, must fail the same check.
mutate() { # <name> <sed expression>
  sed -e "$2" "$script" > "$work/mutant-$1.sh"
  chmod +x "$work/mutant-$1.sh"
  [ "$(cmp -s "$script" "$work/mutant-$1.sh" && echo same)" != same ] || { bad "test setup: mutant $1 equals the script"; return; }
  rm -rf "$work/mut-out"
  FAKE_BODY="$work/good.txt" "$work/mutant-$1.sh" "$work/mut-out" > /dev/null 2>&1 || true
  local found
  found=$(flags_problems "$(cat "$CURL_ARGS")")
  [ -n "$found" ] || bad "mutant $1 passed the curl flag check"
}
mutate redir-http "s/--proto-redir '=https'/--proto-redir '=https,http'/"
mutate proto-http "s/--proto '=https'/--proto '=https,http'/"
mutate redir-missing "/--proto-redir/d"
mutate proto-missing "s/--proto '=https' //"
mutate cap-missing "s/--max-filesize \"\$max_bytes\"//"

# Known-false sources and downloads.
run url-http fail DENYLIST_URL=http://ahmia.fi/blacklist/banned/ FAKE_BODY="$work/good.txt"
run url-file fail DENYLIST_URL=file:///etc/passwd FAKE_BODY="$work/good.txt"
run url-ftp fail DENYLIST_URL=ftp://ahmia.fi/x FAKE_BODY="$work/good.txt"
run url-empty fail DENYLIST_URL= FAKE_BODY="$work/good.txt"
run curl-fails fail FAKE_CURL_EXIT=22 FAKE_BODY="$work/good.txt"
run curl-fails-after-the-body fail FAKE_CURL_LATE_EXIT=18 FAKE_BODY="$work/good.txt"
grep -q 'curl exit 18' "$work/err-curl-fails-after-the-body" || bad "a late curl failure: the message has no exit code"
run empty fail FAKE_BODY="$work/empty.txt"
run html fail FAKE_BODY="$work/html.txt"
run small fail FAKE_BODY="$work/small.txt"
run five-thousand fail FAKE_BODY="$work/five-thousand.txt"
run five-thousand-checked fail FAKE_BODY="$work/five-thousand.txt" DENYLIST_CHECK="$check"
run tiny fail FAKE_BODY="$work/tiny.txt"
run dups fail FAKE_BODY="$work/dups.txt"
run bad-char fail FAKE_BODY="$work/badchar.txt"
run upper fail FAKE_BODY="$work/upper.txt"
run long-line fail FAKE_BODY="$work/long.txt"
run short-line fail FAKE_BODY="$work/short.txt"
run comment fail FAKE_BODY="$work/comment.txt"
run huge fail FAKE_BODY="$work/huge.txt"
run cap-over fail FAKE_BODY="$work/cap-over.txt"
run check-refuses fail FAKE_BODY="$work/good.txt" DENYLIST_CHECK=false
grep -q 'larger than' "$work/err-cap-over" || bad "cap-over: one line over 8 MiB was not refused for its size"
grep -q 'larger than' "$work/err-huge" || bad "huge: the message does not say the download is too large"
grep -q 'https' "$work/err-url-http" || bad "url-http: the message does not name https"
# The one-entry-short list is refused for its size, and a list of exactly the floor is not.
grep -q "$((floor - 1)) different" "$work/err-small" || bad "small: the message does not give the count"
grep -q '5000 different' "$work/err-five-thousand" || bad "five-thousand: the message does not give the count"

# A blocked download (a proxy that answers 403) names the manual way.
grep -q 'open https://ahmia.fi/blacklist/banned/ in a browser' "$work/err-curl-fails" \
  && grep -Fq "$(printf 'bash %q --from <file> %q' "$root/scripts/fetch-denylist.sh" "$work/out-curl-fails")" "$work/err-curl-fails" \
  || bad "curl-fails: the message does not give the manual way: $(cat "$work/err-curl-fails")"
# A block page served with status 200 gets the same advice.
grep -q -- '--from <file>' "$work/err-html" || bad "html: the message does not give the manual way"

# The printed command, with only `<file>` filled in, installs into the folder the run was for (what
# `make denylist` sets), also when its name has an apostrophe and a space. Nothing goes to ~/.config.
odd="$work/it's a config"
env HOME="$work/home-hand" ONION_CONFIG_HOST_DIR="$odd" FAKE_CURL_EXIT=22 FAKE_BODY=/dev/null \
  bash "$root/scripts/setup.sh" > /dev/null 2> "$work/err-hand" && bad "by hand: a blocked download passed"
by_hand=$(sed -n 's/.*then run: \(bash .*\)$/\1/p' "$work/err-hand")
if [ -z "$by_hand" ]; then
  bad "by hand: no command in the message: $(cat "$work/err-hand")"
else
  (cd / && env HOME="$work/home-hand" bash -c "${by_hand/<file>/$(printf '%q' "$work/good.txt")}") > /dev/null 2>&1 \
    || bad "by hand: the printed command failed: $by_hand"
  cmp -s "$work/good.txt" "$odd/denylist/denylist.txt" || bad "by hand: the list is not in the folder of the run"
  [ ! -e "$work/home-hand/.config" ] || bad "by hand: wrote to ~/.config"
fi

# `--from`: the same checks on a local file, and no request. The curl here would fail.
export FAKE_CURL_EXIT=22 FAKE_BODY=/dev/null
rm -f "$CURL_ARGS"
cp "$work/good.txt" "$work/saved by hand.txt"
touch -t 202001020304 "$work/saved by hand.txt"
"$script" --from "$work/saved by hand.txt" "$work/out-from" > /dev/null 2>&1 || bad "--from: a good file was refused"
cmp -s "$work/good.txt" "$work/out-from/denylist.txt" || bad "--from: the list is not the file"
want=$(date -r "$work/saved by hand.txt" +%s)
grep -qx "fetched_at=$want" "$work/out-from/denylist.meta" || bad "--from: fetched_at is not the file time"
[ ! -e "$CURL_ARGS" ] || bad "--from: curl was called"
for f in html small huge empty; do
  "$script" --from "$work/$f.txt" "$work/out-from" > /dev/null 2>&1 && bad "--from: accepted $f"
done
"$script" --from "$work/absent.txt" "$work/out-from" > /dev/null 2>&1 && bad "--from: accepted a missing file"
"$script" --from > /dev/null 2>&1 && bad "--from: accepted no file name"
cmp -s "$work/good.txt" "$work/out-from/denylist.txt" || bad "--from: a failed run replaced the old list"
unset FAKE_CURL_EXIT FAKE_BODY

# The two files are replaced as one pair. A rename that fails keeps the old pair.
pair="$work/pair"
new_pair() {
  rm -rf "$pair"
  mkdir -p "$pair"
  echo "old list" > "$pair/denylist.txt"
  echo "old meta" > "$pair/denylist.meta"
}
old_pair_kept() { # <case>
  [ "$(cat "$pair/denylist.txt" 2> /dev/null)" = "old list" ] && [ "$(cat "$pair/denylist.meta" 2> /dev/null)" = "old meta" ] \
    || bad "$1: the old pair is not whole"
  [ -z "$(find "$work" -maxdepth 1 -name '.denylist.*')" ] || bad "$1: a work folder was left behind"
}
mkdir -p "$work/bin-mv"
# A `mv` that fails when it moves the new folder into place.
cat > "$work/bin-mv/mv" <<EOF
#!/bin/sh
case "\$1" in */new) exit 1 ;; esac
exec $(command -v mv) "\$@"
EOF
chmod +x "$work/bin-mv/mv"
new_pair
PATH="$work/bin-mv:$PATH" "$script" --from "$work/good.txt" "$pair" > /dev/null 2>&1 && bad "swap fails: passed"
old_pair_kept "swap fails"
for name in denylist.txt denylist.meta; do
  new_pair
  rm "$pair/$name"
  mkdir "$pair/$name"
  "$script" --from "$work/good.txt" "$pair" > /dev/null 2>&1 && bad "$name is a folder: passed"
  [ -z "$(ls -A "$pair/$name")" ] || bad "$name is a folder: something was written into it"
done
new_pair
echo keep > "$pair/notes"
"$script" --from "$work/good.txt" "$pair" > /dev/null 2>&1 && bad "other files: passed"
[ "$(cat "$pair/notes")" = keep ] || bad "other files: the file is gone"
old_pair_kept "other files"
# A symlinked denylist folder is written through the link, and the mode of its target stays.
new_pair
chmod 0700 "$pair"
rm -f "$work/link"
ln -s "$pair" "$work/link"
for given in "$work/link" "$work/link/"; do
  "$script" --from "$work/good.txt" "$given" > /dev/null 2>&1 || bad "symlinked folder: failed for $given"
  [ -L "$work/link" ] || bad "symlinked folder: the link was replaced"
  cmp -s "$work/good.txt" "$pair/denylist.txt" || bad "symlinked folder: the list is not in the target"
  [ -n "$(find "$pair" -prune ! -perm -001)" ] || bad "symlinked folder: the mode of the target was changed"
done

# setup.sh, as a new user runs it: a HOME of its own and no variable set.
setup="$root/scripts/setup.sh"
run_setup() { # [env assignments...] : extra arguments are in $setup_args
  env -u ONION_CONFIG_HOST_DIR HOME="$work/home" FAKE_BODY="$work/good.txt" "$@" \
    bash "$setup" ${setup_args[@]+"${setup_args[@]}"} > /dev/null 2> "$work/err-setup"
}
setup_args=()
cfg="$work/home/.config/onion-researcher"
mkdir -p "$work/home"
( umask 077; run_setup ) || bad "setup: the first run failed: $(cat "$work/err-setup")"
cmp -s "$root/examples/policy.example.toml" "$cfg/policy.toml" || bad "setup: no starter policy"
grep -qx 'mode = "strict"' "$cfg/policy.toml" || bad "setup: the starter policy is not strict"
[ -s "$cfg/denylist/denylist.txt" ] && [ -s "$cfg/denylist/denylist.meta" ] || bad "setup: no list"
# The server runs as another user: a strict umask must not lock it out.
for p in "$cfg" "$cfg/denylist" "$cfg/policy.toml" "$cfg/denylist/denylist.txt" "$cfg/denylist/denylist.meta"; do
  [ -z "$(find "$p" -prune ! -perm -004)" ] || bad "setup: others cannot read $p"
done
# Again: the operator's policy stays, the list is new.
echo 'mode = "discover"' > "$cfg/policy.toml"
run_setup FAKE_BODY="$work/crlf.txt" || bad "setup: the second run failed"
[ "$(cat "$cfg/policy.toml")" = 'mode = "discover"' ] || bad "setup: overwrote the policy"
cmp -s "$work/crlf.txt" "$cfg/denylist/denylist.txt" || bad "setup: the second run did not refresh the list"
# A blocked download fails, keeps the old list, and the local file way works.
run_setup FAKE_CURL_EXIT=22 && bad "setup: a blocked download passed"
cmp -s "$work/crlf.txt" "$cfg/denylist/denylist.txt" || bad "setup: a blocked download changed the list"
setup_args=(--from "$work/good.txt")
run_setup FAKE_CURL_EXIT=22 || bad "setup --from: failed: $(cat "$work/err-setup")"
cmp -s "$work/good.txt" "$cfg/denylist/denylist.txt" || bad "setup --from: the list is not the file"
setup_args=(--bogus)
run_setup && bad "setup: accepted an unknown argument"
setup_args=()
# A policy.toml that is a dangling link is the operator's: it stays, and nothing is written to it.
rm "$cfg/policy.toml"
ln -s "$work/elsewhere.toml" "$cfg/policy.toml"
run_setup || bad "setup: a symlinked policy failed the run: $(cat "$work/err-setup")"
[ -L "$cfg/policy.toml" ] && [ ! -e "$work/elsewhere.toml" ] || bad "setup: wrote through a symlinked policy.toml"
rm "$cfg/policy.toml"
mkdir "$cfg/policy.toml"
run_setup && bad "setup: passed with a folder as policy.toml"
rmdir "$cfg/policy.toml"
# A folder the server cannot read is reported with the fix, and is not changed.
run_setup || bad "setup: failed: $(cat "$work/err-setup")"
grep -q WARNING "$work/err-setup" && bad "setup: warned about a readable folder: $(cat "$work/err-setup")"
grep -qx 'setup: done. Start a new session and ask for onion_status.' "$work/err-setup" || bad "setup: no last line"
chmod 0700 "$cfg"
chmod 0600 "$cfg/policy.toml"
run_setup || bad "setup: a 0700 folder failed the run: $(cat "$work/err-setup")"
grep -Fq "$(printf 'chmod 0755 %q' "$cfg")" "$work/err-setup" || bad "setup: no warning for a 0700 folder: $(cat "$work/err-setup")"
grep -Fq "$(printf 'chmod 0644 %q' "$cfg/policy.toml")" "$work/err-setup" || bad "setup: no warning for a 0600 policy"
grep -q 'fix the warnings above' "$work/err-setup" || bad "setup: the last line hides the warning"
[ -n "$(find "$cfg" -prune ! -perm -001)" ] || bad "setup: changed the mode of an existing folder"
chmod 0755 "$cfg"
chmod 0644 "$cfg/policy.toml"
# A denylist folder behind a symlink keeps its mode, so it can be one the server cannot open.
mkdir "$work/closed list"
mv "$cfg/denylist/denylist.txt" "$cfg/denylist/denylist.meta" "$work/closed list/"
rmdir "$cfg/denylist"
ln -s "$work/closed list" "$cfg/denylist"
chmod 0700 "$work/closed list"
run_setup || bad "setup: a closed denylist folder failed the run: $(cat "$work/err-setup")"
grep -Fq "$(printf 'chmod 0755 %q' "$cfg/denylist")" "$work/err-setup" \
  || bad "setup: no warning for a closed denylist folder: $(cat "$work/err-setup")"
# The printed fix works as it stands, for a folder name that needs quoting too.
odd_cfg="$work/it's closed"
mkdir "$odd_cfg"
chmod 0700 "$odd_cfg"
run_setup ONION_CONFIG_HOST_DIR="$odd_cfg" || bad "setup: a closed folder with an apostrophe failed the run"
fix=$(sed -n 's/.*Fix: \(chmod 0755 .*\)$/\1/p' "$work/err-setup")
bash -c "$fix" > /dev/null 2>&1 && [ -n "$(find "$odd_cfg" -prune -perm -005)" ] \
  || bad "setup: the printed fix does not work: $fix"
# A release: three files side by side with compose.release.yaml, and no repo around them. The
# config folder is then the one that compose file mounts.
rel="$work/release folder"
mkdir -p "$rel"
cp "$setup" "$script" "$root/examples/policy.example.toml" "$rel/"
echo '# Release compose.' > "$rel/compose.release.yaml"
(cd "$work" && env -u ONION_CONFIG_HOST_DIR HOME="$work/home" bash "$rel/setup.sh" --from "$work/good.txt") \
  > /dev/null 2> "$work/err-setup" || bad "release setup: failed: $(cat "$work/err-setup")"
cmp -s "$root/examples/policy.example.toml" "$rel/config/policy.toml" || bad "release setup: no policy in ./config"
cmp -s "$work/good.txt" "$rel/config/denylist/denylist.txt" || bad "release setup: no list in ./config"
(cd "$work" && env -u ONION_CONFIG_HOST_DIR HOME="$work/home" bash "$rel/fetch-denylist.sh" --from "$work/crlf.txt") \
  > /dev/null 2>&1 || bad "release fetch: failed"
cmp -s "$work/crlf.txt" "$rel/config/denylist/denylist.txt" || bad "release fetch: not the same folder as setup"
rm "$rel/policy.example.toml"
env HOME="$work/home" ONION_CONFIG_HOST_DIR="$work/no-example" bash "$rel/setup.sh" --from "$work/good.txt" \
  > /dev/null 2>&1 && bad "release setup: passed with no policy template"
[ ! -e "$work/no-example" ] || bad "release setup: made a folder before it found the template missing"
# `make denylist` fills the folder that plain compose mounts.
mk() { env -u ONION_CONFIG_HOST_DIR "$@" make -s -n -C "$root" denylist; }
mk | grep -Fq "ONION_CONFIG_HOST_DIR=\"\${ONION_CONFIG_HOST_DIR:-$root/config}\" scripts/setup.sh" \
  || bad "make denylist does not fill ./config: $(mk)"
# ONION_CONFIG_HOST_DIR names another folder, spaces included.
run_setup ONION_CONFIG_HOST_DIR="$work/other cfg" || bad "setup: ONION_CONFIG_HOST_DIR run failed"
[ -s "$work/other cfg/policy.toml" ] && [ -s "$work/other cfg/denylist/denylist.txt" ] \
  || bad "setup: did not use ONION_CONFIG_HOST_DIR"

# `denylist-check` on the built binary. It prints counts and the file hash, never a line of the list.
cd "$root"
cargo build -q --locked -p onion-researcher-mcp
bin="${CARGO_TARGET_DIR:-$root/target}/debug/onion-researcher-mcp"
good="$work/out-good"
line=$("$bin" denylist-check "$good/denylist.txt" "$good/denylist.meta")
case "$line" in
  "entries=30000 lines=30000 blank=0 duplicates=0 fetched_at="*" sha256="*" trusted=true") ;;
  *) bad "denylist-check printed: $line" ;;
esac
if printf '%s\n' "$line" | grep -Eq '[0-9a-f]{32}([^0-9a-f]|$)' && ! printf '%s\n' "$line" | grep -Eq 'sha256=[0-9a-f]{64}'; then
  bad "denylist-check printed a list entry"
fi
# Known-false snapshots: each must exit 1, a wrong argument count 2.
exit_of() { "$bin" denylist-check "$@" > /dev/null 2>&1 && echo 0 || echo $?; }
# No arguments means the list the server would read: `denylist` in the config folder. It is the
# one setup.sh wrote above, and an empty config folder has none.
[ "$(ONION_DENYLIST_DIR= ONION_CONFIG_DIR="$cfg" exit_of)" = 0 ] || bad "the server does not read the list setup.sh wrote"
[ "$(ONION_DENYLIST_DIR= ONION_CONFIG_DIR="$work/home" exit_of)" = 1 ] || bad "a config folder with no list should exit 1"
[ "$(exit_of a b c)" = 2 ] || bad "denylist-check with three arguments should exit 2"
[ "$(exit_of "$good/denylist.txt")" = 2 ] || bad "denylist-check with one argument should exit 2"
[ "$(exit_of "$good/denylist.txt" "$good/absent.meta")" = 1 ] || bad "a missing meta file should exit 1"
[ "$(exit_of "$work/absent.txt" "$good/denylist.meta")" = 1 ] || bad "a missing list should exit 1"
cp "$work/tiny.txt" "$work/s.txt"
printf 'fetched_at=1\nsha256=%s\n' "$(sha "$work/s.txt")" > "$work/s.meta"
[ "$(exit_of "$work/s.txt" "$work/s.meta")" = 1 ] || bad "a list under 1000 entries should exit 1"
# The build floor: 5000 entries pass the server's own floor and fail --min-entries 30000.
cp "$work/five-thousand.txt" "$work/f.txt"
printf 'fetched_at=1\nsha256=%s\n' "$(sha "$work/f.txt")" > "$work/f.meta"
[ "$(exit_of "$work/f.txt" "$work/f.meta")" = 0 ] || bad "5000 entries should pass the server's own floor"
[ "$(exit_of --min-entries 30000 "$work/f.txt" "$work/f.meta")" = 1 ] || bad "5000 entries should fail --min-entries 30000"
[ "$(exit_of --min-entries 5000 "$work/f.txt" "$work/f.meta")" = 0 ] || bad "5000 entries should pass --min-entries 5000"
[ "$(exit_of --min-entries 5001 "$work/f.txt" "$work/f.meta")" = 1 ] || bad "5000 entries should fail --min-entries 5001"
# --min-entries cannot lower the server's floor, and a bad value is a usage error.
[ "$(exit_of --min-entries 5 "$work/s.txt" "$work/s.meta")" = 1 ] || bad "--min-entries 5 must not lower the floor"
[ "$(exit_of --min-entries abc "$work/f.txt" "$work/f.meta")" = 2 ] || bad "a bad --min-entries should exit 2"
[ "$(exit_of --min-entries 0 "$work/f.txt" "$work/f.meta")" = 2 ] || bad "--min-entries 0 should exit 2"
printf 'fetched_at=1\nsha256=%s\n' "$(printf '%064d' 0)" > "$work/m.meta"
[ "$(exit_of "$good/denylist.txt" "$work/m.meta")" = 1 ] || bad "a hash mismatch should exit 1"
cp "$work/badchar.txt" "$work/b.txt"
printf 'fetched_at=1\nsha256=%s\n' "$(sha "$work/b.txt")" > "$work/b.meta"
[ "$(exit_of "$work/b.txt" "$work/b.meta")" = 1 ] || bad "a bad line should exit 1"
# The failure text is a fixed code. It does not echo the bad line.
msg=$("$bin" denylist-check "$work/b.txt" "$work/b.meta" 2>&1 || true)
case "$msg" in *G00*) bad "the failure message echoed list text: $msg" ;; esac

[ "$status" -eq 0 ] && echo "fetch-denylist-test: ok"
exit "$status"
