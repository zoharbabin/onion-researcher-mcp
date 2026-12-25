#!/usr/bin/env bash
# Known-false cases for scripts/check-onion-addresses.py. Each case builds a small git repo with
# addresses made by scripts/gen-onion-address.py at run time, so no case holds a real address.
set -u
cd "$(dirname "$0")/.."
check="$PWD/scripts/check-onion-addresses.py"
gen="$PWD/scripts/gen-onion-address.py"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

read -r pin test engine other <<<"$(python3 -I "$gen" 4 | tr '\n' ' ')"
md5() { printf %s "$1" | python3 -I -c 'import hashlib,sys; print(hashlib.md5(sys.stdin.read().encode()).hexdigest())'; }

# repo NAME: a repo with one pin, one listed test address and one listed engine address.
repo() {
  local d="$tmp/$1"
  mkdir -p "$d/tests/live"
  printf '[tp]\nwww.example %s\n' "$pin" >"$d/tests/live/pinned_hosts.txt"
  printf '[test]\n%s\n\n[engine]\n%s\n' "$test" "$engine" >"$d/tests/test_onions.txt"
  printf 'const A: &str = "%s";\nconst T: &str = "%s";\nconst E: &str = "%s";\n' "$pin" "$test" "$engine" >"$d/lib.rs"
  echo "$d"
}
commit() { git -C "$1" init -q && git -C "$1" add -A && git -C "$1" -c user.name=t -c user.email=t@t commit -q -m t; }

# case NAME WANT(0 accept, 1 reject) DIR [ARGS]
case_() {
  local name=$1 want=$2 dir=$3
  shift 3
  local out got
  out=$(python3 -I "$check" --root "$dir" "$@" 2>&1)
  got=$?
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name (exit $got, want $want): $out"
    fail=1
  fi
  for a in "$pin" "$test" "$engine" "$other"; do
    case "$out" in *"${a%.onion}"*) echo "FAIL $name: the output holds an address"; fail=1 ;; esac
  done
}

d=$(repo accept); commit "$d"
case_ "accepted: a pin, a generated test constant and an engine address" 0 "$d"

d=$(repo unlisted); printf '<a href="http://%s/">x</a>\n' "$other" >"$d/page.html"; commit "$d"
case_ "rejected: a real-looking address that is not listed" 1 "$d"

d=$(repo bare); printf 'host = "%s"\n' "${other%.onion}" >"$d/a.toml"; commit "$d"
case_ "rejected: an unlisted address without .onion" 1 "$d"

d=$(repo upper); printf 'X %s\n' "$(tr '[:lower:]' '[:upper:]' <<<"$other")" >"$d/a.md"; commit "$d"
case_ "rejected: an unlisted address in upper case" 1 "$d"

d=$(repo denied); md5 "$test" >"$tmp/deny.txt"; commit "$d"
case_ "rejected: a test address on a denylist file" 1 "$d" --denylist "$tmp/deny.txt"

d=$(repo denied-bare); md5 "${test%.onion}" >"$tmp/deny-bare.txt"; commit "$d"
case_ "rejected: a test address on a denylist file as a bare host" 1 "$d" --denylist "$tmp/deny-bare.txt"

d=$(repo committed); mkdir -p "$d/fixtures"; md5 "$test" >"$d/fixtures/denylist.txt"; commit "$d"
case_ "rejected: a test address on a committed denylist.txt" 1 "$d"

d=$(repo snapshot); mkdir -p "$d/denylist-snapshot"; commit "$d"; md5 "$test" >"$d/denylist-snapshot/denylist.txt"
case_ "rejected: a test address on the local snapshot (not tracked)" 1 "$d"

d=$(repo engine-denied); md5 "$engine" >"$tmp/deny-engine.txt"; commit "$d"
case_ "accepted: an engine address on a denylist" 0 "$d" --denylist "$tmp/deny-engine.txt"

d=$(repo pin-denied); md5 "$pin" >"$tmp/deny-pin.txt"; commit "$d"
case_ "accepted: a pin on a denylist (pins are owner approved)" 0 "$d" --denylist "$tmp/deny-pin.txt"

# The last letter of a v3 host holds the version byte: "a" makes it 0, so the run is no address.
d=$(repo badsum); bad="${other:0:55}a.onion"
printf 'X %s\n' "$bad" >"$d/a.md"; commit "$d"
case_ "accepted: 56 letters with a bad checksum (not an address)" 0 "$d"

d=$(repo listbad); printf '[test]\n%s\n' "$bad" >>"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: a listed entry with a bad checksum" 1 "$d"

d=$(repo listpin); printf '[test]\n%s\n' "$pin" >>"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: a pin listed as a test address" 1 "$d"

d=$(repo listtwice); printf '[engine]\n%s\n' "$test" >>"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: an address listed twice" 1 "$d"

d=$(repo section); printf '[other]\n%s\n' "$other" >>"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: an unknown section" 1 "$d"

d=$(repo untracked); commit "$d"; printf 'X %s\n' "$other" >"$d/scratch.txt"
case_ "accepted: an unlisted address in a file git does not track" 0 "$d"

d=$(repo crlf); printf 'a = 1\r\nhost = "%s"\r\n' "$other" >"$d/a.ini"; commit "$d"
case_ "rejected: an unlisted address on a CRLF line" 1 "$d"

d=$(repo crlf-list); printf '[test]\r\n%s\r\n\r\n[engine]\r\n%s\r\n' "$test" "$engine" >"$d/tests/test_onions.txt"; commit "$d"
case_ "accepted: a list file with CRLF lines" 0 "$d"

d=$(repo tab); printf 'x\t%s\ty\n' "$other" >"$d/a.tsv"; commit "$d"
case_ "rejected: an unlisted address between tabs" 1 "$d"

d=$(repo binary); { head -c 64 /dev/urandom | LC_ALL=C tr -d 'a-zA-Z2-7'; printf '\0%s\0' "${other%.onion}"; head -c 64 /dev/urandom | LC_ALL=C tr -d 'a-zA-Z2-7'; } >"$d/blob.bin"; commit "$d"
case_ "rejected: an unlisted address inside a binary file" 1 "$d"

d=$(repo symlink); printf 'X %s\n' "$other" >"$tmp/outside.txt"; ln -s "$tmp/outside.txt" "$d/link.txt"; commit "$d"
case_ "accepted: a tracked symlink is skipped (its target is not read)" 0 "$d"

d=$(repo pin-engine); printf '[engine]\n%s\n' "$pin" >>"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: a pin listed as an engine address" 1 "$d"

d=$(repo engine-first); printf '[engine]\n%s\n\n[test]\n%s\n' "$engine" "$test" >"$d/tests/test_onions.txt"; commit "$d"
case_ "accepted: [engine] before [test]" 0 "$d"

d=$(repo pin-test-after-engine); printf '[engine]\n%s\n\n[test]\n%s\n%s\n' "$engine" "$test" "$pin" >"$d/tests/test_onions.txt"; commit "$d"
case_ "rejected: a pin listed under [test] after [engine]" 1 "$d"

d=$(repo engine-denied-first); printf '[engine]\n%s\n\n[test]\n%s\n' "$engine" "$test" >"$d/tests/test_onions.txt"; md5 "$test" >"$tmp/deny-order.txt"; commit "$d"
case_ "rejected: a denied test address after [engine]" 1 "$d" --denylist "$tmp/deny-order.txt"

[ "$fail" = 0 ] && echo "onion-address-check-test: all cases behaved"
exit "$fail"
