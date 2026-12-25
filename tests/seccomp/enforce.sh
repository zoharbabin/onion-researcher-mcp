#!/usr/bin/env bash
# Control DAT-01 on a real kernel: the mcp profile lets a process open files to
# read and refuses opens that create, truncate, append or read and write (O_RDWR,
# O_CREAT, O_TRUNC, O_APPEND, O_TMPFILE). A plain O_WRONLY open of an existing file
# passes, because runc needs it: read-only mounts and Landlock cover that. Needs
# Docker. No Tor, no network at run time.
#
# The mcp image holds one binary that never opens a file for writing, so it
# cannot show the filter at work. This test uses `dd` from the recorder image
# (tests/seccomp/Dockerfile.recorder) instead. Its profile is the `openat` rule
# copied from docker/seccomp/mcp.json, plus every syscall the mcp profile and
# `dd` need.
#
#   A. dd reads a file               under the filter: must work
#   B. dd writes a file              under the filter: must fail (EPERM)
#   C. dd writes a file, same profile with the plain `openat` rule: must work,
#      so that B failed because of the filter and nothing else
#   D. open(O_TMPFILE|O_WRONLY) on /tmp and /dev/shm (python3): refused. This is
#      the one write-open that needs no O_CREAT, so it has its own bit in the mask.
#   E. the same two opens with the plain `openat` rule: allowed (control for D)
#   F. the same two opens with the rule minus the __O_TMPFILE bit: allowed, which
#      is the hole D closes
set -u
cd "$(dirname "$0")/../.."
REC=onion-researcher-seccomp-recorder:tmp
tmp=$(mktemp -d "${TMPDIR:-/tmp}/seccomp-enforce-XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fail=0
pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

docker build -q -t "$REC" -f tests/seccomp/Dockerfile.recorder tests/seccomp >/dev/null || { echo "FAIL recorder image"; exit 1; }

cat > "$tmp/tmpfile.py" <<'PY'
import os
for d in ("/tmp", "/dev/shm"):
    try:
        os.close(os.open(d, os.O_TMPFILE | os.O_WRONLY))
        print(d, "created")
    except OSError as e:
        print(d, "refused", e.errno)
PY

# The syscalls dd makes when it reads one file and writes another, and python3
# when it opens an unnamed file. The run is under the default Docker profile.
docker run --rm --cap-add SYS_PTRACE -v "$tmp/tmpfile.py:/t.py:ro" "$REC" sh -c \
  'strace -f -qq -o /tmp/dd.trace dd if=/etc/hostname of=/tmp/out status=none; strace -f -qq -o /tmp/py.trace python3 -I /t.py >/dev/null; cat /tmp/dd.trace /tmp/py.trace' \
  > "$tmp/dd.trace" || { echo "FAIL cannot trace dd and python3"; exit 1; }

python3 -I - docker/seccomp/mcp.json "$tmp/dd.trace" "$tmp/filtered.json" "$tmp/plain.json" "$tmp/nobit.json" <<'PY'
import json, re, sys
mcp = json.load(open(sys.argv[1]))
dd = {m.group(1) for m in re.finditer(r"^(?:\d+\s+)?(\w+)\(", open(sys.argv[2]).read(), re.M)}
names = {n for e in mcp["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" and "includes" not in e for n in e["names"]}
names |= dd
rule = [e for e in mcp["syscalls"] if e.get("names") == ["openat"] and e.get("args")]
assert len(rule) == 1, "the mcp profile has no filtered openat rule"
base = {k: v for k, v in mcp.items() if k != "syscalls"}
rest = {"names": sorted(names - {"openat", "clone3"}), "action": "SCMP_ACT_ALLOW"}
json.dump({**base, "syscalls": [rest, rule[0]]}, open(sys.argv[3], "w"))
json.dump({**base, "syscalls": [rest, {"names": ["openat"], "action": "SCMP_ACT_ALLOW"}]}, open(sys.argv[4], "w"))
# Known-false: the same rule without the __O_TMPFILE bit.
old = json.loads(json.dumps(rule[0]))
old["args"][0]["value"] &= ~0x400000
json.dump({**base, "syscalls": [rest, old]}, open(sys.argv[5], "w"))
PY

run() { docker run --rm --security-opt "seccomp=$1" --tmpfs /tmp "$REC" "${@:2}" 2>&1; }

out=$(run "$tmp/filtered.json" dd if=/etc/hostname status=none)
if [ $? -eq 0 ] && [ -n "$out" ]; then pass "A: a read-only open works under the filter"; else bad "A: a read-only open failed: $out"; fi

out=$(run "$tmp/filtered.json" dd if=/etc/hostname of=/tmp/out status=none)
if [ $? -ne 0 ] && printf '%s' "$out" | grep -q "Operation not permitted"; then
  pass "B: an open for writing is refused (Operation not permitted)"
else
  bad "B: an open for writing was not refused: $out"
fi

out=$(run "$tmp/plain.json" dd if=/etc/hostname of=/tmp/out status=none)
if [ $? -eq 0 ]; then pass "C: the same write works with a plain openat rule, so B was the filter"; else bad "C: the control run failed: $out"; fi

runpy() { docker run --rm --security-opt "seccomp=$1" --tmpfs /tmp -v "$tmp/tmpfile.py:/t.py:ro" "$REC" python3 -I /t.py 2>&1; }

out=$(runpy "$tmp/filtered.json")
if [ "$out" = "$(printf '/tmp refused 1\n/dev/shm refused 1')" ]; then
  pass "D: O_TMPFILE|O_WRONLY is refused on /tmp and /dev/shm (EPERM)"
else
  bad "D: O_TMPFILE|O_WRONLY was not refused: $out"
fi
out=$(runpy "$tmp/plain.json")
if [ "$out" = "$(printf '/tmp created\n/dev/shm created')" ]; then
  pass "E: the same opens work with a plain openat rule, so D was the filter"
else
  bad "E: the control run failed: $out"
fi

out=$(runpy "$tmp/nobit.json")
if [ "$out" = "$(printf '/tmp created\n/dev/shm created')" ]; then
  pass "F: a rule without the __O_TMPFILE bit lets the unnamed file through, so D can catch it"
else
  bad "F: the rule without the bit still refused: $out"
fi

[ "$fail" -eq 0 ] && echo "seccomp enforce: all checks passed" || echo "seccomp enforce: FAILED"
exit "$fail"
