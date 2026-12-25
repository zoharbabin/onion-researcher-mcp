#!/usr/bin/env bash
# Control MON-01 on a real kernel: the watch profile lets a writer do what the
# watcher does to the state volume, and still refuses the calls it must not make.
# Needs Docker. No Tor, no network at run time. Companion of enforce.sh (DAT-01),
# which shows the opposite for mcp: writes are refused.
#
# The watcher is not built into the image yet, so a Python script plays the writer.
# It does what `state_writer.rs` does: create a folder with mode 0700, create a file
# with mode 0600 (create_new), append under flock, fdatasync and fsync, shorten the
# log, replace a file by rename, and purge (unlink files, remove the folder). The run
# is under a profile made of docker/seccomp/watch.json plus every syscall Python itself
# needs (traced first, under the default Docker profile). The `openat` rule is the one
# of watch.json.
#
#   A. the writer runs under the filter and every step works, as UID 65532, read-only root.
#      (The profile also holds what Python needs, so A shows that the `openat` rule lets a
#      writer through. B shows that watch.json itself holds the file calls.)
#   B. every file call the writer made is allowed by docker/seccomp/watch.json itself
#   C. open(O_TMPFILE|O_WRONLY) on the state folder is refused (EPERM)
#   D. the same open with a plain `openat` rule works, so C was the filter
#   E. link, symlink, chmod, chown, utime and truncate are refused (EPERM): the writer
#      sets modes at create time and never links
set -u
cd "$(dirname "$0")/../.."
REC=onion-researcher-seccomp-recorder:tmp
tmp=$(mktemp -d "${TMPDIR:-/tmp}/seccomp-watch-XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fail=0
pass() { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

docker build -q -t "$REC" -f tests/seccomp/Dockerfile.recorder tests/seccomp >/dev/null || { echo "FAIL recorder image"; exit 1; }

cat > "$tmp/writer.py" <<'PY'
import fcntl, os
root = "/state"
d = root + "/e-0123"
os.mkdir(d, 0o700)
salt = os.open(d + "/salt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(salt, b"\0" * 32)
os.fsync(salt)
os.close(salt)
log = os.open(d + "/log", os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
os.write(log, b"record one\n")
os.fdatasync(log)
os.write(log, b"torn")
os.ftruncate(log, 11)
os.fsync(log)
tmp = os.open(d + "/index.tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(tmp, b"sealed")
os.fsync(tmp)
os.close(tmp)
os.rename(d + "/index.tmp", d + "/index")
assert os.stat(d + "/log").st_size == 11
assert oct(os.stat(d).st_mode & 0o777) == "0o700"
for name in ("salt", "log", "index"):
    os.unlink(d + "/" + name)
os.close(log)
os.rmdir(d)
print("writer ok")
PY

# Each attempt prints the errno, or "done" when the call worked. DRY=1 skips them: it is
# the run that the syscall list is traced from, so that the refused calls are in no list.
cat > "$tmp/refused.py" <<'PY'
import os, sys
d = "/state"
open(d + "/f", "w").close()
tries = {
    "tmpfile": lambda: os.close(os.open(d, os.O_TMPFILE | os.O_WRONLY)),
    "link": lambda: os.link(d + "/f", d + "/g"),
    "symlink": lambda: os.symlink("f", d + "/s"),
    "chmod": lambda: os.chmod(d + "/f", 0o644),
    "chown": lambda: os.chown(d + "/f", 65532, 65532),
    "utime": lambda: os.utime(d + "/f", (1, 1)),
    "truncate": lambda: os.truncate(d + "/f", 0),
}
only = sys.argv[1:] or list(tries)
for name in only:
    if os.environ.get("DRY"):
        continue
    try:
        tries[name]()
        print(name, "done")
    except OSError as e:
        print(name, "refused", e.errno)
PY

# The syscalls Python makes for these two scripts, under the default Docker profile.
docker run --rm --cap-add SYS_PTRACE --tmpfs /state -v "$tmp/writer.py:/w.py:ro" -v "$tmp/refused.py:/r.py:ro" "$REC" sh -c \
  'strace -f -qq -o /tmp/w.trace python3 -I /w.py >/dev/null; DRY=1 strace -f -qq -o /tmp/r.trace python3 -I /r.py >/dev/null; cat /tmp/w.trace; echo ====; cat /tmp/r.trace' \
  > "$tmp/all.trace" || { echo "FAIL cannot trace python3"; exit 1; }

python3 -I - docker/seccomp/watch.json "$tmp/all.trace" "$tmp/filtered.json" "$tmp/plain.json" <<'PY'
import json, re, sys
watch = json.load(open(sys.argv[1]))
text = open(sys.argv[2]).read()
line = re.compile(r"^(?:\d+\s+)?(\w+)\(", re.M)
writer, probe = text.split("====")
traced = {m.group(1) for m in line.finditer(writer + probe)}
allowed_any = {n for e in watch["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" for n in e["names"]}
# B: every call of the writer that changes a file or folder is allowed by watch.json.
FILE_CALLS = {"flock", "fsync", "fdatasync", "ftruncate", "mkdir", "mkdirat", "unlink", "unlinkat",
              "rmdir", "rename", "renameat", "renameat2"}
need = {n for n in (m.group(1) for m in line.finditer(writer)) if n in FILE_CALLS}
missing = sorted(need - allowed_any)
open(sys.argv[3] + ".missing", "w").write("\n".join(missing))
open(sys.argv[3] + ".need", "w").write(" ".join(sorted(need)))
names = {n for e in watch["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" and "includes" not in e for n in e["names"]}
names |= traced
rule = [e for e in watch["syscalls"] if e.get("names") == ["openat"] and e.get("args")]
assert len(rule) == 1, "watch.json has no filtered openat rule"
base = {k: v for k, v in watch.items() if k != "syscalls"}
rest = {"names": sorted(names - {"openat", "open", "clone3"}), "action": "SCMP_ACT_ALLOW"}
json.dump({**base, "syscalls": [rest, rule[0]]}, open(sys.argv[3], "w"))
json.dump({**base, "syscalls": [rest, {"names": ["openat"], "action": "SCMP_ACT_ALLOW"}]}, open(sys.argv[4], "w"))
PY

# The state folder is a tmpfs owned by the image user, as a fresh volume is.
run() { # <profile> <script> [args]
  local prof=$1 script=$2; shift 2
  docker run --rm --user 65532:65532 --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --security-opt "seccomp=$prof" \
    --tmpfs /state:uid=65532,gid=65532,mode=0700 --tmpfs /tmp \
    -v "$script:/s.py:ro" "$REC" python3 -I /s.py "$@" 2>&1
}

out=$(run "$tmp/filtered.json" "$tmp/writer.py")
if [ "$out" = "writer ok" ]; then pass "A: the writer appends, locks, syncs, truncates, renames and purges under the profile"; else bad "A: the writer failed: $out"; fi

if [ -s "$tmp/filtered.json.need" ] && [ ! -s "$tmp/filtered.json.missing" ]; then
  pass "B: every file call of the writer is in watch.json ($(cat "$tmp/filtered.json.need"))"
else
  bad "B: watch.json lacks a call the writer made: $(cat "$tmp/filtered.json.missing")"
fi

out=$(run "$tmp/filtered.json" "$tmp/refused.py" tmpfile)
if [ "$out" = "tmpfile refused 1" ]; then pass "C: O_TMPFILE on the state folder is refused (EPERM)"; else bad "C: O_TMPFILE was not refused: $out"; fi
out=$(run "$tmp/plain.json" "$tmp/refused.py" tmpfile)
if [ "$out" = "tmpfile done" ]; then pass "D: the same open works with a plain openat rule, so C was the filter"; else bad "D: the control run failed: $out"; fi

out=$(run "$tmp/filtered.json" "$tmp/refused.py" link symlink chmod chown utime truncate)
want=$(printf 'link refused 1\nsymlink refused 1\nchmod refused 1\nchown refused 1\nutime refused 1\ntruncate refused 1')
if [ "$out" = "$want" ]; then pass "E: link, symlink, chmod, chown, utime and truncate are refused (EPERM)"; else bad "E: a call that must be refused was not: $out"; fi

[ "$fail" -eq 0 ] && echo "seccomp enforce-watch: all checks passed" || echo "seccomp enforce-watch: FAILED"
exit "$fail"
