#!/usr/bin/env bash
# Shows that scripts/check-seccomp.py accepts a good profile and rejects bad ones.
# Each case is a copy of one good mcp profile with one edit. The file is named
# mcp.json because the open-for-write rules apply to that profile. The `watch`
# cases start from a good watch profile (file name watch.json), and the `net` cases at the end from a
# good net profile (file name net.json).
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# mk <case> <python statements that edit the dict p, or replace it> [file name: mcp or watch]
mk() {
  mkdir -p "$tmp/$1"
  python3 -I - "$tmp/$1/${3-mcp}.json" "$2" "${3-mcp}" <<'PY'
import json, sys
p = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "archMap": [
        {"architecture": "SCMP_ARCH_X86_64", "subArchitectures": []},
        {"architecture": "SCMP_ARCH_AARCH64", "subArchitectures": []},
    ],
    "syscalls": [
        {"names": ["read", "write", "futex", "exit_group", "clock_gettime"], "action": "SCMP_ACT_ALLOW"},
        {"names": ["clone"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 0, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}]},
        {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38},
        {"names": ["openat"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 2, "value": 4195906, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]},
        {"names": ["open"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["amd64"]},
         "args": [{"index": 1, "value": 4195906, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]},
        {"names": ["socket"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 0, "value": 2, "op": "SCMP_CMP_EQ"}]},
    ],
}
if sys.argv[3] == "mcp":
    # The in-process sandbox (Landlock) is applied by mcp only.
    p["syscalls"][0]["names"] += ["landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"]
if sys.argv[3] == "watch":
    # The writer opens files for writing: only O_TMPFILE is refused. It needs the file calls.
    p["syscalls"][0]["names"] += ["flock", "fsync", "fdatasync", "ftruncate", "mkdirat", "unlinkat", "renameat"]
    for i in (3, 4):
        p["syscalls"][i]["args"][0]["value"] = 0x400000
if sys.argv[3] in ("mcp", "watch"):
    # No network (task P7-1): the only socket is AF_UNIX, to the `net` service.
    p["syscalls"][5]["args"][0]["value"] = 1
if sys.argv[3] == "net":
    # The one process with a route to Arti: AF_INET and AF_UNIX, and it listens.
    p["syscalls"][0]["names"] += ["connect", "bind", "listen", "accept4", "unlinkat"]
    p["syscalls"].append({"names": ["socket"], "action": "SCMP_ACT_ALLOW",
                          "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})
exec(sys.argv[2])
with open(sys.argv[1], "w") as f:
    f.write(p if isinstance(p, str) else json.dumps(p))
PY
}
check() { python3 -I scripts/check-seccomp.py "$@"; }

mk good 'pass'
check "$tmp/good/mcp.json" >/dev/null 2>&1 || { echo "FAIL: good profile rejected"; fail=1; }
check >/dev/null 2>&1 || { echo "FAIL: the shipped profiles are rejected"; fail=1; }

# Known-false profiles. Each must be rejected.
rej() { # <case> <python edit> [expected message part]
  local name=$1 err
  mk "$name" "$2"
  if err=$(check "$tmp/$name/mcp.json" 2>&1 >/dev/null); then
    echo "FAIL: accepted: $name"; fail=1
  elif [ -n "${3-}" ] && ! printf '%s' "$err" | grep -qF -- "$3"; then
    echo "FAIL: $name rejected for the wrong reason: $err"; fail=1
  fi
}
OPEN='p["syscalls"][3]'
rej invalid-json        'p = "{not json"'                                          "cannot read"
rej not-an-object       'p = []'                                                   "not a JSON object"
rej default-allow       'p["defaultAction"] = "SCMP_ACT_ALLOW"'                    "defaultAction"
rej default-log         'p["defaultAction"] = "SCMP_ACT_LOG"'                      "defaultAction"
rej default-missing     'del p["defaultAction"]'                                   "defaultAction"
rej no-arch             'del p["archMap"]'                                         "missing architecture"
rej only-amd64          'p["archMap"] = p["archMap"][:1]'                          "SCMP_ARCH_AARCH64"
rej only-arm64          'p["archMap"] = p["archMap"][1:]'                          "SCMP_ARCH_X86_64"
rej x32-subarch         'p["archMap"][0]["subArchitectures"] = ["SCMP_ARCH_X32"]'  "32-bit"
rej x86-subarch         'p["archMap"][0]["subArchitectures"] = ["SCMP_ARCH_X86"]'  "32-bit"
rej no-syscalls         'del p["syscalls"]'                                        "syscalls must"
rej empty-syscalls      'p["syscalls"] = []'                                       "syscalls must"
rej names-not-list      'p["syscalls"][0]["names"] = "read"'                       "names must"
rej names-empty         'p["syscalls"][0]["names"] = []'                           "names must"
rej action-log          'p["syscalls"][0]["action"] = "SCMP_ACT_LOG"'              "action"
rej action-trace        'p["syscalls"][0]["action"] = "SCMP_ACT_TRACE"'            "action"
rej too-many            'p["syscalls"][0]["names"] += ["call%d" % i for i in range(300)]' "tight allowlist"
rej nothing-allowed     'p["syscalls"] = [{"names": ["clone3"], "action": "SCMP_ACT_ERRNO"}]' "allowed set is empty"

# clone: one rule on argument 0 that refuses every namespace flag
rej clone-unfiltered    'del p["syscalls"][1]["args"]'                             "no argument filter"
rej clone3-allowed      'p["syscalls"][0]["names"].append("clone3")'               "clone3"
rej clone-always-true    'p["syscalls"][1]["args"][0]["value"] = 0'                 "lacks the bits"
rej clone-one-bit       'p["syscalls"][1]["args"][0]["value"] = 0x10000000'        "lacks the bits"
rej clone-wrong-arg     'p["syscalls"][1]["args"][0]["index"] = 1'                 "no rule on argument 0"
rej clone-op-eq         'p["syscalls"][1]["args"][0]["op"] = "SCMP_CMP_EQ"'        "SCMP_CMP_MASKED_EQ"
rej clone-not-zero      'p["syscalls"][1]["args"][0]["valueTwo"] = 7'              "want 0"
rej clone-in-plain      'p["syscalls"][0]["names"].append("clone")'                "no argument filter"

# socket: filtered by domain, and only unix, inet and inet6
rej socket-unfiltered   'del p["syscalls"][5]["args"]'                             "no argument rule"
rej socket-wrong-arg    'p["syscalls"][5]["args"][0]["index"] = 1'                 "no rule on the domain"
rej socket-packet       'p["syscalls"][5]["args"][0]["value"] = 17'                "domain rule"
rej socket-netlink      'p["syscalls"][5]["args"][0]["value"] = 16'                "domain rule"
rej socket-masked       'p["syscalls"][5]["args"][0]["op"] = "SCMP_CMP_MASKED_EQ"' "domain rule"
rej socket-in-plain     'p["syscalls"][0]["names"].append("socket")'               "no argument rule"

# socketpair (tokio signal driver): allowed for AF_UNIX only, never in a plain entry
rej pair-in-plain       'p["syscalls"][0]["names"].append("socketpair")'           "limited to AF_UNIX"
rej pair-unfiltered     'p["syscalls"].append({"names": ["socketpair"], "action": "SCMP_ACT_ALLOW"})' "limited to AF_UNIX"
rej pair-inet           'p["syscalls"].append({"names": ["socketpair"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 2, "op": "SCMP_CMP_EQ"}]})' "limited to AF_UNIX"
rej pair-masked         'p["syscalls"].append({"names": ["socketpair"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_MASKED_EQ"}]})' "limited to AF_UNIX"
rej pair-wrong-arg      'p["syscalls"].append({"names": ["socketpair"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 1, "value": 1, "op": "SCMP_CMP_EQ"}]})' "limited to AF_UNIX"
mk pair-unix 'p["syscalls"].append({"names": ["socketpair"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})'
check "$tmp/pair-unix/mcp.json" >/dev/null 2>&1 || { echo "FAIL: AF_UNIX socketpair rejected"; fail=1; }

# mcp opens: openat (argument 2) and open (argument 1) refuse the write bits
for call in 3 4; do
  rej "open-$call-unfiltered"   "del p['syscalls'][$call]['args']"                                  "no argument rule"
  rej "open-$call-mask-1"       "p['syscalls'][$call]['args'][0]['value'] = 1"                      "lacks the bits"
  rej "open-$call-no-tmpfile"   "p['syscalls'][$call]['args'][0]['value'] = 0x642"                  "lacks the bits 0x400000"
  rej "open-$call-no-creat"     "p['syscalls'][$call]['args'][0]['value'] = 0x400602"               "lacks the bits 0x40"
  rej "open-$call-no-trunc"     "p['syscalls'][$call]['args'][0]['value'] = 0x400442"               "lacks the bits 0x200"
  rej "open-$call-no-append"    "p['syscalls'][$call]['args'][0]['value'] = 0x400242"               "lacks the bits 0x400"
  rej "open-$call-no-rdwr"      "p['syscalls'][$call]['args'][0]['value'] = 0x400640"               "lacks the bits 0x2"
  rej "open-$call-op-eq"        "p['syscalls'][$call]['args'][0]['op'] = 'SCMP_CMP_EQ'"             "SCMP_CMP_MASKED_EQ"
  rej "open-$call-against-1"    "p['syscalls'][$call]['args'][0]['valueTwo'] = 1"                   "want 0"
  rej "open-$call-wrong-arg"    "p['syscalls'][$call]['args'][0]['index'] = 0"                      "no rule on argument"
done
rej open-plain-copy     'p["syscalls"][0]["names"].append("openat")'               "no argument rule"
rej open-second-entry   'p["syscalls"].append({"names": ["openat"], "action": "SCMP_ACT_ALLOW"})' "no argument rule"
rej open-legacy-plain   'p["syscalls"].append({"names": ["open"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["amd64"]}})' "no argument rule"

# Forbidden names, each in a plain entry
for name in ptrace mount umount2 bpf keyctl add_key request_key userfaultfd perf_event_open \
  kexec_load kexec_file_load init_module finit_module delete_module reboot setns unshare \
  process_vm_readv pivot_root chroot open_by_handle_at io_uring_setup \
  openat2 creat memfd_create execveat pidfd_open pidfd_send_signal pidfd_getfd process_madvise \
  memfd_secret seccomp; do
  rej "forbidden-$name" "p['syscalls'][0]['names'].append('$name')" "forbidden"
done
# The Landlock calls are the one exception, and only for mcp: it must allow all three, and a
# profile that lacks one is rejected. Any other profile that allows one is rejected.
for name in landlock_create_ruleset landlock_add_rule landlock_restrict_self; do
  rej "mcp-lacks-$name" "p['syscalls'][0]['names'].remove('$name')" "lacks what the in-process sandbox needs: ['$name']"
done
rej mcp-lacks-all-landlock 'p["syscalls"][0]["names"] = [n for n in p["syscalls"][0]["names"] if not n.startswith("landlock_")]' "lacks what the in-process sandbox needs"
# Every profile needs clock_gettime (gVisor, hpet clocksource). The arti case is below.
rej mcp-lacks-clock 'p["syscalls"][0]["names"].remove("clock_gettime")' "lacks what a host with no vDSO clock path needs: ['clock_gettime']"
# A forbidden name in an amd64-only entry is still allowed on amd64.
rej forbidden-in-includes 'p["syscalls"].append({"names": ["ptrace"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["amd64"]}})' "forbidden"
# A forbidden name behind an argument filter is still allowed for some arguments.
rej forbidden-with-args 'p["syscalls"].append({"names": ["mount"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})' "forbidden"

# Forbidden names that are denied (ERRNO) are fine: that is what we want.
mk denied-ok 'p["syscalls"].append({"names": ["ptrace", "mount", "openat2"], "action": "SCMP_ACT_ERRNO"})'
check "$tmp/denied-ok/mcp.json" >/dev/null 2>&1 || { echo "FAIL: a denied forbidden syscall was rejected"; fail=1; }

# The same edits under another profile name: only the mcp-only open rule is skipped.
mkdir -p "$tmp/other"
python3 -I -c "
import json, sys
p = json.load(open('$tmp/good/mcp.json'))
del p['syscalls'][3]['args']
p['syscalls'][0]['names'] = [n for n in p['syscalls'][0]['names'] if not n.startswith('landlock_')]
json.dump(p, open('$tmp/other/arti.json', 'w'))"
check "$tmp/other/arti.json" >/dev/null 2>&1 || { echo "FAIL: the mcp-only open rule was applied to another profile"; fail=1; }

# watch.json: the same structural rules, and its own file rules.
mk watch-good 'pass' watch
check "$tmp/watch-good/watch.json" >/dev/null 2>&1 || { echo "FAIL: good watch profile rejected"; fail=1; }
rejw() { # <case> <python edit> <expected message part>
  local name=watch-$1 err
  mk "$name" "$2" watch
  if err=$(check "$tmp/$name/watch.json" 2>&1 >/dev/null); then
    echo "FAIL: accepted: $name"; fail=1
  elif ! printf '%s' "$err" | grep -qF -- "$3"; then
    echo "FAIL: $name rejected for the wrong reason: $err"; fail=1
  fi
}
rejw default-allow     'p["defaultAction"] = "SCMP_ACT_ALLOW"'                     "defaultAction"
rejw only-amd64        'p["archMap"] = p["archMap"][:1]'                           "SCMP_ARCH_AARCH64"
rejw x32-subarch       'p["archMap"][0]["subArchitectures"] = ["SCMP_ARCH_X32"]'   "32-bit"
rejw clone-unfiltered  'del p["syscalls"][1]["args"]'                              "no argument filter"
rejw socket-packet     'p["syscalls"][5]["args"][0]["value"] = 17'                 "domain rule"
rejw clone3-allowed    'p["syscalls"][0]["names"].append("clone3")'                "clone3"
rejw too-many          'p["syscalls"][0]["names"] += ["call%d" % i for i in range(300)]' "tight allowlist"
for call in 3 4; do
  rejw "open-$call-unfiltered"  "del p['syscalls'][$call]['args']"                 "no argument rule"
  rejw "open-$call-no-tmpfile"  "p['syscalls'][$call]['args'][0]['value'] = 0x642" "lacks the bits 0x400000"
  rejw "open-$call-op-eq"       "p['syscalls'][$call]['args'][0]['op'] = 'SCMP_CMP_EQ'" "SCMP_CMP_MASKED_EQ"
done
rejw open-plain-copy   'p["syscalls"][0]["names"].append("openat")'                "no argument rule"
for name in ptrace mount unshare setns bpf keyctl pivot_root chroot openat2 creat memfd_create mknodat; do
  rejw "forbidden-$name" "p['syscalls'][0]['names'].append('$name')" "forbidden"
done
for name in landlock_create_ruleset landlock_add_rule landlock_restrict_self; do
  rejw "no-$name" "p['syscalls'][0]['names'].append('$name')" "forbidden"
done
rejw lacks-clock 'p["syscalls"][0]["names"].remove("clock_gettime")' "lacks what a host with no vDSO clock path needs: ['clock_gettime']"
# arti.json without clock_gettime (an earlier build: Arti panicked on an hpet host). The recording never shows it.
mkdir -p "$tmp/arti-noclock"
python3 -I -c "
import json
p = json.load(open('$tmp/good/mcp.json'))
del p['syscalls'][3]['args']
for n in ('landlock_create_ruleset', 'landlock_add_rule', 'landlock_restrict_self', 'clock_gettime'):
    p['syscalls'][0]['names'].remove(n)
json.dump(p, open('$tmp/arti-noclock/arti.json', 'w'))"
if err=$(check "$tmp/arti-noclock/arti.json" 2>&1 >/dev/null); then
  echo "FAIL: accepted: arti.json without clock_gettime"; fail=1
elif ! printf '%s' "$err" | grep -qF -- "arti profile lacks what a host with no vDSO clock path needs: ['clock_gettime']"; then
  echo "FAIL: arti-noclock rejected for the wrong reason: $err"; fail=1
fi
# arti.json is not a server profile: the Landlock calls are refused there too.
mkdir -p "$tmp/arti-landlock"
python3 -I -c "
import json
p = json.load(open('$tmp/good/mcp.json'))
del p['syscalls'][3]['args']
json.dump(p, open('$tmp/arti-landlock/arti.json', 'w'))"
if err=$(check "$tmp/arti-landlock/arti.json" 2>&1 >/dev/null); then
  echo "FAIL: accepted: landlock calls in arti.json"; fail=1
elif ! printf '%s' "$err" | grep -qF -- "forbidden syscalls are allowed: ['landlock_add_rule'"; then
  echo "FAIL: arti-landlock rejected for the wrong reason: $err"; fail=1
fi
# What mcp never has and the writer does not need either: owners, modes, links, attributes, size.
for name in chmod fchmod fchmodat fchmodat2 chown fchown fchownat lchown link linkat symlink symlinkat \
  setxattr fsetxattr removexattr utimensat truncate fallocate; do
  rejw "wide-$name" "p['syscalls'][0]['names'].append('$name')" "must not allow owner, mode, link"
done
# A copy of the mcp profile has no file calls. Each missing call is named.
for name in flock fsync fdatasync ftruncate mkdirat unlinkat renameat; do
  rejw "lacks-$name" "p['syscalls'][0]['names'].remove('$name')" "lacks what the writer needs: ['$name']"
done
rejw mcp-copy 'p["syscalls"][0]["names"] = [n for n in p["syscalls"][0]["names"] if n not in ("flock", "fsync", "fdatasync", "ftruncate", "mkdirat", "unlinkat", "renameat")]' "lacks what the writer needs"

# No network for mcp and watch (task P7-1): AF_UNIX only, and they never listen.
for dom in 2 10; do
  rej  "no-network-socket-$dom" "p['syscalls'][5]['args'][0]['value'] = $dom" "has no network"
  rejw "no-network-socket-$dom" "p['syscalls'][5]['args'][0]['value'] = $dom" "has no network"
done
for call in bind listen accept accept4; do
  rej  "no-listen-$call" "p['syscalls'][0]['names'].append('$call')" "must not listen"
  rejw "no-listen-$call" "p['syscalls'][0]['names'].append('$call')" "must not listen"
done
mk unix-only-extra 'p["syscalls"].append({"names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})'
check "$tmp/unix-only-extra/mcp.json" >/dev/null 2>&1 || { echo "FAIL: a second AF_UNIX socket rule was rejected"; fail=1; }

# net.json: the service that has the route to Arti.
mk net-good 'pass' net
check "$tmp/net-good/net.json" >/dev/null 2>&1 || { echo "FAIL: good net profile rejected"; fail=1; }
rejn() { # <case> <python edit> <expected message part>
  local name=net-$1 err
  mk "$name" "$2" net
  if err=$(check "$tmp/$name/net.json" 2>&1 >/dev/null); then
    echo "FAIL: accepted: $name"; fail=1
  elif ! printf '%s' "$err" | grep -qF -- "$3"; then
    echo "FAIL: $name rejected for the wrong reason: $err"; fail=1
  fi
}
for name in bind listen accept4 unlinkat connect; do
  rejn "lacks-$name" "p['syscalls'][0]['names'].remove('$name')" "lacks what the service needs: ['$name']"
done
rejn socket-inet6   'p["syscalls"][5]["args"][0]["value"] = 10'                    "net must allow socket for AF_UNIX (1) and AF_INET (2) only"
rejn socket-inet-only 'del p["syscalls"][-1]'                                       "net must allow socket for AF_UNIX (1) and AF_INET (2) only"
rejn socket-unix-only 'p["syscalls"][5]["args"][0]["value"] = 1'                    "net must allow socket for AF_UNIX (1) and AF_INET (2) only"
rejn socket-packet  'p["syscalls"][5]["args"][0]["value"] = 17'                    "domain rule"
rejn socket-plain   'p["syscalls"][0]["names"].append("socket")'                    "no argument rule"
for call in 3 4; do
  rejn "open-$call-unfiltered" "del p['syscalls'][$call]['args']"                   "no argument rule"
  rejn "open-$call-no-creat"   "p['syscalls'][$call]['args'][0]['value'] = 0x400602" "lacks the bits 0x40"
done
for name in landlock_create_ruleset landlock_add_rule landlock_restrict_self ptrace mount openat2 memfd_create; do
  rejn "no-$name" "p['syscalls'][0]['names'].append('$name')" "forbidden"
done
rejn lacks-clock    'p["syscalls"][0]["names"].remove("clock_gettime")'            "lacks what a host with no vDSO clock path needs: ['clock_gettime']"
rejn clone-unfiltered 'del p["syscalls"][1]["args"]'                                "no argument filter"
rejn default-allow  'p["defaultAction"] = "SCMP_ACT_ALLOW"'                        "defaultAction"

# A missing file is a failure, not a pass.
check "$tmp/does-not-exist.json" >/dev/null 2>&1 && { echo "FAIL: a missing file passed"; fail=1; }

# The files must be what the generator writes (gen-profile.py build --check). A hand edit fails, in
# a profile that the check-seccomp rules would still accept.
gen() { python3 -I tests/seccomp/gen-profile.py build --check --out "$@"; }
mkdir -p "$tmp/gen"
cp docker/seccomp/*.json "$tmp/gen/"
gen "$tmp/gen" >/dev/null 2>&1 || { echo "FAIL: the repo profiles differ from the generator output"; fail=1; }
python3 -I -c "
import json
p = json.load(open('$tmp/gen/arti.json'))
p['syscalls'][0]['names'].append('sched_getaffinity')
json.dump(p, open('$tmp/gen/arti.json', 'w'), indent=2)"
if err=$(gen "$tmp/gen" 2>&1 >/dev/null); then
  echo "FAIL: accepted: a hand-edited arti.json (extra syscall)"; fail=1
elif ! printf '%s' "$err" | grep -qF "arti: $tmp/gen/arti.json is not what"; then
  echo "FAIL: hand-edited arti.json rejected for another reason: $err"; fail=1
fi
cp docker/seccomp/arti.json "$tmp/gen/arti.json"
printf '\n' >> "$tmp/gen/mcp.json"
gen "$tmp/gen" >/dev/null 2>&1 && { echo "FAIL: accepted: mcp.json with a changed byte"; fail=1; }
cp docker/seccomp/mcp.json "$tmp/gen/mcp.json"
# watch.json is the last profile. A loop that skips the last one must not pass.
cp docker/seccomp/watch.json "$tmp/gen/watch.json"
python3 -I -c "
import json
p = json.load(open('$tmp/gen/watch.json'))
p['syscalls'][0]['names'].append('sched_getaffinity')
json.dump(p, open('$tmp/gen/watch.json', 'w'), indent=2)"
if err=$(gen "$tmp/gen" 2>&1 >/dev/null); then
  echo "FAIL: accepted: a hand-edited watch.json (extra syscall)"; fail=1
elif ! printf '%s' "$err" | grep -qF "watch: $tmp/gen/watch.json is not what"; then
  echo "FAIL: hand-edited watch.json rejected for another reason: $err"; fail=1
fi
cp docker/seccomp/watch.json "$tmp/gen/watch.json"
rm "$tmp/gen/net.json"
gen "$tmp/gen" 2>&1 | grep -q "net: .*(missing)" || { echo "FAIL: a missing net.json was not named"; fail=1; }

[ "$fail" = 0 ] && echo "seccomp-check: ok"
exit "$fail"
