#!/usr/bin/env python3
"""Seccomp profile generator. Test-only tooling, not part of `make verify`.

  gen-profile.py names --arch ARCH --out DIR TRACE_DIR
      Reads the strace files written by tests/seccomp/record.sh and writes
      DIR/<service>.<arch>.txt: one syscall name per line, and one
      `@socket-domain AF_x` line per socket domain seen.

  gen-profile.py build [--check] [--out DIR]
      With --check nothing is written: it fails when a file of DIR (default docker/seccomp) differs
      from what `build` would write. `make seccomp-check` runs it, so a hand-edited profile fails.
      Writes docker/seccomp/<service>.json from every tests/seccomp/recorded/
      <service>.<arch>.txt, plus the extra lists below. `watch.json` is derived from the
      `mcp` recording plus the WATCH_* lists below (checked against a strace recording of the watcher).

Recorded lists are the evidence. EXTRA lists hold what a recording cannot show.
Every entry needs a reason.
"""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
RECORDED = ROOT / "tests/seccomp/recorded"
OUT = ROOT / "docker/seccomp"
SERVICES = ("mcp", "net", "arti")
# Written by `build`. `watch` runs the same binary as `mcp`, so it starts from the `mcp` recording.
PROFILES = SERVICES + ("watch",)

# Numbers are the same on x86_64 and arm64.
AF = {"AF_UNIX": 1, "AF_INET": 2, "AF_INET6": 10, "AF_NETLINK": 16}

# clone with any namespace flag is refused (same mask as the Docker default
# profile: NEWNS, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET, NEWCGROUP).
CLONE_NS_MASK = 2114060288
# clone3 hides its flags in a struct that seccomp cannot read. ENOSYS makes
# glibc and musl fall back to clone, which is filtered above.
ENOSYS = 38

# Legacy x86_64 syscalls that stand in for a recorded modern one. arm64 has
# only the modern form, so a recording there never shows the legacy name. The
# musl-linked `mcp` binary and old glibc paths use them on amd64. These names
# are allowed only where the daemon is amd64 (profile `includes.arches`).
# Not recorded: nobody has run the recorder on amd64 yet.
X86_LEGACY = {
    "openat": ["open"],
    "newfstatat": ["stat", "lstat"],
    "faccessat": ["access"],
    "faccessat2": ["access"],
    "readlinkat": ["readlink"],
    "unlinkat": ["unlink", "rmdir"],
    "mkdirat": ["mkdir"],
    "renameat": ["rename"],
    "renameat2": ["rename"],
    "linkat": ["link"],
    "symlinkat": ["symlink"],
    "fchmodat": ["chmod"],
    "fchownat": ["chown", "lchown"],
    "ppoll": ["poll"],
    "pselect6": ["select"],
    "epoll_pwait": ["epoll_wait"],
    "epoll_create1": ["epoll_create"],
    "pipe2": ["pipe"],
    "dup3": ["dup2"],
    "eventfd2": ["eventfd"],
    "inotify_init1": ["inotify_init"],
    "signalfd4": ["signalfd"],
}
# On x86_64 every process sets its thread pointer with arch_prctl. arm64 has
# no such call.
X86_ONLY = ["arch_prctl"]

# Allowed on every arch although no recording shows them: {service: {name: why}}.
EXIT_PATHS = {
    "exit": "a thread ends (not every run ends a thread in the recording)",
    "exit_group": "the process ends. A run that dies on SIGTERM never calls it",
    "rt_sigreturn": "every signal handler returns through it (SIGTERM, SIGPIPE)",
    "restart_syscall": "the kernel restarts a sleeping call after a signal",
    "tgkill": "abort() under panic = abort signals the own thread",
}
# runc runs a few calls after it loads the filter and before it starts the
# binary (user and capability setup, closing file descriptors). The recorder
# cannot see them. Found on the Docker VM runtime: start each image under the
# profile with a wide candidate list (the Moby default profile and more), then
# drop one name at a time and keep the drop when the container still starts.
# Both images needed this set (fstat is already recorded for mcp).
# `statx` was added after the GitHub runner (a newer runc) failed to start a
# container with "get root mount id: statx ... operation not permitted", then
# `readlinkat` ("readlinkat fsmount:fscontext:proc/thread-self/"). The Docker VM
# runtime needed neither. Each further name was added only when CI showed it.
RUNC_INIT = {
    n: "runc init, after the filter is loaded"
    for n in ("capget capset chdir fstat fstatfs getcwd getdents64 getppid newfstatat "
              "readlinkat setgid setgroups setuid statx tkill").split()
}
# One binary serves `mcp`, `selftest` and `watch`. With tokio's `signal` feature on (the watcher
# needs it) every runtime that has I/O also builds the signal driver, and that driver makes one Unix
# socket pair at start. An earlier build died at start under the `mcp` profile without it (exit 139). The
# call is limited to AF_UNIX, so it cannot open a network socket.
UNIX_PAIR = {
    "socketpair": "tokio signal driver: UnixStream::pair at runtime start, AF_UNIX only",
}
# A recording on a host with a vDSO clock path never shows `clock_gettime`: the vDSO answers in user
# space. Where there is no such path, the Rust standard library (`Instant::now`) makes the real
# call, the profile says EPERM, and the process panics at start (std `time.rs`). Seen in two places:
# under gVisor (`compose.gvisor.yaml`, runsc `--strace` log "Syscall 113: denied by seccomp"), and
# on a host whose clocksource has no vDSO path (QEMU TCG with `hpet`: `arti` exit 101; only `hpet` was tested, other such clocksources are expected to behave the same). So
# every profile carries it, and `scripts/check-seccomp.py` requires it in all four. A new recording
# will not show it again, so do not drop it because the recording lacks it. Reading a clock changes
# nothing: it is a monotonic read.
CLOCK_READ = {
    "clock_gettime": "no vDSO clock path (gVisor, or an hpet clocksource): std makes the real call. Read-only clock",
}
# The in-process sandbox of `mcp` (crates/server/src/sandbox.rs, Landlock). `landlock_restrict_self`
# can only remove access from the caller. The Landlock crate also sets no-new-privs with `prctl`,
# which is in the recording already. Only `mcp` applies the sandbox: `watch` writes the state volume
# and `arti` is not ours, so neither profile has these.
LANDLOCK = {
    "landlock_create_ruleset": "sandbox: make the ruleset, and read the ABI version",
    "landlock_add_rule": "sandbox: one read rule per folder",
    "landlock_restrict_self": "sandbox: enforce the ruleset on the calling thread, for good",
}
SERVER_BASE = {**EXIT_PATHS, **RUNC_INIT, **UNIX_PAIR, **CLOCK_READ}
# `net` (the fetcher, `net-serve`) listens on one Unix socket, dials Arti over TCP, and removes a
# stale socket of its own before it binds. It applies no Landlock sandbox, because the sandbox
# grants read access only and `net` must create its socket. A recording that never meets a stale
# socket does not show `unlinkat`.
NET_STALE_SOCKET = {
    "unlinkat": "remove a stale socket of its own before bind (net_serve.rs, never any other file)",
}
EXTRA: dict[str, dict[str, str]] = {
    "mcp": {**SERVER_BASE, **LANDLOCK},
    "net": {**SERVER_BASE, **NET_STALE_SOCKET},
    "arti": {
        **EXIT_PATHS,
        **RUNC_INIT,
        **CLOCK_READ,
        # The recording runs Arti with process hardening off, because Arti
        # refuses to start under a tracer. secmem-proc 0.3.9 (harden_process)
        # makes exactly these two calls: prctl(PR_SET_DUMPABLE, 0) and
        # setrlimit(RLIMIT_CORE, 0), which rustix sends as prlimit64.
        "prctl": "process hardening: PR_SET_DUMPABLE",
        "prlimit64": "process hardening: RLIMIT_CORE",
        "sched_yield": "spin loops in the runtime. Seen in 1 of 2 recordings",
    },
}

# What `watch` needs on top of `mcp`: it appends to a log under a file lock, creates the folder of
# an engagement, writes a new salt, replaces a file by rename, and purges a folder. Source:
# crates/server/src/state_writer.rs. A recording of every watcher command under strace against the
# real Arti (tests/live/watch_live.py, scenario w7_seccomp) shows no call that is missing from the
# profile. It did not use `renameat` (the sealed index file is not written yet) and `ftruncate`
# (an error path), so those two stay on the source reference. Nothing here changes owners or modes
# (folders and files are created with their final mode), makes links, or sets attributes.
WATCH_FILE_WRITES = {
    name: why for names, why in (
        (("flock",), "try_lock on the log, one writer per engagement"),
        (("fsync", "fdatasync"), "sync_all and sync_data after a write"),
        (("ftruncate",), "set_len puts the log back after a failed append"),
        (("mkdirat",), "creates the folder of an engagement (mode 0700)"),
        (("unlinkat",), "remove_file and remove_dir_all in purge"),
        (("renameat",), "tmp-then-rename for a sealed file"),
    ) for name in names
}
EXTRA["watch"] = {**SERVER_BASE, **WATCH_FILE_WRITES}

# mcp must not have any of these (DAT-01). Not one is in its recording.
NO_FILE_WRITES = {
    "openat2", "creat", "truncate", "ftruncate", "fallocate", "memfd_create", "memfd_secret",
    "mkdir", "mkdirat", "mknod", "mknodat", "unlink", "unlinkat", "rmdir", "rename", "renameat",
    "renameat2", "link", "linkat", "symlink", "symlinkat", "chmod", "fchmod", "fchmodat",
    "chown", "fchown", "fchownat", "lchown", "utimensat", "setxattr", "fsetxattr", "removexattr",
}

# open flags that write to disk. Same numbers on x86_64 and arm64.
O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND = 0x1, 0x2, 0x40, 0x200, 0x400
# O_TMPFILE is __O_TMPFILE | O_DIRECTORY. The first part alone makes the call create
# an unnamed file, so it is the bit to refuse (020000000 octal on x86_64 and arm64).
__O_TMPFILE = 0x400000
WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_TMPFILE"}
# The profile refuses these. O_WRONLY alone is allowed: runc opens the exec FIFO
# with it after the filter is loaded, and the container does not start otherwise.
# A FIFO is no disk file. Without O_CREAT, O_TRUNC, O_APPEND or __O_TMPFILE
# nothing new is created, and the root file system is read-only, so /tmp (a
# tmpfs) is the only place a process could write at all.
WRITE_MASK = O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE

LINE = re.compile(r"^(?:\[pid\s+\d+\]|\d+)?\s*(?:<\.\.\. (\w+) resumed>|(\w+)\()")
SOCKET = re.compile(r"\bsocket\((AF_\w+),")
OPEN = re.compile(r'\bopen(?:at)?\((?:\w+, )?"[^"]*"(?:\.\.\.)?, ([\w|]+)')


def read_trace(path: pathlib.Path) -> tuple[set[str], set[str], set[str]]:
    names, domains, flags = set(), set(), set()
    for line in path.read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        names.add(m.group(1) or m.group(2))
        s = SOCKET.search(line)
        if s:
            domains.add(s.group(1))
        o = OPEN.search(line)
        if o:
            flags.add(o.group(1))
    return names, domains, flags


def cmd_names(args) -> int:
    src = pathlib.Path(args.trace_dir)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for svc in SERVICES:
        files = sorted(src.glob(f"{svc}.*.trace"))
        if not files:
            print(f"no trace for {svc}", file=sys.stderr)
            return 1
        names: set[str] = set()
        domains: set[str] = set()
        flags: set[str] = set()
        for f in files:
            n, d, o = read_trace(f)
            names |= n
            domains |= d
            flags |= o
        odd = sorted(n for n in names if n.startswith("syscall_"))
        if odd:
            print(f"{svc}: strace could not name: {odd}", file=sys.stderr)
            return 1
        lines = (sorted(names) + [f"@socket-domain {d}" for d in sorted(domains)]
                 + [f"@open-flags {f}" for f in sorted(flags)])
        (out / f"{svc}.{args.arch}.txt").write_text("\n".join(lines) + "\n")
        writes = sorted(f for f in flags if WRITE_FLAGS & set(f.split("|")))
        print(f"{svc}: {len(names)} syscalls from {len(files)} traces, socket domains {sorted(domains)}, "
              f"{len(flags)} open flag sets, write opens: {writes or 'none'}")
    return 0


def read_recorded(svc: str) -> tuple[set[str], set[str], set[str]]:
    names, domains, flags = set(), set(), set()
    files = sorted(RECORDED.glob(f"{svc}.*.txt"))
    if not files:
        raise SystemExit(f"no recorded list for {svc}")
    for f in files:
        for line in f.read_text().splitlines():
            if line.startswith("@socket-domain "):
                domains.add(line.split()[1])
            elif line.startswith("@open-flags "):
                flags.add(line.split()[1])
            elif line.strip():
                names.add(line.strip())
    return names, domains, flags


def build(svc: str) -> dict:
    names, domains, flags = read_recorded("mcp" if svc == "watch" else svc)
    if svc == "watch":
        # The `mcp` recording shows the Landlock calls, because `mcp` applies the sandbox. `watch` does not.
        names -= set(LANDLOCK)
    names |= set(EXTRA[svc])
    # DAT-01: the server writes nothing to disk. If no recorded open writes, the
    # profile refuses every open with a write flag, so the kernel keeps it so.
    read_only_open = svc in ("mcp", "net")
    # `watch` opens files for writing, but never an unnamed file (O_TMPFILE).
    filtered_open = svc in ("mcp", "net", "watch")
    open_mask = WRITE_MASK if read_only_open else __O_TMPFILE
    writes = sorted(f for f in flags if WRITE_FLAGS & set(f.split("|")))
    if read_only_open and writes:
        raise SystemExit(f"{svc}: a recording shows opens that write: {writes}")
    if read_only_open:
        # openat2 hides its flags in a struct that seccomp cannot read. The rest
        # create, resize or remove files, or make anonymous memory files.
        # `net` removes its own stale socket: `unlinkat` (and the x86_64 `unlink`) is its one file call.
        banned = NO_FILE_WRITES & names - (set(NET_STALE_SOCKET) if svc == "net" else set())
        if banned:
            raise SystemExit(f"{svc}: these syscalls would let it write files: {sorted(banned)}")
    if read_only_open and not flags:
        raise SystemExit(f"{svc}: no open flags recorded, cannot prove read-only opens")
    for d in domains:
        if d not in AF:
            raise SystemExit(f"{svc}: unknown socket domain {d}")
    syscalls = []
    unix_pair = svc != "arti" and "socketpair" in names
    special = ({"clone", "clone3", "socket"} | ({"openat", "open"} if filtered_open else set())
               | ({"socketpair"} if unix_pair else set()))
    plain = sorted(names - special)
    syscalls.append({"names": plain, "action": "SCMP_ACT_ALLOW"})
    if "clone" in names or "clone3" in names:
        syscalls.append({
            "names": ["clone"], "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 0, "value": CLONE_NS_MASK, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
        })
        syscalls.append({"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS})
    if filtered_open:
        syscalls.append({
            "names": ["openat"], "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 2, "value": open_mask, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
        })
    if "socket" in names:
        for d in sorted(domains, key=AF.get):
            syscalls.append({
                "names": ["socket"], "action": "SCMP_ACT_ALLOW",
                "args": [{"index": 0, "value": AF[d], "op": "SCMP_CMP_EQ"}],
            })
    if unix_pair:
        syscalls.append({
            "names": ["socketpair"], "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 0, "value": AF["AF_UNIX"], "op": "SCMP_CMP_EQ"}],
        })
    legacy = {l for n in names for l in X86_LEGACY.get(n, [])} | set(X86_ONLY)
    if filtered_open:
        legacy.discard("open")
        syscalls.append({
            "names": ["open"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["amd64"]},
            "args": [{"index": 1, "value": open_mask, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
            "comment": "x86_64 open(path, flags): flags is argument 1",
        })
    syscalls.append({
        "names": sorted(legacy), "action": "SCMP_ACT_ALLOW",
        "includes": {"arches": ["amd64"]},
        "comment": "x86_64 legacy forms of recorded syscalls. Not recorded on amd64.",
    })
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "archMap": [
            {"architecture": "SCMP_ARCH_X86_64", "subArchitectures": []},
            {"architecture": "SCMP_ARCH_AARCH64", "subArchitectures": []},
        ],
        "syscalls": syscalls,
    }


def cmd_build(args) -> int:
    out = pathlib.Path(args.out) if args.out else OUT
    if args.check:
        bad = []
        for svc in PROFILES:
            want = json.dumps(build(svc), indent=2) + "\n"
            path = out / f"{svc}.json"
            have = path.read_text() if path.is_file() else None
            if have != want:
                bad.append(svc)
                print(f"{svc}: {path} is not what `gen-profile.py build` writes"
                      f"{' (missing)' if have is None else ''}. Change the generator or its inputs, then run build",
                      file=sys.stderr)
        if bad:
            return 1
        print(f"seccomp profiles match the generator: {', '.join(PROFILES)}")
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for svc in PROFILES:
        prof = build(svc)
        (out / f"{svc}.json").write_text(json.dumps(prof, indent=2) + "\n")
        allowed = {n for e in prof["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" for n in e["names"]}
        print(f"{svc}: {len(allowed)} syscalls allowed (all arches)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("names")
    n.add_argument("--arch", required=True)
    n.add_argument("--out", required=True)
    n.add_argument("trace_dir")
    n.set_defaults(fn=cmd_names)
    b = sub.add_parser("build")
    b.add_argument("--check", action="store_true", help="write nothing, fail when the files differ from the output")
    b.add_argument("--out", help="folder of the profiles (default docker/seccomp)")
    b.set_defaults(fn=cmd_build)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
