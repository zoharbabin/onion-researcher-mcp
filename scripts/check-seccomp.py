#!/usr/bin/env python3
"""Seccomp profile gate (plan section 18, control CTR-03). Read-only.

Checks docker/seccomp/mcp.json, arti.json, watch.json and net.json, or the files named on
the command line. The rules for a profile depend on its file name (`mcp`, `arti`, `watch`, `net`).
A profile fails when:
  - it is not valid JSON, or has no `syscalls` list
  - its default action is not ERRNO or KILL (an allowlist must deny by default)
  - it does not cover both SCMP_ARCH_X86_64 and SCMP_ARCH_AARCH64, or lists a
    32-bit or x32 architecture (compat syscall numbers bypass name filters)
  - an entry uses an action other than ALLOW, ERRNO or KILL (LOG and TRACE let
    the call through)
  - the allowed set holds any syscall from FORBIDDEN
  - `clone` is allowed with no argument filter, or `clone3` is allowed
  - a rule has the wrong shape (see ARGUMENT RULES): `clone` must refuse the
    namespace flags, `socket` must name its domain, and in `mcp.json` every
    `openat` and `open` must refuse the flags that create or write a file
  - in `watch.json` (the one writer of the state volume): every `openat` and
    `open` must refuse O_TMPFILE, it must allow what the writer needs
    (WATCH_REQUIRED, so it is not a copy of the `mcp` profile), and it must not
    allow owner, mode, link, attribute or time changes (WATCH_FORBIDDEN)
  - `mcp.json` and `watch.json` have no network (task P7-1): `socket` may name only AF_UNIX, and
    they must not allow `bind`, `listen`, `accept` or `accept4`. They reach the `net` service over
    a Unix socket and nothing else
  - in `net.json` (the one process with a route to Arti): `socket` must name AF_UNIX and AF_INET
    and nothing else (no IPv6), it must allow the listener calls (NET_REQUIRED), and every `openat`
    and `open` must refuse the flags that create or write a file, as in `mcp.json`
  - in `mcp.json`: it must allow what the in-process sandbox needs (MCP_REQUIRED: the three
    Landlock calls). `watch.json` and `arti.json` must not (FORBIDDEN still applies to them)
  - every profile must allow `clock_gettime` (CLOCK_REQUIRED): without it the process panics at
    start under gVisor and on a host with no vDSO clock path (hpet clocksource)
  - the allowed set is empty or larger than MAX_ALLOWED
ARGUMENT RULES. A rule `MASKED_EQ value=M valueTwo=0` on an argument lets the call
through only when (arg & M) == 0, so M lists the bits that are refused.
Run: python3 -I scripts/check-seccomp.py [profile.json ...]
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILES = ("docker/seccomp/mcp.json", "docker/seccomp/arti.json", "docker/seccomp/watch.json",
                    "docker/seccomp/net.json")

DEFAULT_ACTIONS = {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD"}
ENTRY_ACTIONS = DEFAULT_ACTIONS | {"SCMP_ACT_ALLOW"}
REQUIRED_ARCHES = {"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"}
WEAK_ARCHES = {"SCMP_ARCH_X86", "SCMP_ARCH_X32", "SCMP_ARCH_ARM", "SCMP_ARCH_MIPS", "SCMP_ARCH_PPC",
               "SCMP_ARCH_S390", "SCMP_ARCH_RISCV64"}
# Neither service has a use for a profile this wide. The Docker default allows about 350.
MAX_ALLOWED = 250

# Flag bits (the same on x86_64 and arm64).
O_RDWR, O_CREAT, O_TRUNC, O_APPEND, O_TMPFILE_BIT = 0x2, 0x40, 0x200, 0x400, 0x400000
# mcp.json: open for write is refused, with these bits at least. O_WRONLY (0x1)
# stays allowed: runc opens its exec FIFO with it after the filter loads.
OPEN_REFUSED_BITS = O_RDWR | O_CREAT | O_TRUNC | O_APPEND | O_TMPFILE_BIT
# Namespace flags of clone: NEWNS NEWUTS NEWIPC NEWUSER NEWPID NEWNET NEWCGROUP.
CLONE_NS_BITS = 0x7E020000
# Socket domains a rule may name: UNIX, INET, INET6.
SOCKET_DOMAINS = {1, 2, 10}
# The calls the watcher needs to append under a lock, create folders, replace files and purge.
WATCH_REQUIRED = {"flock", "fsync", "fdatasync", "ftruncate", "mkdirat", "unlinkat", "renameat"}
# The watcher creates files and folders with their final mode, and it never links. `watch.json`
# must not allow these (FORBIDDEN still applies on top).
WATCH_FORBIDDEN = {
    "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "fchownat", "lchown",
    "link", "linkat", "symlink", "symlinkat", "setxattr", "lsetxattr", "fsetxattr",
    "removexattr", "lremovexattr", "fremovexattr", "utime", "utimes", "utimensat", "futimesat",
    "truncate", "fallocate",
}
# `net` listens on its Unix socket, takes connections and removes a stale socket file.
NET_REQUIRED = {"socket", "connect", "bind", "listen", "accept4", "unlinkat"}
# Only `net` listens. `mcp` and `watch` have no network and only connect to the socket of `net`.
LISTEN_CALLS = {"bind", "listen", "accept", "accept4"}
# The in-process sandbox of `mcp` (Landlock, crates/server/src/sandbox.rs) needs these. If the
# profile lacks them the sandbox reports `failed`, so the gate keeps them in.
MCP_REQUIRED = {"landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"}
# Under gVisor, and on a host whose clocksource has no vDSO clock path (hpet), clock reads
# are real system calls. Without it the Rust standard library panics. A recording on a vDSO host
# never shows it, so no profile may rely on its recording for this.
CLOCK_REQUIRED = {"clock_gettime"}
# The argument that holds the flags, per syscall.
OPEN_FLAG_ARG = {"openat": 2, "open": 1}

# Never allowed, whatever the recording says.
FORBIDDEN = {
    # file creation that seccomp cannot filter, anonymous files, process handles
    "openat2", "creat", "memfd_create", "memfd_secret", "execveat", "pidfd_open",
    "pidfd_send_signal", "process_madvise", "seccomp",
    # The sandbox calls. Only `mcp` may allow them (EXCEPTIONS).
    "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
    # tracing and cross-process memory
    "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd",
    # mounts and root changes
    "mount", "umount", "umount2", "pivot_root", "chroot", "mount_setattr", "move_mount",
    "open_tree", "fsopen", "fsconfig", "fsmount", "fspick",
    # kernel programs, keys, page faults, perf
    "bpf", "keyctl", "add_key", "request_key", "userfaultfd", "perf_event_open",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # kernel and module control
    "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
    "create_module", "query_module", "get_kernel_syms", "reboot", "swapon", "swapoff",
    "syslog", "_sysctl", "nfsservctl", "sysfs", "quotactl", "quotactl_fd", "uselib", "ustat",
    # namespaces, handles, devices
    "setns", "unshare", "open_by_handle_at", "name_to_handle_at", "mknod", "mknodat",
    "fanotify_init", "fanotify_mark", "lookup_dcookie",
    # host identity, clock, hardware
    "sethostname", "setdomainname", "settimeofday", "clock_settime", "clock_adjtime",
    "adjtimex", "stime", "acct", "personality", "iopl", "ioperm", "modify_ldt", "vm86",
    "vm86old", "pciconfig_read", "pciconfig_write", "pciconfig_iobase",
    # NUMA policy
    "mbind", "set_mempolicy", "migrate_pages", "move_pages",
}


# Syscalls from FORBIDDEN that one profile may still allow: {profile: {name: reason}}.
# A reason must name the recording or the source that needs it.
_SANDBOX = "crates/server/src/sandbox.rs applies Landlock to the mcp process, and only restricts it"
EXCEPTIONS: dict[str, dict[str, str]] = {
    "mcp": {name: _SANDBOX for name in sorted(MCP_REQUIRED)},
    "arti": {},
    "watch": {},
    "net": {},
}


def _arg_problem(entry: dict, index: int, need_bits: int | None) -> str | None:
    """None when `entry` has a masked-equal rule on argument `index` against 0 that covers need_bits."""
    args = entry.get("args")
    if not isinstance(args, list) or not args:
        return "has no argument rule"
    for a in args:
        if not isinstance(a, dict) or a.get("index") != index:
            continue
        if a.get("op") != "SCMP_CMP_MASKED_EQ":
            return f"rule on argument {index} is {a.get('op')!r}, want SCMP_CMP_MASKED_EQ"
        if a.get("valueTwo", 0) != 0:
            return f"rule on argument {index} compares against {a.get('valueTwo')}, want 0"
        value = a.get("value")
        if not isinstance(value, int) or value & (need_bits or 0) != (need_bits or 0):
            missing = (need_bits or 0) & ~(value if isinstance(value, int) else 0)
            return f"rule on argument {index} lacks the bits {missing:#x}"
        return None
    return f"has no rule on argument {index}"


def _arg_problem_socket(entry: dict) -> str | None:
    args = entry.get("args")
    if not isinstance(args, list) or not args:
        return "is allowed for every domain (no argument rule)"
    for a in args:
        if isinstance(a, dict) and a.get("index") == 0:
            if a.get("op") != "SCMP_CMP_EQ" or a.get("value") not in SOCKET_DOMAINS:
                return f"domain rule must be SCMP_CMP_EQ with one of {sorted(SOCKET_DOMAINS)}, found {a.get('op')} {a.get('value')}"
            return None
    return "has no rule on the domain (argument 0)"


def check_profile(data, name: str = "") -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["top level is not a JSON object"]

    if data.get("defaultAction") not in DEFAULT_ACTIONS:
        errors.append(f"defaultAction is {data.get('defaultAction')!r}, want ERRNO or KILL")

    arches: set[str] = set()
    for a in data.get("architectures") or []:
        arches.add(a)
    for m in data.get("archMap") or []:
        if isinstance(m, dict):
            arches.add(m.get("architecture"))
            arches.update(m.get("subArchitectures") or [])
    missing = REQUIRED_ARCHES - arches
    if missing:
        errors.append(f"missing architecture: {sorted(missing)}")
    weak = arches & WEAK_ARCHES
    if weak:
        errors.append(f"32-bit or x32 architecture listed: {sorted(weak)}")

    entries = data.get("syscalls")
    if not isinstance(entries, list) or not entries:
        errors.append("syscalls must be a non-empty list")
        return errors

    allowed: set[str] = set()
    socket_domains: set[int] = set()
    for i, e in enumerate(entries):
        where = f"syscalls[{i}]"
        if not isinstance(e, dict):
            errors.append(f"{where}: not an object")
            continue
        names = e.get("names")
        if not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
            errors.append(f"{where}: names must be a non-empty list of strings")
            continue
        action = e.get("action")
        if action not in ENTRY_ACTIONS:
            errors.append(f"{where}: action {action!r} is not ALLOW, ERRNO or KILL")
            continue
        if action != "SCMP_ACT_ALLOW":
            continue
        allowed.update(names)
        if "clone" in names and not e.get("args"):
            errors.append(f"{where}: clone is allowed with no argument filter")
        if "clone" in names:
            p = _arg_problem(e, 0, CLONE_NS_BITS)
            if p:
                errors.append(f"{where}: clone {p}")
        if "socket" in names:
            p = _arg_problem_socket(e)
            if p:
                errors.append(f"{where}: socket {p}")
            else:
                socket_domains.add(next(a["value"] for a in e["args"] if a.get("index") == 0))
        if "socketpair" in names and name in ("mcp", "watch"):
            args = e.get("args")
            ok = (isinstance(args, list) and len(args) == 1 and isinstance(args[0], dict)
                  and args[0].get("index") == 0 and args[0].get("op") == "SCMP_CMP_EQ"
                  and args[0].get("value") == 1)
            if not ok:
                errors.append(f"{where}: socketpair must be limited to AF_UNIX (argument 0 equal to 1)")
        if name in ("mcp", "net"):
            for call, idx in OPEN_FLAG_ARG.items():
                if call in names:
                    p = _arg_problem(e, idx, OPEN_REFUSED_BITS)
                    if p:
                        errors.append(f"{where}: {call} {p} (mcp must not open files for writing)")
        if name == "watch":
            for call, idx in OPEN_FLAG_ARG.items():
                if call in names:
                    p = _arg_problem(e, idx, O_TMPFILE_BIT)
                    if p:
                        errors.append(f"{where}: {call} {p} (watch must not open unnamed files)")

    bad = sorted((allowed & FORBIDDEN) - set(EXCEPTIONS.get(name, {})))
    if bad:
        errors.append(f"forbidden syscalls are allowed: {bad}")
    if name == "mcp":
        sandbox = sorted(MCP_REQUIRED - allowed)
        if sandbox:
            errors.append(f"mcp profile lacks what the in-process sandbox needs: {sandbox}")
    if name in ("mcp", "watch"):
        if socket_domains - {1}:
            errors.append(f"{name} has no network: socket may name AF_UNIX (1) only, found {sorted(socket_domains)}")
        listen = sorted(allowed & LISTEN_CALLS)
        if listen:
            errors.append(f"{name} must not listen: {listen}")
    if name == "net":
        if socket_domains != {1, 2}:
            errors.append(f"net must allow socket for AF_UNIX (1) and AF_INET (2) only, found {sorted(socket_domains)}")
        lacking = sorted(NET_REQUIRED - allowed)
        if lacking:
            errors.append(f"net profile lacks what the service needs: {lacking}")
    clock = sorted(CLOCK_REQUIRED - allowed)
    if clock:
        errors.append(f"{name} profile lacks what a host with no vDSO clock path needs: {clock}")
    if name == "watch":
        wide = sorted(allowed & WATCH_FORBIDDEN)
        if wide:
            errors.append(f"watch must not allow owner, mode, link, attribute or size changes: {wide}")
        lacking = sorted(WATCH_REQUIRED - allowed)
        if lacking:
            errors.append(f"watch profile lacks what the writer needs: {lacking}")
    if "clone3" in allowed:
        errors.append("clone3 is allowed (its flags are not visible to seccomp, return ENOSYS)")
    if not allowed:
        errors.append("the allowed set is empty")
    elif len(allowed) > MAX_ALLOWED:
        errors.append(f"{len(allowed)} syscalls allowed, more than {MAX_ALLOWED}: this is not a tight allowlist")
    return errors


def main(argv: list[str]) -> int:
    paths = [pathlib.Path(p) for p in argv] or [ROOT / p for p in DEFAULT_PROFILES]
    failed = False
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"{path}: cannot read as JSON: {e}", file=sys.stderr)
            failed = True
            continue
        errors = check_profile(data, path.stem)
        for err in errors:
            print(f"{path}: {err}", file=sys.stderr)
        if errors:
            failed = True
        else:
            n = len({n for e in data["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" for n in e["names"]})
            print(f"seccomp: {path.name} ok ({n} syscalls allowed)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
