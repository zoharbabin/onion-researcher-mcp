#!/usr/bin/env python3
"""Image file scan (plan section 18, control CTR-03). Needs Docker. Read-only.

Usage: python3 -I scripts/check-image.py <image> <allowlist-file>

Exports the file system of a container made from <image> (`docker create`, never
started) and lists it. The image fails when it holds:
  - a shell, interpreter, package manager, or download tool (by file name,
    at any path, for files and for symlinks), or a symlink that points at one
  - a script whose `#!` line names a shell (SHEBANG_OK lists the exceptions)
  - a file with the setuid or setgid bit
  - a file that group or others can write (a COPY keeps the mode of the build context, and a
    umask of 0002 makes it 0664, which Arti refuses for its config file), or a folder that they
    can write and that has no sticky bit
  - a file named on a `static-pie` line of the allowlist that is not a position-independent
    executable with no program interpreter (ELF type DYN, no PT_INTERP). A non-PIE executable
    (type EXEC) gets no address randomization for its own code and data.
  - a device, fifo or other special file
  - an ELF file, a file with an execute bit, or a `#!` script that no `exec`
    line of the allowlist matches
  - a file or symlink that no line of the allowlist matches
  - no plain file for a `required` line
  - no crate list in a file named on a `crate-list` line: the ELF section `.dep-v0` that
    cargo-auditable writes, which the SBOM scanner reads

Allowlist lines are paths without a leading slash. `*` matches any text inside
one path segment, never a `/`. `#` starts a comment. A line that starts with
`exec ` allows the files it matches to be programs or libraries too. A line that starts with
`static-pie ` also allows programs, and the files it matches must be static-pie ELF files (see
above). A line that starts with `required ` allows a plain data file and fails the image without
it. A `crate-list ` line allows nothing: it only asks for the crate list in that program. Other
lines allow plain data files only. Directories are not checked. The few entries Docker
itself adds at container create (RUNTIME_STUBS) are skipped for the allowlist
only, never for the other checks. Empty files cannot run, so they skip the
execute bit check.
"""
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import zlib

# Shells, interpreters, package managers, download tools, remote access.
FORBIDDEN_NAMES = {
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "toybox",
    "rbash", "bash-static", "busybox-static", "sash", "yash", "posh", "mksh", "pdksh", "oksh",
    "rc", "es", "elvish", "xonsh", "awk", "gawk", "mawk", "nawk", "expect", "tclsh", "wish",
    "socat", "nmap", "sshd", "dropbear", "gdb", "strace",
    "apt", "apt-get", "apt-cache", "apt-key", "dpkg", "dpkg-deb", "apk", "yum", "dnf", "microdnf",
    "rpm", "zypper", "pip", "pip3", "pipx", "npm", "npx", "gem", "cargo",
    "curl", "wget", "nc", "ncat", "netcat", "telnet", "ssh", "scp", "ftp", "tftp",
    "perl", "ruby", "lua", "node", "php", "python", "python2", "python3",
}
SHELL_NAMES = {
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
    "rbash", "bash-static", "busybox-static", "sash", "yash", "posh", "mksh", "pdksh", "oksh",
}
# Scripts whose `#!` names a shell but that nothing can run (the image has no shell).
SHEBANG_OK = {"etc/update-motd.d/10-uname"}
# Created by Docker when it makes the container, not part of the image.
RUNTIME_STUBS = {
    ".dockerenv", "dev/console", "dev/pts", "dev/shm", "etc/hostname", "etc/hosts",
    "etc/mtab", "etc/resolv.conf", "proc", "sys",
}


def basename(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


def is_forbidden_name(name: str) -> bool:
    # python3.11 and similar count as python3.
    stem = name.rstrip("0123456789.")
    return name in FORBIDDEN_NAMES or stem in FORBIDDEN_NAMES


def glob_match(pattern: str, path: str) -> bool:
    # `*` stays inside one path segment. Everything else matches itself.
    rx = "".join("[^/]*" if c == "*" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, path) is not None


def load_allowlist(path: pathlib.Path) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """Returns (patterns for plain files, patterns for programs and libraries, patterns for
    static-pie programs, required files, programs that must hold a crate list). A static-pie
    pattern is also a program pattern, and a required file is also a plain file."""
    plain, execs, pies, required, lists = [], [], [], [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("exec "):
            execs.append(line[5:].strip().lstrip("/"))
        elif line.startswith("static-pie "):
            pies.append(line[11:].strip().lstrip("/"))
            execs.append(line[11:].strip().lstrip("/"))
        elif line.startswith("required "):
            required.append(line[9:].strip().lstrip("/"))
            plain.append(line[9:].strip().lstrip("/"))
        elif line.startswith("crate-list "):
            lists.append(line[11:].strip().lstrip("/"))
        elif line:
            plain.append(line.lstrip("/"))
    return plain, execs, pies, required, lists


def crate_list_problem(data: bytes) -> str | None:
    """None if `data` (a whole 64-bit little-endian ELF file) has a `.dep-v0` section that holds
    a list of crates. Otherwise the reason."""
    try:
        if not data.startswith(b"\x7fELF"):
            return "is not an ELF file"
        shoff = int.from_bytes(data[40:48], "little")
        size = int.from_bytes(data[58:60], "little")
        count = int.from_bytes(data[60:62], "little")
        names = int.from_bytes(data[62:64], "little")

        def field(section: int, at: int, width: int) -> int:
            start = shoff + section * size + at
            return int.from_bytes(data[start:start + width], "little")

        strings = field(names, 24, 8)
        for i in range(count):
            start = strings + field(i, 0, 4)
            if data[start:data.index(b"\0", start)] != b".dep-v0":
                continue
            offset, length = field(i, 24, 8), field(i, 32, 8)
            packages = json.loads(zlib.decompress(data[offset:offset + length]))["packages"]
            if not any(p.get("source") == "crates.io" for p in packages):
                return "has a .dep-v0 section that lists no crate from crates.io"
            return None
    except (ValueError, KeyError, TypeError, AttributeError, zlib.error):
        return "has a crate list that cannot be read"
    return "has no .dep-v0 section: build it with `cargo auditable`, or the SBOM lists no crate"


PT_INTERP = 3
ET_DYN = 3


def pie_problem(head: bytes) -> str | None:
    """None if `head` (the start of a file) is a 64-bit little-endian ELF of type DYN with no
    PT_INTERP. Otherwise the reason."""
    if len(head) < 64 or not head.startswith(b"\x7fELF"):
        return "is not an ELF file"
    if head[4] != 2 or head[5] != 1:
        return "is not a 64-bit little-endian ELF file"
    e_type = int.from_bytes(head[16:18], "little")
    if e_type != ET_DYN:
        return f"has ELF type {e_type}, not DYN (3): not position independent, no address randomization for its own code"
    phoff = int.from_bytes(head[32:40], "little")
    phentsize = int.from_bytes(head[54:56], "little")
    phnum = int.from_bytes(head[56:58], "little")
    if phentsize < 4 or phoff + phentsize * phnum > len(head):
        return "has program headers that cannot be read"
    for i in range(phnum):
        off = phoff + i * phentsize
        if int.from_bytes(head[off:off + 4], "little") == PT_INTERP:
            return "has a program interpreter (PT_INTERP): it needs a loader the image does not have"
    return None


def scan(tar: tarfile.TarFile, allow: list[str], execs: list[str] | None = None,
         pies: list[str] | None = None, required: list[str] | None = None,
         lists: list[str] | None = None) -> list[str]:
    execs = execs or []
    pies = pies or []
    lists = lists or []
    present: set[str] = set()
    problems: list[str] = []
    dir_modes: dict[str, int] = {}
    reachable: list[tuple[str, int]] = []  # files the image is meant to hold, with their modes
    for m in tar:
        path = m.name.removeprefix("./").lstrip("/").rstrip("/")
        if m.isdir():
            dir_modes[path] = m.mode & 0o7777
            if path and m.mode & 0o022 and not m.mode & 0o1000:
                problems.append(f"{path}: folder writable by group or others and no sticky bit (mode {m.mode & 0o7777:o})")
        if not path or m.isdir():
            continue
        if not (m.isreg() or m.issym() or m.islnk()):
            problems.append(f"{path}: special file (type {m.type!r}), only plain files and links are allowed")
        if is_forbidden_name(basename(path)):
            problems.append(f"{path}: forbidden program ({basename(path)})")
        if m.issym() or m.islnk():
            target = m.linkname
            if is_forbidden_name(basename(target)):
                problems.append(f"{path}: link to a forbidden program ({target})")
        if m.isreg() and m.mode & 0o6000:
            problems.append(f"{path}: setuid or setgid bit (mode {m.mode & 0o7777:o})")
        if m.isreg() and m.mode & 0o022:
            problems.append(f"{path}: writable by group or others (mode {m.mode & 0o7777:o})")
        is_program = bool(m.isreg() and m.size > 0 and m.mode & 0o111)
        # The tar is a stream: a member can be read once.
        body = tar.extractfile(m) if m.isreg() and m.size >= 2 else None
        top = body.read(4096) if body else b""
        if m.isreg():
            present.add(path)
        if m.isreg() and path in lists:
            why = crate_list_problem(top + (body.read() if body else b""))
            if why:
                problems.append(f"{path}: {why}")
        if m.isreg() and any(glob_match(pat, path) for pat in pies):
            why = pie_problem(top)
            if why:
                problems.append(f"{path}: must be a static-pie executable, but it {why}")
        if m.isreg() and m.size >= 2:
            head = top[:128]
            if head.startswith(b"\x7fELF") or head.startswith(b"#!"):
                is_program = True
            if head.startswith(b"#!") and path not in SHEBANG_OK:
                words = head.split(b"\n", 1)[0][2:].decode("utf-8", "replace").split()
                if any(basename(w) in SHELL_NAMES for w in words):
                    problems.append(f"{path}: script with a shell shebang ({' '.join(words)})")
        if path in RUNTIME_STUBS and not is_program:
            continue
        on_exec_list = any(glob_match(pat, path) for pat in execs)
        if is_program and not on_exec_list:
            problems.append(f"{path}: program or script (ELF, execute bit or #!) not on an exec line")
        if not on_exec_list and not any(glob_match(pat, path) for pat in allow):
            problems.append(f"{path}: not on the allowlist")
        elif m.isreg():
            reachable.append((path, m.mode & 0o7777))
    for path in required or []:
        if path not in present:
            problems.append(f"{path}: required file is missing")
    for path in lists:
        if path not in present:
            problems.append(f"{path}: required file is missing")
    # The image runs as a user that owns nothing, so only the "other" bits count. A file it
    # cannot read, or a directory on the way to it that it cannot search, breaks the server
    # without any sign in the build. Directories the image does not need are not judged.
    for path, mode in reachable:
        if not mode & 0o004:
            problems.append(f"{path}: file not readable by other users (mode {mode:o})")
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            d = "/".join(parts[:i])
            if d in dir_modes and dir_modes[d] & 0o005 != 0o005:
                problems.append(f"{d}: directory not readable and searchable by other users (mode {dir_modes[d]:o}), it holds {path}")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    image, allow_file = argv
    allow, execs, pies, required, lists = load_allowlist(pathlib.Path(allow_file))
    if not allow and not execs:
        print(f"{allow_file}: empty allowlist", file=sys.stderr)
        return 2
    created = subprocess.run(["docker", "create", image], capture_output=True, text=True)
    if created.returncode != 0:
        print(f"docker create {image}: {created.stderr.strip()}", file=sys.stderr)
        return 2
    cid = created.stdout.strip()
    try:
        proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            problems = scan(tar, allow, execs, pies, required, lists)
        if proc.wait() != 0:
            print(f"docker export {image} failed", file=sys.stderr)
            return 2
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    if problems:
        print(f"image scan FAILED for {image}: {len(problems)} problem(s)", file=sys.stderr)
        # Rule breaks first, and at most 3 lines per kind of problem: a long list of
        # unlisted files must not hide the others.
        problems.sort(key=lambda p: p.endswith("not on the allowlist"))
        shown: dict[str, int] = {}
        hidden = 0
        for p in problems:
            kind = p.split(": ", 1)[-1]
            shown[kind] = shown.get(kind, 0) + 1
            if shown[kind] <= 3:
                print(f"  {p}", file=sys.stderr)
            else:
                hidden += 1
        if hidden:
            print(f"  ... and {hidden} more of the same kinds", file=sys.stderr)
        return 1
    print(f"image scan ok: {image}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
