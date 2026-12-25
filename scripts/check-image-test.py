#!/usr/bin/env python3
"""Known-false cases for scripts/check-image.py. No Docker needed.

Builds small tar files in memory and runs the scanner on them: the good ones
must pass and each bad one must fail with the expected message.
Run: python3 -I scripts/check-image-test.py
"""
import importlib.util
import io
import json
import pathlib
import sys
import tarfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_image", ROOT / "scripts/check-image.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ALLOW = ["usr/share/data/*", "etc/note.txt"]
PIES = ["usr/local/bin/arti"]
EXECS = ["usr/local/bin/arti", "onion-researcher-mcp", "usr/lib/*-linux-gnu/lib*.so*", "etc/update-motd.d/10-uname"]


def make_tar(entries) -> tarfile.TarFile:
    """entries: (name, kind, data_or_target, mode)"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, kind, payload, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            elif kind in ("fifo", "chr", "blk"):
                info.type = {"fifo": tarfile.FIFOTYPE, "chr": tarfile.CHRTYPE, "blk": tarfile.BLKTYPE}[kind]
                t.addfile(info)
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                t.addfile(info)
            else:
                data = payload if isinstance(payload, bytes) else payload.encode()
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r|")


def elf(e_type: int, interp: bool = False, bits: int = 2) -> bytes:
    """A minimal ELF64 little-endian header with two program headers (LOAD, and INTERP if asked)."""
    ph = [(1,), (3,) if interp else (6,)]  # LOAD and INTERP, or LOAD and PHDR
    head = bytearray(64)
    head[0:4] = b"\x7fELF"
    head[4], head[5], head[6] = bits, 1, 1
    head[16:18] = e_type.to_bytes(2, "little")
    head[32:40] = (64).to_bytes(8, "little")
    head[54:56] = (56).to_bytes(2, "little")
    head[56:58] = len(ph).to_bytes(2, "little")
    body = b"".join(p[0].to_bytes(4, "little") + bytes(52) for p in ph)
    return bytes(head) + body + b"\x00" * 64


GOOD_BASE = [
    ("onion-researcher-mcp", "file", b"\x7fELF....", 0o755),
    ("usr/lib/aarch64-linux-gnu/libc.so.6", "file", b"\x7fELF....", 0o644),
    ("etc/update-motd.d/10-uname", "file", "#!/bin/sh\nuname -snrvm\n", 0o755),
    (".dockerenv", "file", b"", 0o755),
    ("etc/hosts", "file", b"", 0o755),
    ("dev/console", "file", b"", 0o755),
    ("etc/mtab", "sym", "/proc/mounts", 0o777),
    ("proc", "dir", None, 0o755),
    ("usr/local/bin/arti", "file", elf(3), 0o755),
    ("tmp", "dir", None, 0o1777),  # a sticky folder that others can write is fine
]
# (name, extra entries, text the problem list must contain)
BAD = [
    ("shell", [("bin/sh", "file", b"\x7fELF", 0o755)], "forbidden program (sh)"),
    ("bash", [("usr/bin/bash", "file", b"\x7fELF", 0o755)], "forbidden program (bash)"),
    ("busybox", [("bin/busybox", "file", b"\x7fELF", 0o755)], "forbidden program (busybox)"),
    ("dash", [("usr/lib/x86_64-linux-gnu/dash", "file", b"\x7fELF", 0o755)], "forbidden program (dash)"),
    ("apt", [("usr/bin/apt-get", "file", b"\x7fELF", 0o755)], "forbidden program (apt-get)"),
    ("dpkg", [("usr/bin/dpkg", "file", b"\x7fELF", 0o755)], "forbidden program (dpkg)"),
    ("apk", [("sbin/apk", "file", b"\x7fELF", 0o755)], "forbidden program (apk)"),
    ("yum", [("usr/bin/yum", "file", b"\x7fELF", 0o755)], "forbidden program (yum)"),
    ("pip", [("usr/bin/pip3", "file", b"\x7fELF", 0o755)], "forbidden program (pip3)"),
    ("python", [("usr/bin/python3.11", "file", b"\x7fELF", 0o755)], "forbidden program (python3.11)"),
    ("curl", [("usr/bin/curl", "file", b"\x7fELF", 0o755)], "forbidden program (curl)"),
    ("wget", [("usr/bin/wget", "file", b"\x7fELF", 0o755)], "forbidden program (wget)"),
    ("symlink to a shell", [("usr/lib/aarch64-linux-gnu/libx.so", "sym", "/bin/busybox", 0o777)],
     "link to a forbidden program"),
    ("symlink named sh", [("bin/sh", "sym", "dash", 0o777)], "forbidden program (sh)"),
    ("setuid", [("usr/lib/aarch64-linux-gnu/libsu.so", "file", b"\x7fELF", 0o4755)], "setuid or setgid"),
    ("setgid", [("usr/lib/aarch64-linux-gnu/libwall.so", "file", b"\x7fELF", 0o2755)], "setuid or setgid"),
    ("shell script", [("usr/lib/aarch64-linux-gnu/librun.so", "file", "#!/bin/bash\nid\n", 0o755)],
     "shell shebang"),
    ("env shell script", [("usr/lib/aarch64-linux-gnu/librun2.so", "file", "#!/usr/bin/env sh\nid\n", 0o755)],
     "shell shebang"),
    ("stray file", [("notes.txt", "file", b"x", 0o644)], "notes.txt: not on the allowlist"),
    ("renamed binary", [("opt/tool", "file", b"\x7fELF", 0o755)], "opt/tool: not on the allowlist"),
    ("stub path used for a real file", [("dev/sh", "file", b"\x7fELF", 0o755)], "forbidden program (sh)"),
    ("shell script on the exception path elsewhere", [("etc/update-motd.d/20-other", "file", "#!/bin/sh\nid\n", 0o755)],
     "shell shebang"),
    # Added after the audit: shell-like names, special files, programs off the exec list.
    ("rbash", [("usr/bin/rbash", "file", b"\x7fELF", 0o755)], "forbidden program (rbash)"),
    ("bash-static", [("usr/bin/bash-static", "file", b"\x7fELF", 0o755)], "forbidden program (bash-static)"),
    ("mksh", [("usr/bin/mksh", "file", b"\x7fELF", 0o755)], "forbidden program (mksh)"),
    ("awk", [("usr/bin/awk", "file", b"\x7fELF", 0o755)], "forbidden program (awk)"),
    ("gawk", [("usr/bin/gawk", "file", b"\x7fELF", 0o755)], "forbidden program (gawk)"),
    ("perl with a version", [("usr/bin/perl5.36.0", "file", b"\x7fELF", 0o755)], "forbidden program (perl5.36.0)"),
    ("busybox-static", [("bin/busybox-static", "file", b"\x7fELF", 0o755)], "forbidden program (busybox-static)"),
    ("link to rbash", [("usr/share/data/r", "sym", "/bin/rbash", 0o777)], "link to a forbidden program"),
    ("fifo", [("usr/share/data/pipe", "fifo", None, 0o644)], "special file"),
    ("character device", [("usr/share/data/null", "chr", None, 0o666)], "special file"),
    ("block device", [("usr/share/data/disk", "blk", None, 0o660)], "special file"),
    ("device on a stub path", [("etc/hosts", "chr", None, 0o666)], "special file"),
    ("ELF in a data path", [("usr/share/data/tool", "file", b"\x7fELF....", 0o644)], "usr/share/data/tool: program or script"),
    ("ELF with no execute bit elsewhere", [("etc/note.txt", "file", b"\x7fELF....", 0o644)], "etc/note.txt: program or script"),
    ("execute bit on a data file", [("usr/share/data/run", "file", b"just text", 0o755)], "usr/share/data/run: program or script"),
    ("python script", [("usr/share/data/p", "file", "#!/usr/bin/python3\nprint(1)\n", 0o644)], "usr/share/data/p: program or script"),
    ("ELF on a stub path", [("dev/console", "file", b"\x7fELF....", 0o755)], "dev/console: program or script"),
    ("star does not cross a slash", [("usr/lib/x86_64-linux-gnu/deep/libz.so", "file", b"\x7fELF....", 0o755)],
     "libz.so: program or script"),
    ("directory other users cannot search", [("usr/share/data", "dir", None, 0o444), ("usr/share/data/ok", "file", b"just text", 0o644)],
     "usr/share/data: directory not readable and searchable"),
    ("file other users cannot read", [("usr/share/data/secret", "file", b"just text", 0o600)],
     "usr/share/data/secret: file not readable"),
    ("config file writable by the group (umask 0002)", [("etc/note.txt", "file", b"x", 0o664)],
     "etc/note.txt: writable by group or others (mode 664)"),
    ("data file writable by others", [("usr/share/data/w", "file", b"x", 0o646)],
     "usr/share/data/w: writable by group or others (mode 646)"),
    # The static-pie rule (PIES). A good static-pie arti is in GOOD_BASE below.
    ("arti is a non-PIE executable (ET_EXEC)", [("usr/local/bin/arti", "file", elf(2), 0o755)],
     "usr/local/bin/arti: must be a static-pie executable, but it has ELF type 2"),
    ("arti has a program interpreter", [("usr/local/bin/arti", "file", elf(3, interp=True), 0o755)],
     "usr/local/bin/arti: must be a static-pie executable, but it has a program interpreter"),
    ("arti is a shared object type but 32-bit", [("usr/local/bin/arti", "file", elf(3, bits=1), 0o755)],
     "usr/local/bin/arti: must be a static-pie executable, but it is not a 64-bit"),
    ("arti is a script", [("usr/local/bin/arti", "file", b"#!/bin/true\n", 0o755)],
     "usr/local/bin/arti: must be a static-pie executable, but it is not an ELF file"),
    ("arti is empty", [("usr/local/bin/arti", "file", b"", 0o755)],
     "usr/local/bin/arti: must be a static-pie executable"),
    ("folder writable by the group", [("usr/share/data/d", "dir", None, 0o775)],
     "usr/share/data/d: folder writable by group or others and no sticky bit (mode 775)"),
    ("folder writable by others", [("usr/share/data/e", "dir", None, 0o757)],
     "usr/share/data/e: folder writable by group or others and no sticky bit (mode 757)"),
    ("name outside lib prefix", [("usr/lib/aarch64-linux-gnu/evil.so", "file", b"\x7fELF....", 0o755)],
     "evil.so: program or script"),
]


def allowlist_cases() -> list[str]:
    """Parsing of the allowlist file: `static-pie` lines must also allow programs, and must not
    be read as plain data lines. Returns the failures."""
    import tempfile
    out = []
    text = (
        "# a comment\n"
        "static-pie usr/local/bin/arti   # trailing comment\n"
        "exec  lib/*.so\n"
        "etc/arti/arti.toml\n"
        "static-pie /abs/bin/x\n"
        "\n"
        "# static-pie ignored/in/comment\n"
        "required licenses/a.txt\n"
        "crate-list usr/local/bin/arti\n"
    )
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "allow.txt"
        f.write_text(text, encoding="utf-8")
        plain, execs, pies, required, lists = mod.load_allowlist(f)
    want = {
        "plain": (plain, ["etc/arti/arti.toml", "licenses/a.txt"]),
        "required": (required, ["licenses/a.txt"]),
        "lists": (lists, ["usr/local/bin/arti"]),
        "execs": (execs, ["usr/local/bin/arti", "lib/*.so", "abs/bin/x"]),
        "pies": (pies, ["usr/local/bin/arti", "abs/bin/x"]),
    }
    for name, (got, exp) in want.items():
        if got != exp:
            out.append(f"load_allowlist {name}: got {got}, want {exp}")
    # Known-false: a static-pie line that is ignored, or not allowed to be a program, must show up.
    # With the line ignored, the scan must reject the binary as not on the allowlist.
    probs = mod.scan(make_tar([("usr/local/bin/arti", "file", elf(3), 0o755)]), plain, [], [])
    if not any("program or script" in p for p in probs):
        out.append("a static-pie binary with no exec or static-pie line was accepted")
    # With the line parsed, a good binary passes and an EXEC one fails.
    if mod.scan(make_tar([("usr/local/bin/arti", "file", elf(3), 0o755)]), plain, execs, pies):
        out.append("a good static-pie binary was rejected by the parsed allowlist")
    if not mod.scan(make_tar([("usr/local/bin/arti", "file", elf(2), 0o755)]), plain, execs, pies):
        out.append("an EXEC binary passed the parsed allowlist")
    return out


def elf_with(section: str, payload: bytes) -> bytes:
    """An ELF64 header, a string table and one named section, with their three section headers."""
    names = b"\0.shstrtab\0" + section.encode() + b"\0"
    head = bytearray(64)
    head[0:6] = b"\x7fELF\x02\x01"
    data_at = 64 + len(names)
    shoff = data_at + len(payload)

    def header(name: int, offset: int, size: int) -> bytes:
        h = bytearray(64)
        h[0:4] = name.to_bytes(4, "little")
        h[24:32] = offset.to_bytes(8, "little")
        h[32:40] = size.to_bytes(8, "little")
        return bytes(h)

    head[40:48] = shoff.to_bytes(8, "little")
    head[58:60] = (64).to_bytes(2, "little")
    head[60:62] = (3).to_bytes(2, "little")
    head[62:64] = (1).to_bytes(2, "little")
    table = header(0, 0, 0) + header(1, 64, len(names)) + header(11, data_at, len(payload))
    return bytes(head) + names + payload + table


def required_and_crate_list_cases() -> list[str]:
    """`required` and `crate-list` lines. The crate list sits past the first 4096 bytes, as in a
    real binary. Returns the failures."""
    def dep_list(packages) -> bytes:
        return zlib.compress(json.dumps({"packages": packages}).encode())

    pad = [{"name": f"c{i}{'x' * (i % 50)}", "version": str(i), "source": "crates.io"} for i in range(900)]
    good = elf_with(".dep-v0", dep_list(pad))
    cases = [
        ("a binary without the section", elf_with(".text", b"code"), "has no .dep-v0 section"),
        ("a list with no crate from crates.io", elf_with(".dep-v0", dep_list([{"name": "a", "source": "local"}])), "lists no crate from crates.io"),
        ("a section that is not zlib", elf_with(".dep-v0", b"not zlib"), "cannot be read"),
        ("a truncated binary", good[: len(good) // 2], "has no .dep-v0 section"),
        ("a script", b"plain text", "is not an ELF file"),
    ]
    out = []
    if len(good) <= 4096:
        out.append("the crate list test binary must be larger than the first read")

    def run(prog, extra=()):
        entries = [("tool", "file", prog, 0o755), ("licenses/a.txt", "file", "text", 0o644), *extra]
        return mod.scan(make_tar(entries), ["licenses/a.txt"], ["tool"], [], ["licenses/a.txt"], ["tool"])

    if run(good):
        out.append(f"a good crate list and licence file were rejected: {run(good)}")
    for name, prog, want in cases:
        probs = run(prog)
        if not any(want in p for p in probs):
            out.append(f"{name}: wanted '{want}', got {probs}")
    for name, entries in (("no licence file", [("tool", "file", good, 0o755)]),
                          ("a licence file that is a link", [("tool", "file", good, 0o755), ("licenses/a.txt", "sym", "x", 0o777)])):
        probs = mod.scan(make_tar(entries), ["licenses/a.txt"], ["tool"], [], ["licenses/a.txt"], ["tool"])
        if not any("licenses/a.txt: required file is missing" in p for p in probs):
            out.append(f"{name} was accepted: {probs}")
    probs = mod.scan(make_tar([("licenses/a.txt", "file", "text", 0o644)]), ["licenses/a.txt"], [], [], [], ["tool"])
    if not any("tool: required file is missing" in p for p in probs):
        out.append(f"an image without the program of a crate-list line was accepted: {probs}")
    return out


def main() -> int:
    failed = False
    for msg in allowlist_cases() + required_and_crate_list_cases():
        print(f"FAIL: {msg}")
        failed = True
    probs = mod.scan(make_tar(GOOD_BASE), ALLOW, EXECS, PIES)
    if probs:
        print(f"FAIL: good tar rejected: {probs}")
        failed = True
    for name, extra, want in BAD:
        probs = mod.scan(make_tar(GOOD_BASE + extra), ALLOW, EXECS, PIES)
        if not probs:
            print(f"FAIL: accepted: {name}")
            failed = True
        elif want is not None and not any(want in p for p in probs):
            print(f"FAIL: {name}: wanted '{want}', got {probs}")
            failed = True
    # The allowlist must not be a way around the name checks.
    probs = mod.scan(make_tar(GOOD_BASE + [("bin/sh", "file", b"\x7fELF", 0o755)]), ALLOW + ["bin/sh", "*"], EXECS + ["bin/sh", "*"])
    if not any("forbidden program" in p for p in probs):
        print("FAIL: an allowlist line let a shell through")
        failed = True
    probs = mod.scan(make_tar(GOOD_BASE + [("x", "file", b"\x7fELF", 0o4755)]), ALLOW + ["*"], EXECS + ["*"])
    if not any("setuid" in p for p in probs):
        print("FAIL: an allowlist line let a setuid file through")
        failed = True
    if not failed:
        print(f"check-image: ok ({len(BAD)} known-false cases rejected)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
