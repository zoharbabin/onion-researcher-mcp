#!/usr/bin/env python3
"""Gate on docker/arti/Cargo.lock, the lock the arti image is built with. Read-only, no network.

The lock must be the lock published inside the Arti crate, except for the lines that
docker/arti/lock-changes.txt names. The check undoes those changes and compares the SHA-256 of
the result with the one of the published lock. It also fails when ARTI_VERSION in the
Dockerfile is not the version the lock and the change list were made for.

Run: python3 -I scripts/check-arti-lock.py [--root <repo folder>]
"""
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def problems(dockerfile: str, lock: str, changes: str) -> list[str]:
    version, published, rows = None, None, []
    for line in changes.splitlines():
        words = line.split("#", 1)[0].split()
        if not words:
            continue
        if words[0] == "arti" and len(words) == 2:
            version = words[1]
        elif words[0] == "published-lock-sha256" and len(words) == 2:
            published = words[1]
        elif len(words) == 5:
            rows.append(words)
        else:
            return [f"lock-changes.txt: cannot read the line: {line}"]
    if not version or not published:
        return ["lock-changes.txt: needs an `arti` line and a `published-lock-sha256` line"]
    found = re.findall(r"^ARG ARTI_VERSION=(\S+)$", dockerfile, re.M)
    if found != [version]:
        return [f"ARTI_VERSION is {found}, the lock was made for {version}: write a new lock and change list"]
    if f'[[package]]\nname = "arti"\nversion = "{version}"\n' not in lock:
        return [f"Cargo.lock is not the lock of arti {version}"]
    out = []
    for name, old, old_sum, new, new_sum in rows:
        if old == new or old.split(".")[:2] != new.split(".")[:2]:
            out.append(f"{name}: {old} to {new} is not a patch update")
        entry = 'name = "{}"\nversion = "{}"\nsource = "{}"\nchecksum = "{}"\n'
        was = entry.format(name, new, SOURCE, new_sum)
        if lock.count(was) != 1:
            out.append(f"{name} {new}: the lock has no entry with this version and checksum")
            continue
        lock = lock.replace(was, entry.format(name, old, SOURCE, old_sum))
        # A dependency line names the version only when two versions of a crate are in the lock.
        lock = lock.replace(f'"{name} {new}"', f'"{name} {old}"')
    if not out and hashlib.sha256(lock.encode()).hexdigest() != published:
        out.append("Cargo.lock differs from the published lock by more than lock-changes.txt names")
    return out


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]) if argv[:1] == ["--root"] and len(argv) == 2 else ROOT
    arti = root / "docker/arti"
    found = problems(
        (arti / "Dockerfile").read_text(encoding="utf-8"),
        (arti / "Cargo.lock").read_text(encoding="utf-8"),
        (arti / "lock-changes.txt").read_text(encoding="utf-8"),
    )
    for p in found:
        print(f"arti-lock: {p}", file=sys.stderr)
    if not found:
        print("arti-lock: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
