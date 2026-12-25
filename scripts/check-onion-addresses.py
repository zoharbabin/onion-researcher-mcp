#!/usr/bin/env python3
"""Every v3 onion address in a tracked file must be a pin or a listed test or engine address.

A run of 56 base32 letters whose checksum and version byte are valid is a v3 address, with or
without ".onion" and in any case. It passes when it is in tests/live/pinned_hosts.txt (owner
approved pins) or in tests/test_onions.txt:

  [test]    generated test addresses (scripts/gen-onion-address.py). Must not be on a denylist.
  [engine]  search engine adapters the plan names. May be on the abuse denylist (DECISIONS).

The denylists are any tracked file named denylist.txt, the local snapshot
denylist-snapshot/denylist.txt when it is there (it is gitignored, so CI has none), and each
--denylist FILE. A line is the MD5 hex of a host, as in the Ahmia list. The output names the file
and line, never the address.

Not caught: an address split across a line break, in UTF-16, inside base64 or other encodings,
with spaces between its letters, or in a file name. The output prints the path of a file, so a
tracked file named with an address would show it: do not name files that way. Symlinks are not
read. CI cannot tell a real address from a generated one: review of tests/test_onions.txt and
tests/live/pinned_hosts.txt is the control.

Usage: check-onion-addresses.py [--root DIR] [--denylist FILE]...
"""
import argparse
import base64
import hashlib
import os
import re
import subprocess
import sys

PINS = "tests/live/pinned_hosts.txt"
LISTED = "tests/test_onions.txt"
SNAPSHOT = "denylist-snapshot/denylist.txt"
RUN = re.compile(rb"(?<![A-Za-z2-7])[A-Za-z2-7]{56}(?![A-Za-z2-7])")
SECTIONS = ("test", "engine")


def is_v3(run: str) -> bool:
    try:
        raw = base64.b32decode(run.upper())
    except ValueError:
        return False
    if len(raw) != 35 or raw[34] != 3:
        return False
    check = hashlib.sha3_256(b".onion checksum" + raw[:32] + b"\x03").digest()[:2]
    return check == raw[32:34]


def addresses(data: bytes):
    """Yield (line number, lower case host without .onion) for each v3 address."""
    for m in RUN.finditer(data):
        run = m.group().decode().lower()
        if is_v3(run):
            yield data.count(b"\n", 0, m.start()) + 1, run


def md5s(host: str):
    return {hashlib.md5(h.encode()).hexdigest() for h in (host, host + ".onion")}


def read_denylist(path: str) -> set:
    with open(path, encoding="utf-8", errors="replace") as f:
        return {ln.strip().lower() for ln in f if ln.strip() and not ln.startswith("#")}


def read_listed(path: str, errors: list) -> dict:
    """Map host -> section of tests/test_onions.txt."""
    out, section = {}, None
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            ln = raw.split("#", 1)[0].strip()
            if not ln:
                continue
            if ln.startswith("["):
                section = ln.strip("[]")
                if section not in SECTIONS:
                    errors.append(f"{LISTED}:{n}: unknown section")
                continue
            host = ln[:-6] if ln.endswith(".onion") else ln
            if section is None:
                errors.append(f"{LISTED}:{n}: address before any section")
            elif host != host.lower() or not is_v3(host):
                errors.append(f"{LISTED}:{n}: not a lower case v3 address with a valid checksum")
            elif host in out:
                errors.append(f"{LISTED}:{n}: listed twice")
            else:
                out[host] = (section, n)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(os.path.dirname(__file__), ".."))
    ap.add_argument("--denylist", action="append", default=[])
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    files = subprocess.run(
        ["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True
    ).stdout.split(b"\0")
    files = [f.decode() for f in files if f]

    errors: list = []
    with open(os.path.join(root, PINS), "rb") as f:
        pins = {h for _, h in addresses(f.read())}
    listed = read_listed(os.path.join(root, LISTED), errors)

    deny_files = [os.path.join(root, f) for f in files if os.path.basename(f) == "denylist.txt"]
    if os.path.isfile(os.path.join(root, SNAPSHOT)):
        deny_files.append(os.path.join(root, SNAPSHOT))
    deny_files += a.denylist
    denied = set()
    for p in deny_files:
        denied |= read_denylist(p)

    for host, (section, n) in listed.items():
        if host in pins:
            errors.append(f"{LISTED}:{n}: is a pin, list it in {PINS} only")
        elif section == "test" and md5s(host) & denied:
            errors.append(f"{LISTED}:{n}: a test address is on a denylist")

    seen = 0
    for rel in files:
        if rel in (PINS, LISTED):
            continue
        path = os.path.join(root, rel)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        with open(path, "rb") as f:
            data = f.read()
        for n, host in addresses(data):
            seen += 1
            if host not in pins and host not in listed:
                errors.append(f"{rel}:{n}: an onion address that is not a pin and not in {LISTED}")

    for e in errors:
        print(f"onion-addresses: {e}")
    if errors:
        return 1
    print(f"onion-addresses: ok ({seen} uses, {len(pins)} pins, {len(listed)} listed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
