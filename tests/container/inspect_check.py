#!/usr/bin/env python3
"""Runtime settings of one container, from `docker inspect` JSON on stdin.

Usage: docker inspect <container> | inspect_check.py --service mcp|net|arti --profile FILE

Checks what the daemon actually holds (not what the compose file says):
  - the seccomp profile in the container is the text of FILE
  - no-new-privileges, ReadonlyRootfs, CapDrop ALL, no CapAdd, not privileged
  - the core dump limit is 0
  - no published port
  - no swap on top of the memory cap, an open-file cap, and a size cap on the container log
  - mcp only (controls NET-01 and DAT-01): the network mode is `none` (no
    interface but loopback), every mount is read-only, and the only tmpfs is /tmp
  - net only: the only writable mount is the socket volume at /run/net, and the
    only tmpfs is /tmp. Its health check reports `healthy` (Arti answers through it).
Prints `ok   ...` or `FAIL ...` per check. Exit 0 only when all pass.
"""
import argparse
import json
import sys


def check(info: dict, service: str, profile: dict) -> list[tuple[bool, str]]:
    hc = info.get("HostConfig") or {}
    out: list[tuple[bool, str]] = []

    opts = hc.get("SecurityOpt") or []
    seccomp = [o for o in opts if o.startswith("seccomp=")]
    applied = None
    if len(seccomp) == 1:
        try:
            applied = json.loads(seccomp[0][len("seccomp="):])
        except ValueError:
            applied = None
    out.append((applied == profile, f"{service}: the container holds the custom seccomp profile"
                                    f" (found {[o[:30] for o in seccomp] or 'none'})"))
    out.append(("no-new-privileges:true" in opts or "no-new-privileges" in opts,
                f"{service}: no-new-privileges is set"))
    out.append((hc.get("ReadonlyRootfs") is True, f"{service}: the root file system is read-only"))
    out.append(("ALL" in (hc.get("CapDrop") or []) and not hc.get("CapAdd"),
                f"{service}: all capabilities dropped, none added"))
    out.append((not hc.get("Privileged"), f"{service}: not privileged"))
    cores = [u for u in (hc.get("Ulimits") or []) if u.get("Name") == "core"]
    out.append((len(cores) == 1 and cores[0].get("Soft") == 0 and cores[0].get("Hard") == 0,
                f"{service}: core dumps are off (ulimit core 0:0, found {cores or 'none'})"))
    ports = hc.get("PortBindings") or {}
    out.append((not ports, f"{service}: no published port"))
    mem, swap = hc.get("Memory") or 0, hc.get("MemorySwap")
    out.append((mem > 0 and swap == mem, f"{service}: no swap (Memory {mem}, MemorySwap {swap})"))
    nofile = [u for u in (hc.get("Ulimits") or []) if u.get("Name") == "nofile"]
    out.append((len(nofile) == 1 and 0 < nofile[0].get("Hard", 0) <= 65536,
                f"{service}: open files are capped (found {nofile or 'none'})"))
    log = hc.get("LogConfig") or {}
    lc = log.get("Config") or {}
    if service == "mcp":
        out.append((log.get("Type") == "none", f"mcp: keeps no container log (found {log.get('Type')})"))
    else:
        out.append((log.get("Type") in ("json-file", "local") and bool(lc.get("max-size")) and bool(lc.get("max-file")),
                    f"{service}: the container log has a size cap (found {log.get('Type')} {lc})"))

    if service in ("mcp", "net"):
        mounts = info.get("Mounts") or []
        rw = [m.get("Destination") for m in mounts if m.get("RW")]
        if service == "mcp":
            mode = hc.get("NetworkMode")
            out.append((mode == "none", f"mcp: the network mode is none (found {mode!r})"))
            out.append((not rw, f"mcp: every mount is read-only (writable: {rw or 'none'})"))
        else:
            out.append((rw == ["/run/net"],
                        f"net: the only writable mount is /run/net (writable: {rw or 'none'})"))
        tmpfs = sorted((hc.get("Tmpfs") or {}).keys())
        out.append((tmpfs == ["/tmp"], f"{service}: the only tmpfs is /tmp (found {tmpfs})"))
    if service == "net":
        health = ((info.get("State") or {}).get("Health") or {}).get("Status")
        out.append((health == "healthy", f"net: the health check says healthy (found {health!r})"))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--service", required=True, choices=["mcp", "net", "arti"])
    ap.add_argument("--profile", required=True)
    args = ap.parse_args()
    try:
        info = json.load(sys.stdin)[0]
        with open(args.profile, encoding="utf-8") as f:
            profile = json.load(f)
    except (ValueError, IndexError, OSError) as e:
        print(f"FAIL cannot read the inspect output or the profile: {e}")
        return 1
    failed = False
    for good, msg in check(info, args.service, profile):
        print(("ok   " if good else "FAIL ") + msg)
        failed = failed or not good
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
