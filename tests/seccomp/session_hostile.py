#!/usr/bin/env python3
"""A wider MCP session for record.sh, against tests/seccomp/fake_origin.py.

Runs every tool, big and compressed bodies, redirects, refusals and bad
arguments, so the recorded syscalls cover the error and large-buffer paths.
It reuses the session driver of the container suite. It checks nothing: the
recording only needs the server to do the work.

Usage: session_hostile.py --stderr-file FILE -- <command that starts mcp>
"""
import importlib.util
import pathlib
import sys
import time

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("mcp_session", HERE.parent / "container/mcp_session.py")
ms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ms)

HOST = ms.CANARY
OTHER = "example.com"


def call(s, name, args, timeout=60):
    """Errors are part of the workload. A refused or malformed call is fine."""
    try:
        return s.call(name, args, timeout)
    except (KeyError, TypeError):
        return None


def main() -> int:
    args = sys.argv[1:]
    stderr_file = args[args.index("--stderr-file") + 1]
    cmd = args[args.index("--") + 1:]
    s = ms.Session(cmd, stderr_file)
    s.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                             "clientInfo": {"name": "seccomp-recorder", "version": "0"}})
    s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    s.request("tools/list", {})
    deadline = time.time() + 60
    while time.time() < deadline and (call(s, "onion_status", {}) or {}).get("tor", {}).get("state") != "ready":
        time.sleep(1)
    for path in ["/", "/big", "/gz", "/chunked", "/redir", "/loop", "/missing", "/bin",
                 "/bad-utf8", "/script", "/nothing", "/?q=1"]:
        call(s, "onion_fetch", {"url": f"http://{HOST}{path}"}, timeout=120)
    # TLS: the fake answers the handshake with a key the server does not trust.
    call(s, "onion_fetch", {"url": f"https://{HOST}/"}, timeout=120)
    call(s, "onion_fetch", {"url": f"http://{HOST}/", "query": "AKIAIOSFODNN7EXAMPLE"})
    call(s, "onion_fetch", {"url": f"http://{OTHER}/"})
    call(s, "onion_fetch", {"url": "not a url"})
    call(s, "onion_verify", {"address": HOST})
    call(s, "onion_verify", {"address": "notanaddress.onion"})
    call(s, "onion_status", {})
    try:
        s.request("tools/call", {"name": "no_such_tool", "arguments": {}})
        s.request("tools/call", {"name": "onion_fetch", "arguments": {"bad": 1}})
    except Exception:
        pass
    print(f"closed with exit {s.close()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
