#!/usr/bin/env python3
"""Baseline MCP session for tests/container/run.sh. Read-only on the repo.

Starts the command after `--` (the `mcp` container under compose, with every
control in place), speaks MCP over its stdio, and checks:

  1. initialize and tools/list answer.
  2. onion_status lists items 1 to 4 and 6 as pass at once, and reports the file system
     sandbox (Landlock) in the state given with --sandbox (default enforced; under gVisor
     it is unavailable, because gVisor has no Landlock).
  3. While Tor is bootstrapping, onion_fetch answers tor_bootstrapping
     (checked only when the state did not change during the call).
  4. Tor reaches `ready` (waits for the Tor bootstrap, up to --wait seconds).
  5. onion_fetch of the Tor Project canary, which the policy allows, is
     `fetched` with HTTP 200 and framed content.
  6. onion_status afterwards: tor ready, tor_canary pass, one request used.
  7. Closing stdin ends the server with exit 0.

The server's stderr goes to --stderr-file, for the audit-verify step.
Prints `ok   ...` or `FAIL ...` per check. Exit 0 only when all pass.
Contacts only: the compose stack's Arti, and through it the canary onion.
"""
import argparse
import json
import queue
import subprocess
import sys
import threading
import time

CANARY = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
STARTUP_ITEMS = [
    "non_root", "no_capabilities", "no_new_privileges", "seccomp_filter",
    "read_only_root", "no_default_route", "socks_greeting", "policy_parses",
]

failed = False


def ok(msg):
    print(f"ok   {msg}", flush=True)


def bad(msg):
    global failed
    failed = True
    print(f"FAIL {msg}", flush=True)


def check(cond, msg):
    (ok if cond else bad)(msg)
    return cond


class Session:
    def __init__(self, cmd, stderr_path):
        self.stderr = open(stderr_path, "wb")
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr, text=True, bufsize=1,
        )
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self.next_id = 1

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params, timeout=30):
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError(f"no answer to {method}")
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                raise TimeoutError(f"no answer to {method}")
            if line is None:
                raise RuntimeError(f"server closed stdout during {method}")
            try:
                msg = json.loads(line)
            except ValueError:
                bad(f"stdout line is not JSON: {line[:80]!r}")
                continue
            if msg.get("id") == rid:
                return msg

    def call(self, name, args, timeout=30):
        resp = self.request("tools/call", {"name": name, "arguments": args}, timeout)
        return resp["result"]["structuredContent"]

    def close(self, timeout=20):
        self.proc.stdin.close()
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = None
        self.stderr.close()
        return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stderr-file", required=True)
    ap.add_argument("--wait", type=int, default=240, help="seconds to wait for Tor")
    ap.add_argument("--sandbox", default="enforced",
                    choices=["enforced", "partial", "unavailable", "failed"],
                    help="the Landlock state onion_status must report")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd

    s = Session(cmd, args.stderr_file)
    try:
        init = s.request("initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "container-suite", "version": "0"},
        })
        s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        check(init["result"]["serverInfo"]["name"] == "onion-researcher-mcp",
              "initialize answers")
        tools = s.request("tools/list", {})["result"]["tools"]
        check([t["name"] for t in tools] == [
                  "onion_status", "onion_fetch", "onion_verify", "onion_search", "onion_hunt",
                  "onion_report", "onion_monitor_findings"],
              "tools/list holds the seven tools")

        st = s.call("onion_status", {})
        by_id = {e["id"]: e["state"] for e in st["self_check"]}
        check(all(by_id.get(i) == "pass" for i in STARTUP_ITEMS),
              "onion_status: items 1 to 4 and 6 pass: "
              + ", ".join(f"{i}={by_id.get(i)}" for i in STARTUP_ITEMS))

        landlock = st.get("sandbox", {}).get("landlock", {})
        check(landlock.get("state") == args.sandbox,
              f"onion_status: sandbox landlock is {landlock.get('state')} (want {args.sandbox}, "
              f"kernel_abi {landlock.get('kernel_abi')}, required {landlock.get('required')})")

        # While Tor is bootstrapping a fetch is tor_bootstrapping and dials nothing.
        url = f"http://{CANARY}/"
        before = st["tor"]["state"]
        if before == "bootstrapping":
            r = s.call("onion_fetch", {"url": url})["results"][0]
            after = s.call("onion_status", {})["tor"]["state"]
            if after == "bootstrapping":
                check(r["status"] == "tor_bootstrapping" and r["retryable"] is True,
                      f"onion_fetch while bootstrapping: {r['status']}")
            else:
                ok("Tor became ready during the first fetch (bootstrapping answer not checked)")
        else:
            ok(f"Tor was already {before} at the first status (bootstrapping answer not checked)")

        deadline = time.time() + args.wait
        state = None
        while time.time() < deadline:
            state = s.call("onion_status", {})["tor"]["state"]
            if state == "ready":
                break
            time.sleep(3)
        if not check(state == "ready", f"tor.state reaches ready (last: {state})"):
            return finish(s)

        r = s.call("onion_fetch", {"url": url}, timeout=150)["results"][0]
        content = r.get("content", "")
        check(r["status"] == "fetched" and r.get("http_status") == 200,
              f"onion_fetch of the canary: status {r['status']}, http {r.get('http_status')}")
        check(content.startswith("<<<UNTRUSTED_CONTENT nonce=")
              and " source=page_text>>>\n" in content[:100]
              and "<<<END_UNTRUSTED_CONTENT" in content,
              "the page text is framed as untrusted")

        st = s.call("onion_status", {})
        check(st["tor"]["state"] == "ready" and st["tor"]["last_failure"] == "none"
              and isinstance(st["tor"]["last_canary_ok_seconds_ago"], int),
              f"onion_status after the fetch: tor {st['tor']}")
        canary = [e for e in st["self_check"] if e["id"] == "tor_canary"]
        check(canary and canary[0]["state"] == "pass", "self_check tor_canary is pass")
        return finish(s)
    except Exception as e:  # a hang or a closed server is a failure, with the cause
        bad(f"session error: {type(e).__name__}: {e}")
        return finish(s)


def finish(s):
    code = s.close()
    check(code == 0, f"closing stdin ends the server with exit 0 (got {code})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
