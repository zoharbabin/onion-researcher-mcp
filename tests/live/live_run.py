#!/usr/bin/env python3
"""Live scenarios for tests/live/run.sh. Needs the Tor network. Not part of `make verify`.

Each scenario starts the real `mcp` container under compose and speaks MCP over its stdio. Every
check prints one JSON line (scenario, check, status, facts). At the end a table sums them up.
Statuses: `pass`, `fail`, `info` (a measurement), `blocked` (the check could not run, and says why).
Exit 1 when any check failed.

Rules this file keeps (AGENTS.md "Tor traffic", tests/README.md):

  - Onions contacted: the Tor Project's own services pinned in tests/live/pinned_hosts.txt (the
    canary, one other service and five for the parallel burst), and nothing else. The clearnet list
    page is only a cross-check (tests/live/tp_list.py): the run refuses when it lists another
    address for a pinned name. A policy() host that is not pinned is an error. The `[o10-extra]`
    pins are contacted as DECISIONS O-10 says: two indexes to read their page, three https hosts for
    one certificate check each (scenario `tls_onion`). The search
    engine is asked only by the server, which tags it as denylisted (the product default). No result
    of a search is ever fetched: scenario 3 holds a counter that proves it.
  - `open` mode is never used. `policy()` refuses to write it.
  - Output holds no onion address. Everything printed passes `scrub()`.
  - Hosts that are not the Tor Project's are generated here (valid v3 checksum, no real service).

Scenarios: strict, discover, search, resilience, cert, hunt (phase 4, tests/live/hunt_live.py), evidence
(P6-4, canary only), omg_live (P6-1 and P6-2, negative paths only), o10 (O-10: lawful indexes and the positive OMG path),
untrusted (operator-listed real sources, only when named in --only), audit.
See tests/README.md.
"""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import types
import urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

_spec = importlib.util.spec_from_file_location(
    "mcp_session", os.path.join(REPO, "tests", "container", "mcp_session.py"))
_ms = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_ms)
CANARY = _ms.CANARY
STARTUP_ITEMS = _ms.STARTUP_ITEMS

_spec2 = importlib.util.spec_from_file_location("tp_list", os.path.join(REPO, "tests", "live", "tp_list.py"))
tp = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(tp)
# The Tor Project's own services this suite may contact (tests/live/pinned_hosts.txt).
PINS = tp.load_pins()
PINNED_ADDRS = set(PINS.values())
# A Tor Project service that is on the denylist snapshot now and is not pinned. The hunt scenarios
# may allowlist it only to show that the server refuses it before any dial (set by main()).
DENIED_TP_ADDRS = set()
# Hosts of the `[o10-extra]` section of pinned_hosts.txt and mirrors the owner lists for the O-10
# positive path. `policy()` accepts these besides the Tor Project's own services.
EXTRA_ADDRS = set()
# Names and terms of the hunt scenarios, added to what every trail must not hold (set by hunt_live).
EXTRA_TERMS = []

_spec3 = importlib.util.spec_from_file_location("hunt_live", os.path.join(REPO, "tests", "live", "hunt_live.py"))
hunt_live = importlib.util.module_from_spec(_spec3)
_spec3.loader.exec_module(hunt_live)

_spec4 = importlib.util.spec_from_file_location("o10_live", os.path.join(REPO, "tests", "live", "o10_live.py"))
o10 = importlib.util.module_from_spec(_spec4)
_spec4.loader.exec_module(o10)
o10.tp = tp  # one copy of tp_list, so the lax-mode line prints once per process

_spec5 = importlib.util.spec_from_file_location("search_checks", os.path.join(REPO, "tests", "live", "search_checks.py"))
sc = importlib.util.module_from_spec(_spec5)
_spec5.loader.exec_module(sc)

HOST_RE = re.compile(r"[a-z2-7]{56}(?:\.onion)?")
# What the audit trail must never hold. The search terms are the ones this run uses.
# `tor` is matched as a whole word only: no audit or stderr line holds that word (checked in the
# server source), and `tor_canary` and `tool_call` are single words that it does not match.
AUDIT_LEAK_RE = re.compile(
    r"[a-z2-7]{56}|\.onion|torproject|https?://|/en/search|/search/|zzqxkwv|quincunx|privacy|encryption|\btor\b",
    re.I)
TERMS = ["tor", "privacy", "encryption"]
EMPTY_TERM = "zzqxkwv"
CATALOG_TERM = "quincunx"

RESULTS = []
OUT = None
UNTRUSTED_RUN = False  # set in main when the group `untrusted` is selected


def error_text(e):
    """The text of an error row. When operator sources are read, only the type name: an exception
    message can hold a host or a page word."""
    if UNTRUSTED_RUN:
        return o10.oc.error_code(e)
    return f"{type(e).__name__}: {e}"
EXPECTED_BLOCKED = {
    ("open_mode", "not_run"),
    # Needs a Tor Project service that is on the denylist snapshot (see hunt_live.scn_c).
    ("hunt_c", "mixed_sources"),
    # O-10: no reference host with OMG files is pinned (tests/live/O10_RESEARCH.md).
    ("o10_omg", "positive_path"),
}


def scrub(v):
    """No address in anything we print."""
    return json.loads(HOST_RE.sub("<host>", json.dumps(v)))


def rec(scn, name, verdict, **facts):
    # A fact named `status` (the status a tool answered) is printed as `answer`.
    facts = {("answer" if k == "status" else k): v for k, v in facts.items()}
    line = scrub({"scenario": scn, "check": name, "status": verdict, **facts})
    RESULTS.append(line)
    text = json.dumps(line, sort_keys=False)
    print(text, flush=True)
    if OUT:
        OUT.write(text + "\n")
        OUT.flush()
    return verdict == "pass"


def expect(scn, name, cond, **facts):
    return rec(scn, name, "pass" if cond else "fail", **facts)


def pctl(values, p):
    """Nearest-rank percentile."""
    s = sorted(values)
    return s[max(0, math.ceil(p / 100 * len(s)) - 1)]


# ------------------------------------------------------------------ helpers for hosts and policy

def gen_v3(bad_checksum=False):
    """A syntactically valid v3 address from random bytes. Not a real service."""
    pub = secrets.token_bytes(32)
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    if bad_checksum:
        chk = bytes([chk[0] ^ 0xFF, chk[1]])
    return base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion"


class RunRefused(Exception):
    """A precondition of the run does not hold. The run stops before it starts a container."""


# The images hold no denylist. The suite keeps its own copy here (gitignored) and puts it into
# every config folder it makes. It never reads the operator's config folder.
SNAPSHOT_DIR = os.path.join(REPO, "denylist-snapshot")
FETCH_HINT = "run `scripts/fetch-denylist.sh denylist-snapshot` first"


def snapshot_age_days():
    """The age of the snapshot as its meta file states it, or None when it does not say."""
    try:
        with open(os.path.join(SNAPSHOT_DIR, "denylist.meta")) as f:
            at = next(line.split("=", 1)[1] for line in f.read().splitlines() if line.startswith("fetched_at="))
        return max(0, int(time.time()) - int(at)) // 86400
    except (OSError, StopIteration, ValueError):
        return None


def copy_snapshot(cfg):
    """Puts the snapshot into `<cfg>/denylist/`, where the server reads it. The copy is dated one
    hour ago, so a container clock that lags the host does not read it as from the future. From 14
    days on the server adds `denylist_stale` to every result, and the live checks judge Tor
    behaviour, not the age of the list. The list itself and the source files do not change."""
    dst = os.path.join(cfg, "denylist")
    os.makedirs(dst, exist_ok=True)
    for name in ("denylist.txt", "denylist.meta"):
        try:
            shutil.copyfile(os.path.join(SNAPSHOT_DIR, name), os.path.join(dst, name))
        except FileNotFoundError:
            raise RunRefused(f"denylist-snapshot/{name} is missing: {FETCH_HINT}")
    meta = os.path.join(dst, "denylist.meta")
    with open(meta) as f:
        lines = f.read().splitlines()
    dated = int(time.time()) - 3600
    with open(meta, "w") as f:
        f.writelines(f"fetched_at={dated}\n" if line.startswith("fetched_at=") else line + "\n" for line in lines)


def denylist_md5s():
    path = os.path.join(SNAPSHOT_DIR, "denylist.txt")
    try:
        with open(path) as f:
            md5s = set(f.read().split())
    except OSError:
        raise RunRefused(f"denylist-snapshot/denylist.txt is missing: {FETCH_HINT}")
    if len(md5s) < 1000:
        raise RunRefused(f"the denylist snapshot is empty or too small: {FETCH_HINT}")
    return md5s


def denylisted_in_snapshot(addr):
    return hashlib.md5(addr.encode()).hexdigest() in denylist_md5s()


def denied_tor_project(listed, pins):
    """name -> address of the Tor Project services the clearnet list names, that are not pinned and
    whose address is on the denylist snapshot now. The server refuses them before any dial."""
    md5s = denylist_md5s()
    return {k: v for k, v in sorted(listed.items())
            if k not in pins and v not in pins.values() and hashlib.md5(v.encode()).hexdigest() in md5s}


def denylisted_names(pins):
    """Pinned names whose address is on the denylist snapshot of the suite (the same file the
    server reads). The server refuses them, so a run must not pick them. No file: refuse."""
    md5s = denylist_md5s()
    return {k for k, h in pins.items() if hashlib.md5(h.encode()).hexdigest() in md5s}


def policy(mode="strict", allow=(), search=False, budget="", ports=(80,)):
    if mode not in ("strict", "discover"):
        raise ValueError("this suite never writes another mode")
    t = f'mode = "{mode}"\n'
    # An explicit block only where a scenario needs the refusal: a listed Tor Project service
    # (hunt_c). Every other policy follows the product default (tag), also the search engine
    # VormWeb, whose address is on the list: the server asks it and tags it.
    if any(h in DENIED_TP_ADDRS for h in allow):
        t += 'denylist = "block"\n'
    for h in allow:
        if h not in PINNED_ADDRS and h not in DENIED_TP_ADDRS and h not in EXTRA_ADDRS:
            raise ValueError("an allowlist host that is not pinned")
        t += f'\n[[allow]]\nhost = "{h}"\nports = {list(ports)}\n'
    # Ahmia is on by default. `search=True` adds VormWeb to it. Every other discover policy turns it
    # off, so a scenario that is not about search never asks an engine.
    if search:
        t += '\n[search]\nengines = ["vormweb"]\nacknowledged = ["vormweb"]\n'
    elif mode == "discover":
        t += '\n[search]\ndisabled = ["ahmia"]\n'
    return t + budget


# ------------------------------------------------------------------ MCP session

class Live:
    """One `mcp` container, spoken to over stdio. Safe to call from several threads."""

    def __init__(self, cmd, env, stderr_path, caps, on_elicit):
        self.stderr_path = stderr_path
        self.stderr = open(stderr_path, "wb")
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.stderr, text=True, bufsize=1, env=env)
        self.caps, self.on_elicit = caps, on_elicit
        self.prompts = []
        self.tool_calls = {}
        self._wlock = threading.Lock()
        self._lock = threading.Lock()
        self._next = 1
        self._waiting = {}
        self._closed = False
        threading.Thread(target=self._pump, daemon=True).start()

    def _send(self, msg):
        with self._wlock:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()

    def _pump(self):
        for line in self.proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "method" in msg and "id" in msg:
                threading.Thread(target=self._answer, args=(msg,), daemon=True).start()
            elif "id" in msg:
                with self._lock:
                    w = self._waiting.pop(msg["id"], None)
                if w:
                    w[1].append(msg)
                    w[0].set()
        self._closed = True
        with self._lock:
            for ev, _ in self._waiting.values():
                ev.set()

    def _answer(self, msg):
        if msg["method"] == "elicitation/create" and self.on_elicit:
            self.prompts.append(msg["params"].get("message", ""))
            self._send({"jsonrpc": "2.0", "id": msg["id"], "result": self.on_elicit(msg["params"])})
        else:
            self._send({"jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32601, "message": "not supported"}})

    def request(self, method, params, timeout=60):
        with self._lock:
            rid = self._next
            self._next += 1
            ev, box = threading.Event(), []
            self._waiting[rid] = (ev, box)
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        if not ev.wait(timeout):
            with self._lock:
                self._waiting.pop(rid, None)
            raise TimeoutError(f"no answer to {method} in {timeout}s")
        if not box:
            raise RuntimeError(f"server closed stdout during {method}")
        return box[0]

    def call(self, name, args=None, timeout=150):
        """The structured content of a tool call."""
        self.tool_calls[name] = self.tool_calls.get(name, 0) + 1
        resp = self.request("tools/call", {"name": name, "arguments": args or {}}, timeout)
        if "result" not in resp:
            raise RuntimeError(f"{name}: JSON-RPC error {resp.get('error', {}).get('code')}")
        return resp["result"]["structuredContent"]

    def timed(self, name, args=None, timeout=150):
        t = time.monotonic()
        r = self.call(name, args, timeout)
        return r, round((time.monotonic() - t) * 1000)

    def handshake(self):
        init = self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": self.caps,
                                           "clientInfo": {"name": "onion-live", "version": "0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return init["result"]

    def wait_ready(self, wait=240):
        deadline = time.time() + wait
        st = None
        while time.time() < deadline:
            st = self.call("onion_status")
            if st["tor"]["state"] == "ready":
                return st
            time.sleep(3)
        return st

    def close(self, timeout=30):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = None
        self.stderr.close()
        return code


class Ctx:
    def __init__(self, a):
        self.compose = json.loads(a.compose)
        self.tmp = a.tmp
        self.sessions = []  # (tag, stderr path)
        self.manifest_hash = open(os.path.join(REPO, "crates/server/manifest.sha256")).read().strip()

    def run_cmd(self, *tail):
        return self.compose + ["run", "--rm", "-T", "--no-deps", "mcp", *tail]

    def env(self, cfg):
        e = dict(os.environ)
        e["ONION_CONFIG_HOST_DIR"] = cfg
        return e

    def config(self, tag, text, catalog=None, engagement=None):
        d = os.path.join(self.tmp, f"cfg-{tag}")
        os.makedirs(d, exist_ok=True)
        copy_snapshot(d)
        with open(os.path.join(d, "policy.toml"), "w") as f:
            f.write(text)
        if engagement:
            with open(os.path.join(d, "engagement.toml"), "w") as f:
                f.write(engagement)
        if catalog:
            os.makedirs(os.path.join(d, "catalogs"), exist_ok=True)
            with open(os.path.join(d, "catalogs", "catalogs.toml"), "w") as f:
                f.write('[[catalog]]\nfile = "synthetic.csv"\nformat = "csv"\n'
                        'source = "Synthetic live-run catalog"\nlicense = "Generated by tests/live"\n')
            with open(os.path.join(d, "catalogs", "synthetic.csv"), "w") as f:
                f.write("category,flaky,site_name,onion_url,onion_name,proof_url,comment\n" + catalog)
        return d

    def open(self, tag, cfg, caps=None, on_elicit=None, ready=True):
        path = os.path.join(self.tmp, f"stderr-{tag}.log")
        s = Live(self.run_cmd(), self.env(cfg), path, caps or {}, on_elicit)
        self.sessions.append((tag, path))
        s.handshake()
        st = s.wait_ready() if ready else None
        return s, st

    def dc(self, *args, check=True):
        return subprocess.run(self.compose + list(args), capture_output=True, text=True, check=check)

    def container(self, service):
        q = ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={self.compose[3]}",
             "--filter", f"label=com.docker.compose.service={service}"]
        out = subprocess.run(q, capture_output=True, text=True).stdout.split()
        return out[0] if out else None

    def stats(self):
        ids = [c for c in (self.container("mcp"), self.container("arti")) if c]
        out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids],
                             capture_output=True, text=True).stdout
        rows = {}
        for line in out.splitlines():
            r = json.loads(line)
            svc = "arti" if "arti" in r["Name"] else "mcp"
            rows[svc] = {"mem": r["MemUsage"].split("/")[0].strip(), "cpu": r["CPUPerc"],
                         "pids": r["PIDs"]}
        return rows


def approve(remember):
    return lambda p: {"action": "accept", "content": {"decision": "approve", "remember": remember}}


def decline(_):
    return {"action": "decline"}


FORM = {"elicitation": {"form": {}}}


def first(r):
    return r["results"][0]


def host_free(text):
    return HOST_RE.sub("<host>", text)


# ------------------------------------------------------------------ 1. strict mode

def s1_strict(ctx):
    n = "strict"
    cfg = ctx.config("strict", policy("strict", [CANARY]))
    s, st = ctx.open("strict", cfg)
    try:
        by_id = {e["id"]: e["state"] for e in st["self_check"]}
        expect(n, "status_healthy", st["tor"]["state"] == "ready" and st["tor"]["last_failure"] == "none"
               and all(v == "pass" for v in by_id.values()) and by_id.get("tor_canary") == "pass"
               and st["policy"]["mode"] == "strict" and st["policy"]["allowlist_size"] == 1,
               tor=st["tor"], self_check=by_id, policy={k: st["policy"][k] for k in ("mode", "allowlist_size")})
        sb = hunt_live.hc.sandbox_problems(st)
        ll = st.get("sandbox", {}).get("landlock", {})
        expect(n, "sandbox_state_is_reported_honestly", not sb, problems=sb, sandbox_state=ll.get("state"),
               kernel_abi=ll.get("kernel_abi"), required=ll.get("required"),
               note="the state of the running mcp container. Not enforced is a fact about the kernel of this "
                    "Docker VM, not a failure. The check fails only a state that claims more than its numbers allow")
        d = st["denylist"]
        expect(n, "denylist_loaded_trusted", d["loaded"] and d["level"] in ("fresh", "warn")
               and d["entries"] >= 30000 and not d["warnings"],
               level=d["level"], entries=d["entries"], age_days=d["age_days"])
        expect(n, "manifest_hash_matches_repo", st["manifest_sha256"] == ctx.manifest_hash,
               matches=st["manifest_sha256"] == ctx.manifest_hash)

        url = f"http://{CANARY}/"
        r, ms = s.timed("onion_fetch", {"url": url})
        c = first(r)
        text = c.get("content", "")
        expect(n, "fetch_canary_text", c["status"] == "fetched" and c.get("http_status") == 200
               and re.match(r"<<<UNTRUSTED_CONTENT nonce=[0-9a-f]{32} source=page_text>>>\n", text) is not None
               and "<<<END_UNTRUSTED_CONTENT" in text
               and c.get("redaction", {}).get("level") == "standard",
               http_status=c.get("http_status"), bytes=c.get("bytes"), total_length=c.get("total_length"),
               framed=text.startswith("<<<UNTRUSTED_CONTENT"), wall_ms=ms, server_ms=c.get("elapsed_ms"))

        c = first(s.call("onion_fetch", {"url": url, "extract": True}))
        ex = c.get("extract")
        expect(n, "fetch_canary_extract", c["status"] == "fetched" and isinstance(ex, dict)
               and isinstance(ex.get("indicators"), list),
               indicators=len(ex["indicators"]) if ex else None, invalid=len(ex.get("invalid", [])) if ex else None,
               dropped=ex.get("dropped") if ex else None, truncated=ex.get("truncated") if ex else None,
               note="the Tor Project home page holds no indicator, so zero is the expected count")

        for level in ("strict", "standard"):
            c = first(s.call("onion_fetch", {"url": url, "redact": level}))
            red = c.get("redaction", {})
            expect(n, f"fetch_canary_redact_{level}", c["status"] == "fetched" and red.get("level") == level
                   and "counts" in red, level=red.get("level"), total=red.get("total"))

        c = first(s.call("onion_fetch", {"url": url, "output": "sealed"}))
        expect(n, "fetch_canary_sealed", c["status"] == "fetched" and "title" not in c
               and "<<<UNTRUSTED_CONTENT" not in c.get("content", "") and c.get("content_sha256"),
               keys=sorted(k for k in c if k not in ("url",)), content_present="content" in c)

        v = s.call("onion_verify", {"address": CANARY})
        expect(n, "verify_canary", v["syntax_valid"] and v["checksum_valid"] and v["version"] == 3
               and v["allowlisted"] and v["level"] == "unverified", level=v["level"],
               checks_not_run=v["checks_not_run"])
        v = s.call("onion_verify", {"address": gen_v3(bad_checksum=True)})
        expect(n, "verify_bad_checksum_rejected", not v["checksum_valid"] and v["level"] == "invalid",
               error=v["error"], level=v["level"])
        v = s.call("onion_verify", {"address": gen_v3()})
        expect(n, "verify_generated_valid_not_allowlisted", v["checksum_valid"] and not v["allowlisted"],
               level=v["level"])

        before = s.call("onion_status")["budget"]
        t0 = time.monotonic()
        r = s.call("onion_fetch", {"url": f"http://{gen_v3()}/"})
        ms = round((time.monotonic() - t0) * 1000)
        c = first(r)
        after = s.call("onion_status")["budget"]
        expect(n, "fetch_unlisted_refused_no_traffic", c["status"] == "refused_policy"
               and c["reason"] == "host_not_allowed" and before == after and ms < 2000,
               status=c["status"], reason=c.get("reason"), budget_unchanged=before == after, wall_ms=ms,
               note="no traffic is shown by the unchanged budget and by the answer time; tests/live/run.sh adds a capture")

        r = s.call("onion_search", {"query": "tor"})
        expect(n, "search_refused_in_strict", r["status"] == "refused_policy"
               and r["reason"] == "search_off_in_strict", status=r["status"], reason=r.get("reason"),
               budget_unchanged=r["budget"]["searches_left"] == before["searches_left"])
    finally:
        s.close()


# ------------------------------------------------------------------ 2. discover mode and approval

def s2_discover(ctx, second):
    n = "discover"
    cfg = ctx.config("discover", policy("discover", [CANARY]))
    url = f"http://{second}/"

    # a) A client that declares form elicitation, and declines.
    s, _ = ctx.open("discover-decline", cfg, FORM, decline)
    try:
        c = first(s.call("onion_fetch", {"url": url}))
        prompt = host_free(s.prompts[0]) if s.prompts else ""
        facts_only = all(m in prompt for m in (
            "Host: <host>", "Address check: valid v3 address, checksum correct", "Denylist: not listed",
            "Catalogs: not listed in any loaded catalog", "Session budget left:",
            "No model wrote it."))
        expect(n, "prompt_shown_facts_only", len(s.prompts) == 1 and facts_only and len(prompt) < 1200,
               prompt_text=prompt, status=c["status"], reason=c.get("reason"))
        expect(n, "decline_gives_approval_declined", c["status"] == "refused_policy"
               and c.get("reason") == "approval_declined", status=c["status"], reason=c.get("reason"))
        c = first(s.call("onion_fetch", {"url": url}))
        st = s.call("onion_status")
        expect(n, "decline_is_not_asked_again", len(s.prompts) == 1 and c.get("reason") == "approval_declined"
               and st["approval"]["declined_hosts"] == 1, prompts=len(s.prompts), approval=st["approval"])
    finally:
        s.close()

    # b) Approve with remember. The fetch works.
    s, _ = ctx.open("discover-approve", cfg, FORM, approve(True))
    try:
        c = None
        for attempt in range(1, 4):
            c = first(s.call("onion_fetch", {"url": url}))
            if c["status"] == "fetched":
                break
            time.sleep(5)
        expect(n, "approve_then_fetch_works", c["status"] == "fetched" and len(s.prompts) == 1,
               status=c["status"], http_status=c.get("http_status"), attempts=attempt, prompts=len(s.prompts),
               bytes=c.get("bytes"), content_type=c.get("content_type"), server_ms=c.get("elapsed_ms"))
        c = first(s.call("onion_fetch", {"url": url, "extract": True}))
        ex = c.get("extract") or {}
        expect(n, "remembered_approval_is_not_asked_again", len(s.prompts) == 1 and c["status"] == "fetched",
               prompts=len(s.prompts), status=c["status"], indicators=len(ex.get("indicators", [])))
        st = s.call("onion_status")
        expect(n, "status_counts_the_approval_without_the_host", st["approval"]["approved_hosts"] == 1
               and HOST_RE.search(json.dumps(st)) is None, approval=st["approval"])
    finally:
        s.close()

    # c) A new session: the approval is gone.
    s, _ = ctx.open("discover-new-session", cfg, FORM, decline)
    try:
        c = first(s.call("onion_fetch", {"url": url}))
        expect(n, "approval_not_reused_in_a_new_session", len(s.prompts) == 1
               and c.get("reason") == "approval_declined", prompts=len(s.prompts), reason=c.get("reason"))
    finally:
        s.close()

    # d) A client that cannot be asked.
    s, _ = ctx.open("discover-no-elicit", cfg, {}, None)
    try:
        before = s.call("onion_status")["budget"]
        c = first(s.call("onion_fetch", {"url": url}))
        after = s.call("onion_status")["budget"]
        entry = c.get("policy_entry", "")
        expect(n, "no_elicitation_gives_approval_required", c["status"] == "approval_required"
               and c.get("reason") == "no_elicitation" and entry == f'[[allow]]\nhost = "{second}"'
               and before == after, status=c["status"], reason=c.get("reason"),
               policy_entry=host_free(entry), detail=c.get("detail"), budget_unchanged=before == after)
    finally:
        s.close()


# ------------------------------------------------------------------ 3. search

ENGINES = ("ahmia", "vormweb")


def s3_search(ctx):
    n = "search"
    hosts = [gen_v3() for _ in range(3)]
    rows = [f"Samples,,Example Quincunx Listing {i},http://{h}/,,,synthetic" for i, h in enumerate(hosts)]
    cfg = ctx.config("search", policy("discover", [CANARY], search=True), catalog="\n".join(rows) + "\n")
    s, st = ctx.open("search", cfg, FORM, decline)
    try:
        eng = st["search"]["engines"]
        expect(n, "engine_is_on_after_acknowledgement", st["search"]["available"]
               and [e["id"] for e in eng] == list(ENGINES) and st["catalogs"]["loaded"] == 1 and st["catalogs"]["entries"] == 3,
               engines=[e["id"] for e in eng], catalog_entries=st["catalogs"]["entries"])

        judged = {e: [] for e in ENGINES}
        for q in TERMS + [EMPTY_TERM]:
            r, ms = s.timed("onion_search", {"query": q}, timeout=120)
            for engine in ENGINES:
                j = sc.judge_query(q, r, EMPTY_TERM, engine)
                judged[engine].append(j)
                facts = dict(query=q, engine=engine, wall_ms=ms, **j["facts"])
                if j["parser_degraded"]:
                    rec(n, f"query_{engine}_{q}", "fail", why="parser_degraded: the markup differs from the fixtures",
                        **facts)
                else:
                    expect(n, f"query_{engine}_{q}", j["good"], **facts)
        for engine in ENGINES:
            expect(n, f"engine_markup_checked_on_onion_{engine}", sc.markup_checked(judged[engine]),
                   queries_read=sum(j["good"] for j in judged[engine]), queries=len(judged[engine]))
        expect(n, "engine_host_is_tagged_as_denylisted", sc.all_tagged(judged["vormweb"]),
               queries_tagged=sum(j["tagged"] for j in judged["vormweb"]), queries=len(judged["vormweb"]),
               note="the VormWeb entry has denylisted true, nothing was dropped, and coverage.tagged_denylist "
                    "equals the results that carry denylisted. It fails if the engine ever leaves the snapshot.")

        # A catalog of generated hosts: no engine, no Tor.
        b0 = s.call("onion_status")["budget"]
        r, ms = s.timed("onion_search", {"query": CATALOG_TERM, "local_only": True})
        cov = r["coverage"]
        b1 = s.call("onion_status")["budget"]
        got = {x["host"] for x in r["results"]}
        expect(n, "catalog_only_search_needs_no_tor", r["outcome"] == "results" and len(r["results"]) == 3
               and got == set(hosts) and cov["remote_skipped"] == "local_only" and cov["engines_asked"] == 0
               and b0 == b1 and all(x["allowed"] is False and x.get("approval") == "needed" for x in r["results"]),
               outcome=r["outcome"], results=len(r["results"]), remote=cov["remote"],
               remote_skipped=cov["remote_skipped"], engines_asked=cov["engines_asked"],
               budget_unchanged=b0 == b1, wall_ms=ms,
               approval=sorted({x.get("approval") for x in r["results"]}))
        r = s.call("onion_search", {"query": CATALOG_TERM})
        expect(n, "catalog_answer_skips_the_engine", r["coverage"]["remote_skipped"] == "catalog_answered"
               and r["coverage"]["engines_asked"] == 0, remote_skipped=r["coverage"]["remote_skipped"])
        r = s.call("onion_search", {"query": EMPTY_TERM, "local_only": True})
        expect(n, "catalog_miss_is_nothing_found", r["outcome"] == "nothing_found"
               and r["coverage"]["engines_asked"] == 0, outcome=r["outcome"], looked=r.get("looked"))
        expect(n, "no_result_was_fetched", s.tool_calls.get("onion_fetch", 0) == 0,
               fetch_calls=s.tool_calls.get("onion_fetch", 0))
    finally:
        s.close()


# ------------------------------------------------------------------ 5. resilience, latency, memory

def s5_resilience(ctx, hosts):
    n = "resilience"
    names = list(hosts)
    cfg = ctx.config("resilience", policy("discover", [CANARY] + [hosts[k] for k in names], search=True,
                                          budget="\n[budget.session]\nmax_requests = 1000\nmax_search_queries = 500\n"),
                     catalog=f"Samples,,Example Quincunx Listing,http://{gen_v3()}/,,,synthetic\n")
    s, st = ctx.open("resilience", cfg, {}, None)
    try:
        url = f"http://{CANARY}/"

        lat = []
        for _ in range(12):
            r, ms = s.timed("onion_fetch", {"url": url})
            c = first(r)
            lat.append((ms, c.get("elapsed_ms"), c["status"]))
        ok = [x for x in lat if x[2] == "fetched"]
        rec(n, "latency_fetch", "pass" if len(ok) >= 10 else "fail", calls=len(lat), fetched=len(ok),
            wall_p50_ms=pctl([x[0] for x in ok], 50), wall_p95_ms=pctl([x[0] for x in ok], 95),
            server_p50_ms=pctl([x[1] for x in ok], 50), server_p95_ms=pctl([x[1] for x in ok], 95),
            statuses=sorted({x[2] for x in lat}),
            note="same host, default min_gap_ms 2000 and max_concurrent 2, so wall time includes the gap")

        def series(name, args, count):
            vals = [s.timed(name, args(i))[1] for i in range(count)]
            return {"calls": count, "p50_ms": pctl(vals, 50), "p95_ms": pctl(vals, 95)}
        rec(n, "latency_search_remote", "info", **series("onion_search", lambda i: {"query": "tor"}, 6),
            note="the engine is asked over Tor (it is tagged as denylisted, not blocked)")
        rec(n, "latency_search_local_only", "info",
            **series("onion_search", lambda i: {"query": CATALOG_TERM, "local_only": True}, 6))
        rec(n, "latency_verify", "info", **series("onion_verify", lambda i: {"address": CANARY}, 10))
        rec(n, "latency_status", "info", **series("onion_status", lambda i: {}, 10))
        rec(n, "memory_after_sequential_calls", "info", **ctx.stats())

        # Parallel: 5 on one host, then 5 on five hosts, then 5 searches. Within the budgets.
        def burst(label, calls):
            b0 = s.call("onion_status")["budget"]
            out, t0 = [None] * len(calls), time.monotonic()

            def one(i):
                out[i] = s.timed(*calls[i])
            ts = [threading.Thread(target=one, args=(i,)) for i in range(len(calls))]
            [t.start() for t in ts]
            [t.join() for t in ts]
            wall = round((time.monotonic() - t0) * 1000)
            b1 = s.call("onion_status")["budget"]
            return out, wall, b0, b1
        out, wall, b0, b1 = burst("same", [("onion_fetch", {"url": url})] * 5)
        sts = [first(r)["status"] for r, _ in out]
        expect(n, "parallel_5_fetch_same_host", sts.count("fetched") == 5
               and b0["requests_left"] - b1["requests_left"] == 5, statuses=sts, wall_ms=wall,
               each_ms=sorted(ms for _, ms in out), requests_charged=b0["requests_left"] - b1["requests_left"])
        pick = names[:5]
        out, wall, b0, b1 = burst("hosts", [("onion_fetch", {"url": f"http://{hosts[k]}/"}) for k in pick])
        sts = [first(r)["status"] for r, _ in out]
        charged = b0["requests_left"] - b1["requests_left"]
        expect(n, "parallel_5_fetch_five_tor_project_hosts", all(x in (
            "fetched", "http_error", "service_unreachable", "timeout", "descriptor_not_found") for x in sts)
            and sts.count("fetched") >= 3 and charged == len(sts),
            statuses=dict(zip(pick, sts)), wall_ms=wall, each_ms=sorted(ms for _, ms in out),
            http=[first(r).get("http_status") for r, _ in out], requests_charged=charged)
        out, wall, b0, b1 = burst("search", [("onion_search", {"query": q}) for q in TERMS + [EMPTY_TERM, "tor"]])
        expect(n, "parallel_5_search", all(r["outcome"] in ("results", "nothing_found")
                                          for r, _ in out) and wall < 60000,
               outcomes=[r["outcome"] for r, _ in out], wall_ms=wall,
               searches_charged=b0["searches_left"] - b1["searches_left"])
        rec(n, "memory_after_parallel_calls", "info", **ctx.stats())

        # Stop Arti under a running session.
        outage(ctx, s, url, n)
    finally:
        try:
            ctx.dc("start", "arti", check=False)
        finally:
            s.close()


def outage(ctx, s, url, n):
    ctx.dc("stop", "arti")
    t_stop = time.monotonic()
    try:
        # Calls before the proxy error may only be the connect deadline (the old address can look
        # alive to the kernel for a while). Then `proxy_unreachable`, then the open breaker twice.
        seen = []
        for _ in range(3):
            r, ms = s.timed("onion_fetch", {"url": url}, timeout=150)
            c = first(r)
            seen.append((c["status"], c.get("reason"), ms))
            if c.get("reason") == "proxy_unreachable":
                break
        got = [(a, b) for a, b, _ in seen]
        after = []
        if got and got[-1] == ("tor_unavailable", "proxy_unreachable"):
            for _ in range(2):
                r, ms = s.timed("onion_fetch", {"url": url}, timeout=30)
                c = first(r)
                after.append((c["status"], c.get("reason"), ms))
        expect(n, "arti_stopped_fetch_is_proxy_unreachable_then_breaker_open",
               got[:-1] == [("timeout", "connect_deadline")] * (len(got) - 1)
               and got[-1] == ("tor_unavailable", "proxy_unreachable")
               and [(a, b) for a, b, _ in after] == [("tor_unavailable", "proxy_breaker_open")] * 2
               and max(x[2] for x in seen + after) < 90000,
               calls=[{"status": a, "reason": b, "wall_ms": c} for a, b, c in seen + after],
               note="no fallback path: the mcp container has no route")
        r, ms = s.timed("onion_search", {"query": "tor"})
        e = (r.get("coverage", {}).get("engines") or [{}])[0]
        expect(n, "arti_stopped_remote_search_is_typed", r.get("status") == "tor_unavailable"
               or e.get("reason") in ("proxy_unreachable", "proxy_breaker_open"),
               answer=r.get("status"), reason=r.get("reason"), engine_reason=e.get("reason"), wall_ms=ms)
        v = s.call("onion_verify", {"address": CANARY})
        r = s.call("onion_search", {"query": CATALOG_TERM, "local_only": True})
        expect(n, "arti_stopped_offline_tools_still_work", v["checksum_valid"] and r["outcome"] == "results",
               verify_checksum_valid=v["checksum_valid"], local_search=r["outcome"])
        st = s.call("onion_status")
        rec(n, "arti_stopped_status", "info", tor=st["tor"])
    finally:
        ctx.dc("start", "arti")
    t_start = time.monotonic()
    got, tries = None, 0
    while time.monotonic() - t_start < 360:
        tries += 1
        r = s.call("onion_fetch", {"url": url}, timeout=150)
        c = first(r)
        if c["status"] == "fetched":
            got = c
            break
        time.sleep(5)
    rec(n, "arti_restarted_fetch_recovers", "pass" if got else "fail", tries=tries,
        recovery_s=round(time.monotonic() - t_start, 1), last_status=None if got else c["status"],
        last_reason=None if got else c.get("reason"), stopped_for_s=round(t_start - t_stop, 1))
    st = s.call("onion_status")
    expect(n, "status_after_recovery", st["tor"]["state"] == "ready", tor=st["tor"])


# ------------------------------------------------------------------ 7. evidence records (P6-4)

def s7_evidence(ctx):
    """The canary only. A signed record with a second fetch, the raw body resource, the checks of
    `evidence-verify` (good, changed record, wrong key, body), and `if_changed_from`."""
    n = "evidence"
    cfg = ctx.config("evidence", policy("strict", [CANARY], budget="\n[output]\nallow_unredacted = true\n"))
    seed = secrets.token_hex(32)  # a throwaway key, made here, never kept
    fd = os.open(os.path.join(cfg, "evidence.key"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(seed + "\n")
    s, _ = ctx.open("evidence", cfg)
    try:
        with open(ctx.sessions[-1][1], "rb") as f:
            m = re.search(rb"ed25519 public key ([0-9a-f]{64})", f.read())
        pub = m.group(1).decode() if m else ""
        expect(n, "start_prints_the_public_key_not_the_seed", bool(pub) and pub != seed,
               printed=bool(pub))
        url = f"http://{CANARY}/"
        listed_before = s.request("resources/list", {}).get("result", {}).get("resources", [])
        r = s.call("onion_fetch", {"url": url, "evidence": True, "second_fetch": True, "redact": "off"})
        c = first(r)
        ev = c.get("evidence") or {}
        rec_ = ev.get("record") or {}
        one, two = rec_.get("first") or {}, rec_.get("second") or {}
        verdict = hunt_live.hc.evidence_record_verdict(c["status"], ev.get("signature"), one, two,
                                                       c.get("content_sha256"))
        extra = {"why": "the second fetch was skipped with call_deadline: the network was too slow "
                        "for two requests in one call, as documented"} if verdict == "blocked" else {}
        rec(n, "record_has_both_fetches_and_a_signature", verdict,
            status=c["status"], signed=bool(ev.get("signature")), **hunt_live.hc.evidence_second_detail(two),
            comparison=ev.get("comparison"), requests_left=r["budget"]["requests_left"], **extra)
        rec("evidence", "two_fetches_agree", "info", comparison=ev.get("comparison"),
            note="a page can change between two requests, so a difference is a measurement, not a failure")

        res = ev.get("resource") or {}
        got = s.request("resources/read", {"uri": res.get("uri", "")})
        blob = ((got.get("result") or {}).get("contents") or [{}])[0].get("blob", "")
        body = gzip.decompress(base64.b64decode(blob)) if blob else b""
        expect(n, "body_resource_hashes_to_the_record", bool(body)
               and hashlib.sha256(body).hexdigest() == one.get("body_sha256"),
               body_bytes=len(body), record_bytes=one.get("body_bytes"))
        listed = s.request("resources/list", {}).get("result", {}).get("resources", [])
        problems = hunt_live.hc.resource_list_problems(listed, listed_before)
        expect(n, "resource_list_holds_no_host", not problems, listed=len(listed), problems=problems)
        bad = s.request("resources/read", {"uri": "onion-evidence://" + "0" * 32})
        expect(n, "unknown_resource_is_a_fixed_error", (bad.get("error") or {}).get("code") == -32002
               and "0" * 32 not in json.dumps(bad), code=(bad.get("error") or {}).get("code"))

        std = first(s.call("onion_fetch", {"url": url, "evidence": True}))
        sev0 = std.get("evidence") or {}
        expect(n, "standard_level_gets_no_raw_body", "resource" not in sev0
               and sev0.get("resource_omitted") == "redaction_on" and bool(sev0.get("signature")),
               omitted=sev0.get("resource_omitted"), level=(sev0.get("record") or {}).get("redaction"))
        sealed = first(s.call("onion_fetch", {"url": url, "evidence": True, "output": "sealed"}))
        sev = sealed.get("evidence") or {}
        srec = sev.get("record") or {}
        expect(n, "sealed_record_has_no_headers_and_no_resource", "resource" not in sev
               and sev.get("resource_omitted") == "sealed" and bool(srec)
               and not any(k in srec for k in ("content_type", "charset", "date")),
               omitted=sev.get("resource_omitted"), keys=sorted(srec))

        h = c["content_sha256"]
        d = first(s.call("onion_fetch", {"url": url, "if_changed_from": h, "redact": "off"}))
        ch = d.get("change") or {}
        expect(n, "if_changed_from_same_hash", d["status"] in ("not_modified", "fetched")
               and (d["status"] == "not_modified" or ch.get("previous_sha256") == h)
               and ("content" not in d or d["status"] == "fetched"), answer=d["status"],
               note="not_modified when the page is the same; fetched with a change object when it moved")
        d = first(s.call("onion_fetch", {"url": url, "if_changed_from": "0" * 64, "redact": "off"}))
        expect(n, "if_changed_from_other_hash", d["status"] == "fetched"
               and (d.get("change") or {}).get("previous_sha256") == "0" * 64,
               answer=d["status"], summary_known=(d.get("change") or {}).get("summary") is not None)
        bad = s.request("tools/call", {"name": "onion_fetch",
                                       "arguments": {"url": url, "if_changed_from": "ZZ"}})
        expect(n, "if_changed_from_malformed_is_refused", bool(bad.get("error"))
               or bool((bad.get("result") or {}).get("isError")), shape="error" if bad.get("error") else "result")
    finally:
        s.close()

    # The session container holds the fixed address of the network, so the checks that start
    # another `mcp` container run after it has stopped.
    def verify(extra, record, mounts=()):
        cmd = ctx.compose + ["run", "--rm", "-T", "--no-deps"]
        for m_ in mounts:
            cmd += ["-v", m_]
        cmd += ["mcp", "evidence-verify", *extra, "-"]
        p_ = subprocess.run(cmd, input=json.dumps(record), capture_output=True, text=True,
                            env=ctx.env(cfg))
        seen_codes.append(re.sub(r"[^a-z_ ]", "", p_.stderr.lower())[:80])
        return p_.returncode

    seen_codes = []
    bodyfile = os.path.join(ctx.tmp, "evidence-body.gz")
    with open(bodyfile, "wb") as f:
        f.write(gzip.compress(body))
    mount = [f"{bodyfile}:/body.gz:ro"]
    tampered = json.loads(json.dumps(ev))
    tampered["record"]["first"]["status"] = 404
    rc = verify(["--key", pub], ev)
    expect(n, "verify_cli_good_record", rc == 0, exit=rc, stderr=seen_codes[-1])
    rc = verify(["--key", pub, "--body", "/body.gz"], ev, mount)
    expect(n, "verify_cli_with_body", rc == 0, exit=rc, stderr=seen_codes[-1])
    rc = verify(["--key", pub], tampered)
    expect(n, "verify_cli_changed_record_fails", rc == 1 and "evidence_bad_signature" in seen_codes[-1],
           exit=rc, stderr=seen_codes[-1])
    rc = verify(["--key", secrets.token_hex(32)], ev)
    expect(n, "verify_cli_wrong_key_fails", rc == 1 and "evidence_key_mismatch" in seen_codes[-1],
           exit=rc, stderr=seen_codes[-1])

# ------------------------------------------------------------------ 7. HTTPS certificate report

CERT_STATUSES = {"reported", "service_unreachable", "descriptor_not_found", "timeout",
                 "tor_unavailable", "tor_bootstrapping"}
CERT_TRUST = {"trusted", "chain_only", "untrusted_issuer", "name_mismatch", "expired", "not_yet_valid", "invalid"}


def s7_cert(ctx, pins, names):
    """`onion_verify` with `checks: ["https_certificate"]` on the canary and some pinned Tor Project
    services, and on a generated address that is not allowlisted. These services may serve plain
    HTTP on port 80 only, so a refusal on port 443 is an expected answer. The scenario records which
    services (if any) show a certificate, and checks that every answer is typed, that the level and
    `checks_not_run` agree with it, that only the dials count against the budget, and that a host
    the policy does not list is never dialed."""
    n = "cert"
    hosts = [("www.torproject.org", CANARY)] + [(k, pins[k]) for k in names]
    cfg = ctx.config("cert", policy("strict", [a for _, a in hosts], ports=(80, 443)))
    s, _ = ctx.open("cert", cfg)
    try:
        before = s.call("onion_status")["budget"]
        shown, parsed = [], []
        for name, addr in hosts:
            v, ms = s.timed("onion_verify", {"address": addr, "checks": ["https_certificate"]})
            c = v.get("https_certificate", {})
            status = c.get("status")
            ran = status == "reported"
            expect(n, f"https_answer_typed_{name}", status in CERT_STATUSES and v["level"] == "unverified"
                   and v["checksum_valid"] and v["allowlisted"]
                   and ("https_certificate" not in v["checks_not_run"]) == ran
                   and (not ran or (c["trust"] in CERT_TRUST and c["chain_len"] >= 1
                                    and isinstance(c["handshake_complete"], bool)
                                    and len(c["certificates"]) == min(c["chain_len"], 8))),
                   status=status, reason=c.get("reason"), trust=c.get("trust"), chain_len=c.get("chain_len"),
                   handshake_complete=c.get("handshake_complete"), warnings=c.get("warnings"), wall_ms=ms)
            if ran:
                shown.append(name)
                leaf = c["certificates"][0]
                if leaf["ok"]:
                    parsed.append(name)
                text = c.get("text", "")
                expect(n, f"https_report_shape_{name}", (leaf["ok"] and leaf["sha256"] and leaf["validity"])
                       or not leaf["ok"], leaf_ok=leaf["ok"], validity=leaf.get("validity"),
                       key=leaf.get("key_algorithm"), covers_host=leaf.get("covers_host"),
                       framed=bool(re.match(r"<<<UNTRUSTED_CONTENT nonce=[0-9a-f]{32} source=certificate>>>\n", text)) if text else None)
        after = s.call("onion_status")["budget"]
        expect(n, "https_budget_counts_the_dials",
               before["requests_left"] - after["requests_left"] == len(hosts), before=before, after=after)
        # Pass only when a certificate was read. A typed refusal on every service is a fine answer
        # but it shows nothing about the reader, so it is `info`.
        rec(n, "https_certificate_read", "pass" if parsed else "info", count=len(shown), names=shown,
            parsed=len(parsed), asked=len(hosts),
            note="the Tor Project services asked on port 443; pass only when a leaf was parsed")
        b0 = s.call("onion_status")["budget"]
        v = s.call("onion_verify", {"address": gen_v3(), "checks": ["https_certificate"]})
        c = v.get("https_certificate", {})
        expect(n, "https_unlisted_refused_no_dial", c.get("status") == "refused_policy"
               and c.get("reason") == "host_not_allowed" and s.call("onion_status")["budget"] == b0,
               status=c.get("status"), reason=c.get("reason"))
        v = s.call("onion_verify", {"address": "not-an-address.onion", "checks": ["https_certificate"]})
        expect(n, "https_invalid_address_not_run", v.get("https_certificate", {}).get("status") == "not_run"
               and v["level"] == "invalid", status=v.get("https_certificate", {}).get("status"))
    finally:
        s.close()


# ------------------------------------------------------------------ 8. OMG files and mirrors, negative paths

OMG_FILE_STATUS = {"absent", "failed", "not_tried"}
OMG_REASONS = {None, "http_status", "content_type", "too_large", "service_unreachable", "descriptor_not_found",
               "timeout", "tor_unavailable", "tor_bootstrapping", "redirect_refused", "time_budget",
               "host_not_allowed", "failed"}
OMG_CODE_RE = re.compile(r"^[a-z0-9_]{1,40}$")


def omg_strings(v, skip=("note",)):
    """Every string of an `omg_files` or `mirrors` object that is not a fixed note."""
    if isinstance(v, dict):
        return [s for k, x in v.items() if k not in skip for s in omg_strings(x, skip)]
    if isinstance(v, list):
        return [s for x in v for s in omg_strings(x, skip)]
    return [v] if isinstance(v, str) else []


def s8_omg_live(ctx, pins, second_name, cap):
    """The negative paths of `omg_files` and `mirrors` against two Tor Project services. They publish
    no OMG files, so each file must be `absent` or `failed` with a fixed reason, the level must be
    `unverified`, no text of any page may reach the result, each file costs one request with no
    retry (budget, audit lines and new connections to the proxy agree), and a mirror check on a
    site with no signed list dials nothing more. A pin is listed for one host: with no key to compare
    it must change nothing. Positive paths cannot run here (DECISIONS O-10: no reference site)."""
    n = "omg_live"
    hc = hunt_live.hc
    second = pins[second_name]
    pin = "AB" * 20  # a synthetic fingerprint of 40 hex digits
    text = policy("strict", [CANARY, second])
    text = text.replace(f'host = "{second}"\nports = [80]\n',
                        f'host = "{second}"\nports = [80]\npgp_fingerprints = ["{pin}"]\n')
    expect(n, "pin_is_in_the_policy", "pgp_fingerprints" in text)
    cfg = ctx.config("omg-live", text)
    s, _ = ctx.open("omg-live", cfg)
    hosts = [("www.torproject.org", CANARY, False), (second_name, second, True)]
    shown = {}
    note = None
    try:
        for name, addr, pinned in hosts:
            for check in ("omg_files", "mirrors"):
                tag = f"{name}_{check}"
                before = s.call("onion_status")["budget"]
                with hunt_live.Window(types.SimpleNamespace(cap=cap), s) as w:
                    v, ms = s.timed("onion_verify", {"address": addr, "checks": [check]})
                after = s.call("onion_status")["budget"]
                lines = [l for l in w._lines()[w.since:] if l.get("tool") == "onion_verify"]
                o = v.get("omg_files", {})
                files = (o.get("files") or {})
                statuses = {k: (files.get(k) or {}).get("status") for k in ("pgp", "mirrors", "canary")}
                reasons = {k: (files.get(k) or {}).get("reason") for k in ("pgp", "mirrors", "canary")}
                requested = sum(1 for x in statuses.values() if x != "not_tried")
                delta = before["requests_left"] - after["requests_left"]
                shown[tag] = {"statuses": statuses, "reasons": reasons}
                note = note or o.get("note")
                m = v.get("mirrors", {})
                expect(n, f"files_are_negative_{tag}", o.get("status") == "reported"
                       and all(x in OMG_FILE_STATUS for x in statuses.values())
                       and all(x in OMG_REASONS for x in reasons.values())
                       and o.get("level") == "unverified" and v["level"] == "unverified"
                       and files.get("pgp", {}).get("keys") == []
                       and ("omg" not in v["checks_not_run"]) == bool(o.get("complete"))
                       and ("key_continuity" not in v["checks_not_run"]) == bool(o.get("complete")),
                       statuses=statuses, reasons=reasons, level=o.get("level"), level_reason=o.get("level_reason"),
                       complete=o.get("complete"), wall_ms=ms)
                expect(n, f"key_continuity_unchanged_by_the_pin_{tag}", (o.get("key_continuity") or {}).get("pin")
                       == "no_signer" and (o.get("key_continuity") or {}).get("signers") == [],
                       pinned_host=pinned, pin_state=(o.get("key_continuity") or {}).get("pin"),
                       pins=(o.get("key_continuity") or {}).get("pins"))
                bad = [x for x in omg_strings(o) + omg_strings(m) if not OMG_CODE_RE.match(x)]
                expect(n, f"result_holds_only_codes_{tag}", not bad and m.get("note", note) is not None,
                       free_text_values=len(bad))
                # The last line of the call is the call line, found by its place: an incomplete check
                # copies the status and reason of the first fetch that gave no page onto it.
                line_problems = hc.omg_fetch_line_problems(lines, requested)
                expect(n, f"one_request_per_file_{tag}", requested >= 1 and delta == requested
                       and not line_problems,
                       files_requested=requested, budget_spent=delta, fetch_audit_lines=max(len(lines) - 1, 0),
                       call_audit_lines=min(len(lines), 1), problems=line_problems,
                       statuses=sorted({str(l.get("status")) for l in lines[:-1]}))
                if cap.ok:
                    ok = w.syns is not None and w.syns - (1 if w.canary else 0) == requested
                    expect(n, f"connections_match_requests_{tag}", ok, new_connections=w.syns,
                           canary_check_in_window=w.canary, files_requested=requested)
                if check == "mirrors":
                    expect(n, f"mirrors_not_run_without_a_signed_list_{name}", m.get("status") == "not_run"
                           and m.get("reason") == "start_not_verified" and delta == requested
                           and "mirrors" in v["checks_not_run"],
                           mirrors_status=m.get("status"), mirrors_reason=m.get("reason"), budget_spent=delta)
        # What the site answers for one of the files, and its words in the result.
        r = first(s.call("onion_fetch", {"url": f"http://{CANARY}/pgp.txt"}))
        body = r.get("content", "") if isinstance(r.get("content"), str) else ""
        v = s.call("onion_verify", {"address": CANARY, "checks": ["omg_files"]})
        runs = hc.network_text_in(json.dumps(v.get("omg_files", {})), body, n=3) if body else None
        rec(n, "no_page_text_in_the_result", "pass" if runs == 0 else ("info" if runs is None else "fail"),
            page_status=r.get("status"), page_chars=len(body), shared_three_word_runs=runs,
            note="info when the server gives no text for the file (a 404 has none), so there is nothing to "
                 "compare. The check that holds then is result_holds_only_codes")
        # A host the policy does not list: no dial at all.
        b0 = s.call("onion_status")["budget"]
        with hunt_live.Window(types.SimpleNamespace(cap=cap), s) as w:
            v = s.call("onion_verify", {"address": gen_v3(), "checks": ["mirrors"]})
        o = v.get("omg_files", {})
        st = {k: ((o.get("files") or {}).get(k) or {}).get("status") for k in ("pgp", "mirrors", "canary")}
        zero_ok = (w.syns or 0) - (1 if w.canary else 0) <= 0 if cap.ok else True
        expect(n, "unlisted_host_is_never_dialed", s.call("onion_status")["budget"] == b0
               and set(st.values()) == {"not_tried"} and o.get("level") == "unverified" and zero_ok,
               statuses=st, new_connections=w.syns, level=o.get("level"))
        v = s.call("onion_verify", {"address": "not-an-address.onion", "checks": ["omg_files", "mirrors"]})
        expect(n, "invalid_address_not_run", (v.get("omg_files") or {}).get("status") == "not_run"
               and v["level"] == "invalid", status=(v.get("omg_files") or {}).get("status"))
        rec(n, "positive_paths_not_run", "info",
            note="no live OMG reference site exists (DECISIONS O-10): a read, signed and pinned file set is "
                 "tested only against local fakes (crates/server/tests/verify_omg_stdio.rs, verify_mirrors_stdio.rs)")
        text_all = read_text(ctx.sessions[-1][1])
        lines = text_all.splitlines()
        leaks = hc.leak_hits("\n".join(lines))
        expect(n, "stderr_holds_no_address_name_or_url", not leaks, hits=leaks, lines=len(lines))
    finally:
        s.close()


def read_text(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


# ------------------------------------------------------------------ 6. audit

def s6_audit(ctx):
    n = "audit"
    for tag, path in ctx.sessions:
        if tag.startswith("hunt-"):
            continue  # hunt_live.audit checks these, with the terms of those scenarios
        text = open(path, "rb").read().decode("utf-8", "replace")
        lines = text.splitlines()
        audit = [l for l in lines if l.startswith('{"seq":')]
        hits = sorted({m.group(0)[:10] for l in lines for m in [AUDIT_LEAK_RE.search(l)] if m})
        with open(path, "rb") as f:
            v = subprocess.run(ctx.run_cmd("audit-verify", "-"), stdin=f, capture_output=True, text=True,
                               env=ctx.env(ctx.tmp))
        head = re.search(r"head ([0-9a-f]{64})", v.stdout + v.stderr)
        ok_head = ok_bad = None
        if head:
            h = head.group(1)
            with open(path, "rb") as f:
                ok_head = subprocess.run(ctx.run_cmd("audit-verify", "--head", h, "-"), stdin=f,
                                         capture_output=True, text=True, env=ctx.env(ctx.tmp)).returncode
            with open(path, "rb") as f:
                ok_bad = subprocess.run(ctx.run_cmd("audit-verify", "--head", "0" * 64, "-"), stdin=f,
                                        capture_output=True, text=True, env=ctx.env(ctx.tmp)).returncode
        expect(n, f"trail_{tag}", v.returncode == 0 and len(audit) > 3 and not hits and ok_head == 0
               and ok_bad == 1, audit_lines=len(audit), verify_exit=v.returncode, head_ok_exit=ok_head,
               wrong_head_exit=ok_bad, leak_hits=hits, stderr_lines=len(lines))


# ------------------------------------------------------------------ main

def traffic_summary(ctx):
    """How many requests this run made to the Tor Project's services: the source and page fetches that
    were dialed (the audit trails show the ones that left the server), and one canary check at the
    start of each session. The server's own canary also rechecks every 10 minutes: not counted."""
    hc = hunt_live.hc
    dialed = 0
    for _tag, path in ctx.sessions:
        with open(path, "rb") as f:
            dialed += len(hc.dialed(hc.audit_lines(f.read().decode("utf-8", "replace"))))
    rec("setup", "requests_to_tor_project_services_this_run", "info", sessions=len(ctx.sessions),
        source_and_page_requests=dialed, canary_checks_at_start=len(ctx.sessions),
        total=dialed + len(ctx.sessions),
        note="counted from the audit trails of every session of this run; the server's 10 minute canary "
             "recheck is not in the number")


def summary():
    scns = []
    for r in RESULTS:
        if r["scenario"] not in scns:
            scns.append(r["scenario"])
    print("\n| scenario | pass | fail | blocked | info |\n|---|---|---|---|---|")
    for s in scns:
        c = {k: sum(1 for r in RESULTS if r["scenario"] == s and r["status"] == k)
             for k in ("pass", "fail", "blocked", "info")}
        print(f"| {s} | {c['pass']} | {c['fail']} | {c['blocked']} | {c['info']} |")
    for r in RESULTS:
        if r["status"] in ("fail", "blocked"):
            print(f"{r['status'].upper():8} {r['scenario']}/{r['check']}")
    blocked = [r for r in RESULTS if r["status"] == "blocked"]
    unexpected = [r for r in blocked if not expected_blocked(r)]
    print(f"blocked: {len(blocked)} ({len(unexpected)} unexpected)")
    return unexpected


def expected_blocked(r):
    """Checks that cannot run today, and why: open mode (rule O-1), and the few that need a host or
    a state this run did not find."""
    key = (r["scenario"], r["check"])
    # The clearnet copy of an O-10 index could not be fetched (proxy, TLS, timeout): nothing to compare
    # with. A fetched copy that differs is a `fail` row, never this one.
    if r["scenario"] == "o10_index" and r["check"].startswith("https_copy_read_"):
        return r.get("why") == o10.CLEARNET_UNREACHABLE
    # A source with no `known_term`, or a page that does not hold it, gives no finding to grade.
    if r["scenario"] == "untrusted" and r["check"] == "grade_class_is_untrusted":
        return True
    # Two runs of a source that was never read (unreachable, or refused) have nothing clean to
    # compare. The row says `not_clean`, and it never passes.
    if r["scenario"] == "untrusted" and r["check"] == "two_clean_runs_agree_on_the_class":
        return r.get("reason") == "not_clean"
    # A person run whose canary was not reachable asked nothing, but read no source.
    if key == ("hunt_e", "person_run_asks_nothing"):
        return r.get("reason") == "could_not_look"
    # A slow network: the product skipped the second fetch of an evidence record because the call ran
    # out of time. Any other skip code is a fail, never a blocked row.
    if key == ("evidence", "record_has_both_fetches_and_a_signature"):
        return r.get("second_skipped") == "call_deadline"
    return key in EXPECTED_BLOCKED


# What the last `preflight()` saw of the clearnet list: `list_checked`, `list_unreachable` or `list_unusable`.
PREFLIGHT = {"list": None}
LIST_WARNING = ("WARNING: the Tor Project onion list page could not be read. The freshness check is "
                "skipped and the run uses the pinned hosts as they are.")
LIST_WARNING_UNUSABLE = ("WARNING: the Tor Project onion list page was read but is not the list (it has no "
                         "entries). The freshness check is skipped and the run uses the pinned hosts as they are.")


def preflight(second_pref=None):
    """What must hold before any container starts: the denylist snapshot is there, the pins agree
    with the canary the server pins, the clearnet list does not contradict a pin, and enough pinned
    services are off the denylist. If the list page cannot be fetched, or is fetched but holds no
    entries (a proxy block page), the check against it is skipped with a warning (`PREFLIGHT["list"]`
    says so). What a page proves is still enforced: another address for a pinned name, two addresses
    for one name, a page over the size cap.
    Raises RunRefused or tp.ListError."""
    pins = PINS
    denied = denylisted_names(pins)
    if pins.get("www.torproject.org") != CANARY:
        raise tp.ListError("the pinned canary is not the canary the server pins")
    page = tp.read_page_or_none(lambda u: urllib.request.urlopen(u, timeout=30, context=tp.tls_context()))
    if page is None:
        # The page is only a freshness cross-check. The allowed set is the pins, with or without it.
        PREFLIGHT["list"] = tp.LIST_UNREACHABLE
        print(LIST_WARNING, file=sys.stderr)
        listed, gone = {}, []
    else:
        listed = tp.parse(page)
        if listed:
            PREFLIGHT["list"] = tp.LIST_CHECKED
            gone = tp.check_against_pins(listed, pins)
        else:
            PREFLIGHT["list"] = tp.LIST_UNUSABLE
            print(LIST_WARNING_UNUSABLE, file=sys.stderr)
            gone = []
    prefer = [second_pref] if second_pref else [
        "onion.torproject.org", "community.torproject.org", "support.torproject.org",
        "onionservices.torproject.org", "spec.torproject.org"]
    second_name = next((k for k in prefer if k in pins and k not in denied and pins[k] != CANARY), None)
    parallel_names = [k for k in ("community.torproject.org", "support.torproject.org",
                                  "onionservices.torproject.org", "spec.torproject.org",
                                  "research.torproject.org", "metrics.torproject.org",
                                  "gitlab.torproject.org") if k in pins and k not in denied
                      and k != second_name][:5]
    if second_name is None or len(parallel_names) < 5:
        raise tp.ListError("not enough pinned services off the denylist")
    tp.require_pinned([second_name] + parallel_names, pins)
    return pins, denied, listed, gone, second_name, parallel_names


def list_row_status(state, pins, gone):
    """`pass` only when the page was read and covers at least one pin. A page that parses but lists none
    of the pins (all of them `gone`) checked nothing: `info`."""
    return "pass" if state == tp.LIST_CHECKED and len(gone) < len(pins) else "info"


def rec_list_read(listed, pins, gone, second_name):
    """The `setup` row at the head of a run: it always carries `preflight`, so a reader sees at once
    whether the list page was checked (`list_checked`, a pass) or not (`list_unreachable` or
    `list_unusable`, info). When it was not, the row holds `pins_sha256`: a drift of the pins shows."""
    extra = {"pins_sha256": tp.pins_digest()} if PREFLIGHT["list"] in tp.LIST_NOT_CHECKED else {}
    rec("setup", "tor_project_list_read", list_row_status(PREFLIGHT["list"], pins, gone),
        preflight=PREFLIGHT["list"], **extra, listed=len(listed), pinned=len(pins),
        pinned_not_listed_now=len(gone), second_service=second_name)


def load_untrusted_or_refuse():
    """The sources of the operator file and the policy text of the run. The file is gitignored: the
    repo holds no real address. A missing or bad file, or a host that the policy does not list, is a
    typed refusal (exit 2) that names no host."""
    try:
        return o10.oc.load_untrusted(os.path.join(REPO, "config", "untrusted-live.toml"), REPO)
    except o10.oc.UntrustedConfigError as e:
        raise RunRefused(f"untrusted_config:{e.code}")


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compose", help="JSON list: docker compose -p P -f ... (no subcommand)")
    ap.add_argument("--tmp")
    ap.add_argument("--preflight", action="store_true", help="check the preconditions and stop")
    ap.add_argument("--out")
    ap.add_argument("--blocked-file", help="receives the number of blocked checks")
    ap.add_argument("--second-name", default=None, help="a pinned name; default: the first one off the denylist")
    ap.add_argument("--only", default="strict,discover,search,resilience,cert,hunt,evidence,omg_live,o10,tls_onion,audit",
                    help="comma list. `hunt` is all of the hunt scenarios, or name some: "
                         + ",".join("hunt_" + x for x in hunt_live.SCENARIOS))
    ap.add_argument("--pcap-image", default="", help="image with tcpdump: per-scenario capture windows")
    ap.add_argument("--mcp-ip", default="10.199.78.3")
    ap.add_argument("--arti-ip", default="10.199.78.2")
    a = ap.parse_args()
    if os.environ.get("ONION_LIVE") != "1":
        print("refusing to run: set ONION_LIVE=1 (this suite uses the Tor network)", file=sys.stderr)
        return 2
    if a.preflight:
        try:
            if "untrusted" in a.only.split(","):
                load_untrusted_or_refuse()
            pins, denied, listed, gone, _, _ = preflight(a.second_name)
            denied_tp = denied_tor_project(listed, pins)
        except (RunRefused, tp.ListError, OSError) as e:
            print(f"refusing to run: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        if PREFLIGHT["list"] in tp.LIST_NOT_CHECKED:
            print(f"preflight: {PREFLIGHT['list']} (pins used as they are, denylist snapshot present)")
            print(f"  pins file sha256 (first 16): {tp.pins_digest()}")
        else:
            print("preflight: ok (pins agree with the list, denylist snapshot present)")
        print(f"  listed *.torproject.org services: {len(listed)}, pinned: {len(pins)}")
        print(f"  listed but not pinned: {sorted(set(listed) - set(pins))}")
        print(f"  pinned and on the denylist snapshot now: {sorted(denied)}")
        print(f"  listed, not pinned, on the denylist snapshot now: {sorted(denied_tp)}")
        return 0
    if not (a.compose and a.tmp):
        ap.error("--compose and --tmp are required")
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    ctx = Ctx(a)
    if a.out:
        OUT = open(a.out, "w")
    only = a.only.split(",")
    global UNTRUSTED_RUN
    UNTRUSTED_RUN = "untrusted" in only

    try:
        untrusted = load_untrusted_or_refuse() if "untrusted" in only else None
        pins, denied, listed, gone, second_name, parallel_names = preflight(a.second_name)
        extra = tp.load_extra_pins()
        EXTRA_ADDRS.update(v[0] for v in extra.values())
    except (RunRefused, tp.ListError, OSError) as e:
        print(f"refusing to run: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    second = pins[second_name]
    rec_list_read(listed, pins, gone, second_name)
    rec("setup", "denylist_snapshot_age", "info", age_days=snapshot_age_days(),
        note="each copy for a run is dated one hour ago, so the server does not report it as stale")
    rec("setup", "tor_project_services_on_the_denylist", "info", count=len(denied), names=sorted(denied),
        note="pinned names that are on the denylist now: the server refuses them, so they are not used")
    steps = [
        ("strict", lambda: s1_strict(ctx)),
        ("discover", lambda: s2_discover(ctx, second)),
        ("search", lambda: s3_search(ctx)),
        ("resilience", lambda: s5_resilience(ctx, {k: pins[k] for k in parallel_names})),
        ("cert", lambda: s7_cert(ctx, pins, [second_name] + parallel_names[:2])),
        ("evidence", lambda: s7_evidence(ctx)),
        ("omg_live", lambda: s8_omg_live(ctx, pins, second_name, omg_cap)),
    ]
    omg_cap = hunt_live.Capture(json.loads(a.compose)[3] if a.compose else None, a.pcap_image, a.mcp_ip, a.arti_ip)
    rec("open_mode", "not_run", "blocked", why="rule O-1: open mode is never enabled against the live network")
    for name, fn in steps:
        if name in only:
            try:
                fn()
            except Exception as e:  # a hang or a closed server is a failure, with the cause
                rec(name, "scenario_error", "fail", error=error_text(e))
    if "o10" in only or "tls_onion" in only or untrusted:
        ns = types.SimpleNamespace(ctx=ctx, cap=omg_cap, Window=hunt_live.Window, hc=hunt_live.hc,
                                   read=hunt_live.read)
        if "o10" in only:
            for fn in (lambda: o10.scn_index(sys.modules[__name__], ns, extra),
                       lambda: o10.scn_omg(sys.modules[__name__], ns, extra)):
                try:
                    fn()
                except Exception as e:
                    rec("o10", "scenario_error", "fail", error=error_text(e))
        if "tls_onion" in only:
            try:
                o10.scn_tls(sys.modules[__name__], ns, extra)
            except Exception as e:
                rec("tls_onion", "scenario_error", "fail", error=error_text(e))
        if untrusted:
            try:
                o10.scn_untrusted(sys.modules[__name__], ns, untrusted[0], untrusted[1])
                o10.scan_untrusted_logs(sys.modules[__name__], ctx, untrusted[0])
            except Exception as e:
                rec("untrusted", "scenario_error", "fail", error=error_text(e))
    hunt_only = {x for x in hunt_live.SCENARIOS if "hunt" in only or "hunt_" + x in only}
    if hunt_only:
        # One Tor Project service on the denylist snapshot, allowlisted only to show it is refused.
        denied_tp = denied_tor_project(listed, pins)
        pick = next(iter(denied_tp.items()), None)
        DENIED_TP_ADDRS.update([pick[1]] if pick else [])
        rec("setup", "tor_project_service_for_the_refusal_path", "pass" if pick else "info",
            available=len(denied_tp), note="a listed, unpinned Tor Project service whose address is on the "
            "denylist snapshot now. Only the server's refusal of it is tested: it is never dialed.")
        cap = hunt_live.Capture(a.compose and json.loads(a.compose)[3], a.pcap_image, a.mcp_ip, a.arti_ip)
        h = hunt_live.H(sys.modules[__name__], ctx, cap, pins, second_name, parallel_names, pick)
        try:
            hunt_live.run(h, hunt_only)
            hunt_live.audit(h)
        except Exception as e:
            rec("hunt", "scenario_error", "fail", error=error_text(e))
        finally:
            if cap.ok:
                subprocess.run(["docker", "rm", "-f", cap.NAME], capture_output=True)
    if "audit" in only:
        try:
            s6_audit(ctx)
        except Exception as e:
            rec("audit", "scenario_error", "fail", error=error_text(e))
    traffic_summary(ctx)
    unexpected = summary()
    if a.blocked_file:
        with open(a.blocked_file, "w") as f:
            f.write(str(sum(1 for r in RESULTS if r["status"] == "blocked")))
    return 1 if unexpected or any(r["status"] == "fail" for r in RESULTS) else 0


if __name__ == "__main__":
    sys.exit(main())
