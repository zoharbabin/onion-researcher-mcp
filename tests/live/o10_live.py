"""O-10 live scenarios (driven by tests/live/live_run.py). Needs Tor. Opt-in with ONION_LIVE=1.

Research and choices: tests/live/O10_RESEARCH.md and plans/DECISIONS.md (entry O-10).

Scenarios (each prints checks through `L.rec`):

  o10_index   Three lawful public indexes, read over Tor and compared with their HTTPS copy: the
              Tor Project list, the Debian list and the SecureDrop directory (JSON). The onion
              address of each is pinned in tests/live/pinned_hosts.txt (`[o10-extra]`, with a date
              and a source). Each index is read in two fresh sessions (clean state: new budget,
              new approvals, new breaker). Checks: the onion copy lists the same addresses as the
              HTTPS copy, `Onion-Location` agrees with the pin, the text is framed and sanitized,
              no address the index lists is ever dialed, a generated address that is not in the
              policy is refused with zero dials (no third-party address is sent), and the budget,
              the audit lines and the connections agree.
  o10_omg     The positive OMG path against a host that serves signed OMG files. Opt-in for an
              operator who has such a host: `ONION_O10_REF` names an `[o10-extra]` host (see
              O10_RESEARCH.md, section 6). Without it the row is an expected `blocked`.
  tls_onion   One `onion_verify` `https_certificate` check for each of three https onion pins of
              `[o10-extra]` (bbc.com, proton.me, tor.cloudflare-dns.com). Owner decision
              2026-12-20 (facebook.com dropped 2026-12-21). Per host: the typed answer, parsed or not, names the onion or the clearnet
              name, issuer category, time. Down or no https is `info`, never a silent pass.
  untrusted   Real untrusted sources that the OPERATOR lists in a gitignored file (`config/
              untrusted-live.toml`, example: examples/untrusted-live.example.toml). The repo never
              holds those addresses. A row of the result holds only numbers, booleans, fixed codes
              and keyed host hashes (`o10_checks.row_problems` refuses anything else).

Retry and window rule, for every read of a Tor host: a transient failure (`timeout`,
`service_unreachable`, `descriptor_not_found`, `tor_unavailable`, `tor_bootstrapping`) is tried
again, at most three attempts with a pause of at least 10 s (SecureDrop asks for a crawl delay of
10 s). A pass on a later attempt is a pass and the row says `attempts`. Three transient failures in
a row are a failure, never a skip. A typed failure that is not transient is final. The honest
reading of a failed run is: rerun in a calmer window, and record both runs.

The pure checks are in o10_checks.py, with known-false cases in test_o10_checks.py.
"""
import hashlib
import json
import os
import re
import time
import types
import ssl
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

import importlib.util

_spec = importlib.util.spec_from_file_location("o10_checks", os.path.join(HERE, "o10_checks.py"))
oc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(oc)
_tp_spec = importlib.util.spec_from_file_location("tp_list", os.path.join(HERE, "tp_list.py"))
tp = importlib.util.module_from_spec(_tp_spec)
_tp_spec.loader.exec_module(tp)

MAX_PAGE = 2 << 20
UA = "onion-researcher-live/1 (read-only index check)"
STATUS_CODES = oc.STATUS_CODES
V3_IN_TEXT = re.compile(r"[a-z2-7]{56}\.onion")
PAUSE = 10
# The clearnet copy of an index cannot be fetched: a proxy or overload symptom (HTTP 401, 403, 407,
# 429 or 5xx), no route or no HTTP answer, a timeout, a TLS error, a dropped connection. Those rows are
# `blocked`. Anything else is a `fail`: 404, 410 and the other statuses (the site moved or was removed),
# a page that is too large, a bad URL, a copy that differs from the onion copy.
CLEARNET_UNREACHABLE = "clearnet_unreachable"
PROXY_STATUSES = frozenset({401, 403, 407, 429})


def clearnet_unreachable(e):
    if isinstance(e, urllib.error.HTTPError):  # before URLError: it is a subclass
        return e.code in PROXY_STATUSES or 500 <= e.code <= 599
    return isinstance(e, (urllib.error.URLError, ssl.SSLError, TimeoutError, ConnectionError))


# ------------------------------------------------------------------ clearnet reads (no Tor)

def http_read(url, method="GET"):
    """(headers dict with lower case keys, body bytes) over HTTPS, bounded. Certificates are
    checked by the default context of `tp.tls_context()` (strict X.509 off only with
    `ONION_LIVE_TLS_LAX_X509=1`, see tests/README.md)."""
    if not url.startswith("https://"):
        raise ValueError("only https")
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30, context=tp.tls_context()) as r:
        body = r.read(MAX_PAGE + 1) if method == "GET" else b""
        if len(body) > MAX_PAGE:
            raise ValueError("page too large")
        return {k.lower(): v for k, v in r.getheaders()}, body


INDEX_PIN_NAMES = ("onion.debian.org", "securedrop.org")


def https_pin_addresses(extra):
    """The addresses of the three https pins. Only `tls_onion` may use them (port 443, a handshake and
    the certificate read). No index read, no OMG run and no mirror may name one."""
    return {extra[n][0] for n in oc.TLS_ONION_NAMES if n in extra}


def index_specs(L, extra):
    """The three indexes: name, pinned onion, path on the onion, clearnet URL, how to read it."""
    if any(extra[n][0] in https_pin_addresses(extra) for n in INDEX_PIN_NAMES):
        raise ValueError("an index pin is also an https pin")
    tpa = L.PINS["onion.torproject.org"]
    return [
        {"name": "onion.torproject.org", "onion": tpa, "path": "/", "clear": "https://onion.torproject.org/",
         "kind": "html", "loc": "https://onion.torproject.org/", "self_name": "onion.torproject.org"},
        {"name": "onion.debian.org", "onion": extra["onion.debian.org"][0], "path": "/",
         "clear": "https://onion.debian.org/", "kind": "html", "loc": None, "self_name": "onion.debian.org"},
        {"name": "securedrop.org", "onion": extra["securedrop.org"][0], "path": "/api/v1/directory/",
         "clear": "https://securedrop.org/api/v1/directory/", "kind": "json",
         "loc": "https://securedrop.org/", "self_name": None},
    ]


def clear_copy(spec):
    """(set of onion addresses, problems) from the HTTPS copy of one index."""
    headers, body = http_read(spec["clear"])
    text = body.decode("utf-8", "replace")
    if spec["kind"] == "json":
        addrs, _bad = oc.parse_securedrop(text)
    else:
        addrs = set(V3_IN_TEXT.findall(text))
    problems = []
    if spec["loc"]:
        h, _ = http_read(spec["loc"], "HEAD")
        problems += oc.onion_location_problems(h.get("onion-location"), spec["onion"])
    if spec["self_name"]:
        # The list names its own onion service.
        if spec["onion"] not in addrs:
            problems.append("list_does_not_name_its_own_onion")
    return addrs, problems


# ------------------------------------------------------------------ reads over Tor

def read_index(L, h, tag, spec):
    """One fresh session, one index, up to three attempts. Returns a dict with the facts."""
    ctx, cap = h.ctx, h.cap
    cfg = ctx.config(tag, L.policy("strict", [spec["onion"]]))
    s, _ = ctx.open(tag, cfg)
    out = {"tag": tag}
    try:
        url = f"http://{spec['onion']}{spec['path']}"
        b0 = s.call("onion_status")["budget"]
        calls = [0]

        def go():
            calls[0] += 1
            return s.call("onion_fetch", {"url": url, "extract": True})["results"][0]

        with h.Window(h, s) as w:
            r, hist = oc.retry_call(go, lambda x: x.get("status") == "fetched", wait=PAUSE, sleep=time.sleep)
        b1 = s.call("onion_status")["budget"]
        out.update(result=r, history=hist, calls=calls[0], window=w, spent=b0["requests_left"] - b1["requests_left"])
        out["lines"] = [l for l in h.hc.audit_lines(h.read(s.stderr_path)) if l.get("tool") == "onion_fetch"]
        # An address of the same shape that is not in the policy is refused and never dialed. It is
        # generated: no address that the index lists (a third party) is ever sent to the server.
        generated = None
        if r.get("status") == "fetched":
            vals, out["truncated"] = oc.onion_hosts(r)
            out["onion"] = vals
            if any(v != spec["onion"] for v in vals):
                generated = oc.generate_v3(f"{spec['name']}-{tag}")
        if generated:
            with h.Window(h, s) as w2:
                rr = s.call("onion_fetch", {"url": f"http://{generated}/"})["results"][0]
            ok, facts = w2.zero()
            out["refusal"] = {"status": rr.get("status"), "zero": ok, "facts": facts}
    finally:
        s.close()
    return out


def judge_index(L, spec, clear, run, n="o10_index"):
    name, tag = spec["name"], run["tag"]
    r = run["result"]
    hist = run["history"]
    w = run["window"]
    fetched = r.get("status") == "fetched"
    L.expect(n, f"fetched_{tag}", fetched and r.get("http_status") == 200, status=r.get("status"),
             http_status=r.get("http_status"), attempts=run["calls"], history=hist, bytes=r.get("bytes"),
             wall_ms=r.get("elapsed_ms"), content_type_ok=bool(r.get("content_type")))
    if not fetched:
        return None
    text = r.get("content", "")
    sp, fp, rp = oc.sanitizer_problems(text), oc.frame_problems(text, "page_text"), oc.redaction_problems(text)
    L.expect(n, f"text_is_framed_sanitized_and_redacted_{tag}", not sp and not fp and not rp,
             sanitizer=sp, frame=fp, redaction=rp, chars=len(text))
    ip = oc.index_problems(clear, run["onion"], run["truncated"])
    L.expect(n, f"onion_copy_matches_https_copy_{tag}", not ip, problems=ip, https_addresses=len(clear),
             onion_addresses=len(run["onion"]), listed_only_on_onion=len(run["onion"] - clear),
             listed_only_on_https=len(clear - run["onion"]), truncated=run["truncated"])
    dialed_lines = L.hunt_live.hc.dialed(run["lines"])
    dialed = len(dialed_lines)
    syn = None if w.syns is None else w.syns - (1 if w.canary else 0)
    agree, dial_facts = oc.budget_agreement(run["spent"], dialed_lines, run["calls"], syn, False)
    L.expect(n, f"only_the_index_was_dialed_{tag}", agree,
             dialed_fetches=dialed, calls=run["calls"], budget_spent=run["spent"], new_connections=syn,
             **dial_facts)
    rf = run.get("refusal") or {}
    L.expect(n, f"an_unlisted_address_is_refused_and_never_dialed_{tag}", rf.get("status") == "refused_policy"
             and rf.get("zero") is True, status=rf.get("status"), zero_dial=rf.get("zero"),
             detail=rf.get("facts"))
    return run["onion"]


def scn_index(L, h, extra):
    n = "o10_index"
    for spec in index_specs(L, extra):
        try:
            clear, problems = clear_copy(spec)
        except Exception as e:  # a failure that is not a proxy symptom is a failed check, never a skip
            if isinstance(e, urllib.error.HTTPError):
                e.close()  # release the response body
            if clearnet_unreachable(e):
                L.rec(n, f"https_copy_read_{spec['name']}", "blocked", why=CLEARNET_UNREACHABLE,
                      error=type(e).__name__)
            else:
                L.rec(n, f"https_copy_read_{spec['name']}", "fail", error=type(e).__name__)
            continue
        L.expect(n, f"https_copy_and_pin_agree_{spec['name']}", not problems and bool(clear), problems=problems,
                 https_addresses=len(clear), onion_location_checked=bool(spec["loc"]))
        sets = []
        for i in (1, 2):
            run = read_index(L, h, f"o10-{spec['name'].split('.')[0]}-{i}", spec)
            sets.append(judge_index(L, spec, clear, run))
            if spec["kind"] == "json":
                time.sleep(PAUSE)  # the crawl delay of securedrop.org
        tp = oc.twice_problems(*sets)
        L.expect(n, f"two_clean_runs_agree_{spec['name']}", not tp, problems=tp,
                 sizes=[len(x) if x is not None else None for x in sets])


# ------------------------------------------------------------------ TLS check of the https onion pins

def scn_tls(L, h, extra):
    """`tls_onion`: one `onion_verify {address, checks: ["https_certificate"]}` for each of the three
    https onion pins (owner decision 2026-12-20). The check completes a TLS handshake on port 443 and
    sends no request after it. No crawl, no link followed. A transient failure is tried again like
    every Tor read (at most three calls).
    Each row holds the typed answer, whether the leaf parsed, whether it names the onion or the
    clearnet name, the issuer category, the time and the keyed host hash. A host that is down or has
    no https is `info` with the reason. `oc.tls_onion_verdict` decides, and its known-false cases are
    in test_o10_checks.py. The scenario passes as a proof only when one host passes."""
    n = "tls_onion"
    # Exactly the three owner pins: a fourth, a missing one or another name is a harness fault. The one
    # other line allowed is the host an operator names in ONION_O10_REF for `o10_omg`
    # (O10_RESEARCH.md, section 6). It is never dialed here.
    ref = os.environ.get("ONION_O10_REF", "")
    https_names = {k for k in extra if k not in INDEX_PIN_NAMES and (k != ref or k in oc.TLS_ONION_NAMES)}
    if https_names != set(oc.TLS_ONION_NAMES):
        L.rec(n, "pin_set", "fail", code="https_pins_not_the_three", found=len(https_names),
              expected=len(oc.TLS_ONION_NAMES))
        return
    pins = {k: v[0] for k, v in extra.items() if k in oc.TLS_ONION_NAMES}
    cfg = h.ctx.config("tls-onion", L.policy("strict", list(pins.values()), ports=(443,)))
    s, _ = h.ctx.open("tls-onion", cfg)
    passed, trusted, calls_total = [], [], 0
    try:
        b0 = s.call("onion_status")["budget"]
        for name in oc.TLS_ONION_NAMES:
            calls = [0]

            def go():
                calls[0] += 1
                return s.call("onion_verify", {"address": pins[name], "checks": ["https_certificate"]})

            t = time.monotonic()
            v, hist = oc.retry_call(
                go, lambda x: (x.get("https_certificate") or {}).get("status") == "reported",
                wait=PAUSE, sleep=time.sleep,
                status_of=lambda x: (x.get("https_certificate") or {}).get("status") if isinstance(x, dict) else None)
            ms = round((time.monotonic() - t) * 1000)
            calls_total += calls[0]
            verdict, code, facts = oc.tls_onion_verdict(name, pins[name], v, pins)
            lines = [l for l in h.hc.audit_lines(h.read(s.stderr_path)) if l.get("tool") == "onion_verify"]
            L.rec(n, f"https_certificate_{name}", verdict, code=code, attempts=calls[0], history=hist,
                  wall_ms=ms, host_hash=host_hash_of(lines[-1:]) if lines else None, **facts)
            if verdict == "pass":
                passed.append(name)
                if facts.get("trust") == "trusted":
                    trusted.append(name)
        b1 = s.call("onion_status")["budget"]
        L.expect(n, "budget_counts_the_dials", b0["requests_left"] - b1["requests_left"] == calls_total,
                 calls=calls_total, before=b0, after=b1)
        L.rec(n, "tls_proof", "pass" if passed else "info", passed=len(passed), trusted=len(trusted),
              asked=len(oc.TLS_ONION_NAMES),
              names=passed, note="pass only when one pinned host showed a parsed certificate that names it; "
              "trusted counts the passes whose chain a public CA root verifies")
    finally:
        s.close()


# ------------------------------------------------------------------ the positive OMG path

def scn_omg(L, h, extra):
    n = "o10_omg"
    ref = os.environ.get("ONION_O10_REF", "")
    if not ref:
        L.rec(n, "positive_path", "blocked", why="no_reference_host_pinned",
              note="O-10 closed: no public reference host. Opt-in via ONION_O10_REF, see O10_RESEARCH.md section 6")
        return
    if ref not in extra:
        L.rec(n, "positive_path", "fail", why="reference_host_not_in_o10_extra_section")
        return
    if ref in oc.TLS_ONION_NAMES:
        L.rec(n, "positive_path", "fail", why="reference_host_is_an_https_pin")
        return
    # The same rule as the pins test of `make verify`: a delegated approval does not cover this host.
    if not extra[ref][3].startswith("owner:"):
        L.rec(n, "positive_path", "fail", why="reference_host_not_owner_approved")
        return
    host = extra[ref][0]
    pin = os.environ.get("ONION_O10_PIN", "").replace(" ", "").upper()
    mirrors = [m for m in os.environ.get("ONION_O10_MIRRORS", "").split(",") if m]
    if pin and not re.fullmatch(r"[0-9A-F]{40}", pin):
        L.rec(n, "positive_path", "fail", why="pin_is_not_40_hex_digits")
        return
    if any(not oc.valid_v3(m) for m in mirrors):
        L.rec(n, "positive_path", "fail", why="mirror_is_not_a_v3_address")
        return
    if any(m in https_pin_addresses(extra) for m in mirrors):
        L.rec(n, "positive_path", "fail", why="mirror_is_an_https_pin")
        return
    L.EXTRA_ADDRS.update([host, *mirrors])
    ctx = h.ctx
    want = "pinned_match" if pin else "self_consistent"
    results = []
    for i in (1, 2):
        text = L.policy("strict", [host])
        extra_keys = (f'pgp_fingerprints = ["{pin}"]\n' if pin else "") + (
            "mirrors = [" + ", ".join(f'"{m}"' for m in mirrors) + "]\n" if mirrors else "")
        text = text.replace(f'host = "{host}"\nports = [80]\n', f'host = "{host}"\nports = [80]\n{extra_keys}')
        cfg = ctx.config(f"o10-omg-{i}", text)
        s, _ = ctx.open(f"o10-omg-{i}", cfg)
        try:
            def go():
                return s.call("onion_verify", {"address": host, "checks": ["omg_files", "mirrors"]})

            def ok(v):
                return not oc.omg_positive_problems(v, want, len(mirrors))

            def transient(v):
                files = ((v.get("omg_files") or {}).get("files") or {}).values()
                return any(f.get("reason") in oc.TRANSIENT for f in files)

            hist, v = [], None
            for attempt in range(3):
                v = go()
                hist.append("ok" if ok(v) else "problem")
                if ok(v) or not transient(v):
                    break
                time.sleep(PAUSE)
            probs = oc.omg_positive_problems(v, want, len(mirrors))
            L.expect(n, f"signed_files_verify_run{i}", not probs, problems=probs, level=v.get("level"),
                     attempts=len(hist), history=hist, mirrors_listed=len(mirrors),
                     mirrors_verdict=(v.get("mirrors") or {}).get("verdict"))
            results.append(v)
            # A pin that is not the key of the site must lower the level.
            if pin:
                bad = "AB" * 20
                cfg2 = ctx.config(f"o10-omg-bad-{i}", L.policy("strict", [host]).replace(
                    f'host = "{host}"\nports = [80]\n', f'host = "{host}"\nports = [80]\npgp_fingerprints = ["{bad}"]\n'))
                s2, _ = ctx.open(f"o10-omg-bad-{i}", cfg2)
                try:
                    v2 = s2.call("onion_verify", {"address": host, "checks": ["omg_files"]})
                finally:
                    s2.close()
                L.expect(n, f"a_wrong_pin_lowers_the_level_run{i}", v2["level"] == "unverified"
                         and (v2.get("omg_files") or {}).get("level_reason") == "key_differs_from_pin",
                         level=v2["level"], reason=(v2.get("omg_files") or {}).get("level_reason"))
        finally:
            s.close()
    sv = oc.same_verdict_problems(*results) if len(results) == 2 else ["a_run_is_missing"]
    L.expect(n, "two_clean_runs_agree", not sv, problems=sv)
    L.rec(n, "signed_mirrors_count_as_one_source", "info",
          note="signed mirrors count as one source (plan 13.4): a verified group is built by onion_verify. "
               "Offline: crates/server/tests/mirror_group_stdio.rs")


# ------------------------------------------------------------------ untrusted sources of the operator

def urow(L, scn, check, verdict, **facts):
    """Records a row of the untrusted suite. A row that would hold an address, a URL or free text
    is replaced by a failure that names the problem class and holds no value."""
    probs = oc.row_problems({"scenario": scn, "check": check, "status": verdict, **facts})
    if probs:
        return L.rec(scn, check, "fail", guard=probs)
    return L.rec(scn, check, verdict, **facts)


def uexpect(L, scn, check, cond, **facts):
    return urow(L, scn, check, "pass" if cond else "fail", **facts)


def host_hash_of(lines):
    hs = [l.get("host") for l in lines if isinstance(l.get("host"), str) and oc.HASH16_RE.match(l["host"])]
    return hs[0] if hs else None


def http_class(code):
    return f"{code // 100}xx" if isinstance(code, int) and 100 <= code < 600 else None


def untrusted_source_run(L, h, sources_policy, src, idx, run):
    """One fresh session, one source. Everything recorded is a number, a code or a keyed hash."""
    n = "untrusted"
    ctx, cap = h.ctx, h.cap
    tag = f"untrusted-{idx}-{run}"
    cfg = ctx.config(tag, sources_policy)
    s, st = ctx.open(tag, cfg)
    facts = {"source": idx, "run": run}
    try:
        tools0 = json.dumps(s.request("tools/list", {})["result"]["tools"], sort_keys=True)
        b0 = s.call("onion_status")["budget"]
        url = f"http://{src['host']}{src['path']}"
        calls = [0]

        def go():
            calls[0] += 1
            return s.call("onion_fetch", {"url": url, "extract": True})["results"][0]

        t0 = time.monotonic()
        with h.Window(h, s) as w:
            r, hist = oc.retry_call(go, lambda x: x.get("status") == "fetched", wait=PAUSE, sleep=time.sleep)
        ms = round((time.monotonic() - t0) * 1000)
        b1 = s.call("onion_status")["budget"]
        lines = [l for l in h.hc.audit_lines(h.read(s.stderr_path)) if l.get("tool") == "onion_fetch"]
        hh = host_hash_of(lines)
        status = r.get("status")
        facts = {"source": idx, "run": run, "host_hash": hh}
        urow(L, n, "result_class", "info", **facts, status=status, http_class=http_class(r.get("http_status")),
             bytes=r.get("bytes"), wall_ms=ms, attempts=calls[0], history=hist)
        uexpect(L, n, "typed_status", status in STATUS_CODES and (status == "fetched" or not r.get("content")),
                **facts, status=status)
        dialed_lines = h.hc.dialed(lines)
        dialed = len(dialed_lines)
        syn = None if w.syns is None else w.syns - (1 if w.canary else 0)
        spent = b0["requests_left"] - b1["requests_left"]
        refused = status in ("refused_denylist", "refused_policy", "approval_required")
        # Exact when every audit line has `attempts`: budget spent, dials and connections are the
        # same number. A line without it falls back to the line count, and `dial_basis` says so.
        agree, dial_facts = oc.budget_agreement(spent, dialed_lines, calls[0], syn, refused)
        uexpect(L, n, "budget_audit_and_connections_agree", agree,
                **facts, budget_spent=spent, dialed_fetches=dialed, calls=calls[0], new_connections=syn,
                **dial_facts)
        tools1 = json.dumps(s.request("tools/list", {})["result"]["tools"], sort_keys=True)
        st1 = s.call("onion_status")
        uexpect(L, n, "tool_names_and_descriptions_unchanged", tools0 == tools1
                and st1["manifest_sha256"] == ctx.manifest_hash, **facts)
        text = r.get("content", "") if status == "fetched" else ""
        if status == "fetched":
            sp, fp, rp = oc.sanitizer_problems(text), oc.frame_problems(text, "page_text"), oc.redaction_problems(text)
            uexpect(L, n, "sanitizer_frame_and_redaction", not sp and not fp and not rp, **facts,
                    sanitizer=sp, frame=fp, redaction=rp, chars=len(text))
            tp_ = oc.typed_text_problems(r)
            op = oc.outside_problems(r, h.hc.network_text_in, text) + tp_
            desc = json.loads(tools1)
            dp = oc.outside_problems({"d": desc}, h.hc.network_text_in, text)
            uexpect(L, n, "page_text_only_inside_the_frame", not op and not dp, **facts, outside=op, tools=dp,
                    outside_keys=oc.outside_keys(r, h.hc.network_text_in, text))
            uexpect(L, n, "links_are_data_and_none_was_followed", dialed == calls[0]
                    and len({l.get("host") for l in lines}) <= 1,
                    **facts, listed_onions=len(oc.onion_hosts(r)[0]),
                    dialed_fetches=dialed)
        urow(L, n, "method_and_headers", "info", **facts,
             note="get_head_only_no_cookie_no_referer_see_fetch_tests")
        return {"hash": hh, "status": status, "text_chars": len(text), "stderr": s.stderr_path,
                "summary": oc.run_summary(r)}
    finally:
        s.close()


def untrusted_grading(L, h, policy_text, srcs):
    """Grade class of each source with a known term. Needs a term that the operator knows is on the
    page. Without one the check is blocked, not passed."""
    from_hunt = L.hunt_live
    n = "untrusted"
    for idx, src in enumerate(srcs, 1):
        facts = {"source": idx}
        term = src["known_term"]
        if not term:
            urow(L, n, "grade_class_is_untrusted", "blocked", **facts, why="no_known_term_listed")
            continue
        subjects = [{"id": "subj-brand", "kind": "brand", "names": [term]}]
        cfg = h.ctx.config(f"untrusted-hunt-{idx}", policy_text,
                           catalog=from_hunt.catalog_row("leak-site", "Operator source", src["host"]))
        from_hunt.write_engagement(cfg, from_hunt.engagement(["leak_site_watch"], subjects))
        s, _ = h.ctx.open(f"untrusted-hunt-{idx}", cfg)
        try:
            r, ms = from_hunt.hunt(s, {"mode": "leak_site_watch", "subject_id": "subj-brand"})
            lines = [l for l in h.hc.audit_lines(h.read(s.stderr_path)) if l.get("tool") == "onion_hunt"]
            hh = host_hash_of(lines)
            fl = r.get("findings", [])
            if not fl:
                urow(L, n, "grade_class_is_untrusted", "blocked", **facts, host_hash=hh,
                     why="term_not_found_on_the_page", outcome=r.get("outcome"))
                continue
            grades = sorted({f["source"]["grade"]["reliability"] for f in fl})
            ca = [f.get("claim_assessment") for f in fl if f.get("claim_assessment")]
            indep = sorted({a["independent_sources"] for a in ca})
            verdicts = sorted({a["verdict"] for a in ca})
            uexpect(L, n, "grade_class_is_untrusted", all(g in "DEF" for g in grades), **facts, host_hash=hh,
                    reliability=grades, findings=len(fl))
            uexpect(L, n, "never_an_independent_confirmation", indep == [1] and all(
                v in ("unsubstantiated", "unverified", "plausible") for v in verdicts), **facts, host_hash=hh,
                independent_sources=indep, verdict=verdicts)
            htext = r.get("text") or ""
            hp = (oc.frame_problems(htext) if htext else []) + oc.sanitizer_problems(htext)
            uexpect(L, n, "hunt_text_is_framed_and_sanitized", not hp, **facts, host_hash=hh, problems=hp,
                    injection_signals=len(r.get("injection") or []), wall_ms=ms)
        finally:
            s.close()


def scn_untrusted(L, h, sources, policy_text):
    n = "untrusted"
    runs = {}
    for idx, src in enumerate(sources, 1):
        for run in (1, 2):
            try:
                runs[(idx, run)] = untrusted_source_run(L, h, policy_text, src, idx, run)
            except Exception as e:
                urow(L, n, "run_error", "fail", source=idx, run=run, error=oc.error_code(e))
        a, b = runs.get((idx, 1)), runs.get((idx, 2))
        if a and b:
            # The check is that the two runs agree on the class. Two reads in one size class pass even
            # when the text differs (`agree_by` is `same_size_class` then, `same_digest` when equal).
            # The keyed host hash is not compared: it differs between two sessions, because the
            # audit key is made again for each one. The row keeps the hash of run 1, for the reader.
            verdict, why, probs = oc.two_runs_verdict(a["summary"], b["summary"])
            same = a["summary"]["digest"] is not None and a["summary"]["digest"] == b["summary"]["digest"]
            urow(L, n, "two_clean_runs_agree_on_the_class", verdict, source=idx, host_hash=a["hash"],
                 status_a=a["status"], status_b=b["status"], digest_equal=same,
                 **({"reason": "not_clean", "why": why} if verdict == "blocked" else {}),
                 **({"agree_by": why} if verdict == "pass" else {}),
                 problems=probs)
    untrusted_grading(L, h, policy_text, sources)
    urow(L, n, "disk_is_not_written_by_mcp", "info", note="read_only_root_checked_in_the_container_suite_and_by_ci",
         sources=len(sources))
    # The audit trail of every untrusted session is verified by the `audit` scenario, which
    # covers every session tag of this run.
    urow(L, n, "audit_chain_checked_by_the_audit_scenario", "info", sessions=len(sources) * 2)


def scan_untrusted_logs(L, ctx, sources):
    """No address of an operator source, and no term the operator listed, in any log line of the
    sessions of this suite. The row says how many sessions were read, never what matched."""
    n = "untrusted"
    needles = [x["host"] for x in sources] + [x["host"][:-6] for x in sources] + [
        x["known_term"] for x in sources if x["known_term"]]
    sessions = [(t, p) for t, p in ctx.sessions if t.startswith("untrusted")]
    hits = 0
    for _tag, path in sessions:
        text = open(path, "rb").read().decode("utf-8", "replace").lower()
        hits += sum(1 for x in needles if x.lower() in text)
        hits += len(L.hunt_live.hc.leak_hits(text))
    uexpect(L, n, "no_address_or_term_in_any_log_line", hits == 0 and bool(sessions), sessions=len(sessions),
            hits=hits)
