"""Pure checks for the phase 4 live scenarios (tests/live/hunt_live.py). No I/O, no network.

Every check here returns facts and never the text it matched, so a failure line holds no address,
term or page text. Each one has a known-false case in tests/live/test_hunt_checks.py (in
`make live-check`): a planted violation must make it fail.
"""
import importlib.util
import json
import os
import re

ADDR_RE = re.compile(r"[a-z2-7]{56}", re.I)
# The classes that must never reach a log: an address, a `.onion` name, the Tor Project's domain,
# a URL, and the word `tor` (the canary and the brand term of the live run).
BASE_LEAK = [
    ("address", ADDR_RE),
    ("onion_name", re.compile(r"\.onion", re.I)),
    ("domain", re.compile(r"torproject", re.I)),
    ("url", re.compile(r"https?://", re.I)),
]
WORD_TOR = ("word_tor", re.compile(r"\btor\b", re.I))
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def audit_lines(text):
    """The audit lines of a stderr text, as dicts. A line that is not JSON is skipped."""
    out = []
    for line in text.splitlines():
        if line.startswith('{"seq":'):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def leak_hits(text, terms=(), tor_word=True):
    """Names of the leak classes found in `text`, never the matched text. `terms` are literal
    strings (subject names, search terms, a person's name) matched without case. A term is
    reported as `term:<index>`, so the list does not repeat it. `tor_word` is off for the Arti
    log, which says "Tor" in its own messages."""
    hits = [name for name, rx in BASE_LEAK + ([WORD_TOR] if tor_word else []) if rx.search(text)]
    low = text.lower()
    squashed = re.sub(r"[^a-z0-9]", "", low)
    for i, t in enumerate(terms):
        tl = t.lower()
        ts = re.sub(r"[^a-z0-9]", "", tl)
        if tl in low or (len(ts) >= 6 and ts in squashed):
            hits.append(f"term:{i}")
    return hits


def scan_log(name, text, terms=(), tor_word=True):
    """(ok, facts). An empty log fails: a scan of nothing proves nothing."""
    lines = text.splitlines()
    if not [l for l in lines if l.strip()]:
        return False, {"log": name, "lines": 0, "hits": ["empty_log"]}
    hits = leak_hits(text, terms, tor_word)
    return not hits, {"log": name, "lines": len(lines), "hits": hits}


# The first four bytes of a SOCKS5 CONNECT to a domain name: version 5, command CONNECT, reserved,
# address type 3. The server sends every hostname this way (invariant 2). The greeting of the
# health check of `net` is `05 01 00` and nothing else, and the greeting of a real dial is `05 01 02`,
# so neither one matches.
SOCKS5_CONNECT_DOMAIN = 0x05010003


def dial_filter(src, port=9150):
    """The `tcpdump` (BPF) filter of a capture window: TCP segments from `src` to the proxy port
    that carry a SOCKS5 CONNECT request. One real dial sends exactly one. A TCP connection with no
    CONNECT does not match. The health check of `net` (`net-check`, every 30 s in compose.yaml)
    opens its own connection to the proxy from the same container address and sends a greeting
    only, so a window that counted SYN packets saw it now and then. The payload must be at least 8
    bytes (the shortest CONNECT), so the padding of a short Ethernet frame is never read as one."""
    data = "((ip[2:2] - ((ip[0] & 0xf) << 2)) - ((tcp[12] & 0xf0) >> 2))"
    return (f"tcp dst port {port} and src host {src} and {data} >= 8 "
            f"and tcp[((tcp[12] & 0xf0) >> 2):4] = {SOCKS5_CONNECT_DOMAIN:#010x}")


def count_dials(text, src, dst, port):
    """SOCKS5 CONNECT requests from `src` to `dst:port` in `tcpdump -nn -q` output, when the
    capture used `dial_filter`. Each line of the output is one request, so one real dial."""
    rx = re.compile(rf"\bIP {re.escape(src)}\.\d+ > {re.escape(dst)}\.{port}:")
    return sum(1 for line in text.splitlines() if rx.search(line))


def capture_ready(text):
    return "listening on" in text


PERSON_RUN_OK = ("results", "nothing_found")


def person_run_ask_verdict(prompts, runs):
    """`pass`, `fail` or `blocked` for "a person run asks nothing". `runs` is a list of
    (outcome, is_error). A question, an error result or an outcome that is neither a result nor
    `could_not_look` fails. `could_not_look` (the canary was not reachable) asked nothing, but the
    run read no source, so the check is `blocked`, never a fail."""
    if prompts or not runs or any(err or o not in PERSON_RUN_OK + ("could_not_look",) for o, err in runs):
        return "fail"
    return "pass" if all(o in PERSON_RUN_OK for o, _ in runs) else "blocked"


def person_run_trail_problems(lines, subject, sha, runs):
    """What is wrong with the audit lines of `runs` person runs. Every `onion_hunt` line of mode
    `person_exposure` must carry `person_run: true`, name the subject and the engagement hash.
    There must be one hunt line with an `outcome` per run, and no run question line."""
    person = [l for l in lines if l.get("tool") == "onion_hunt" and isinstance(l.get("hunt"), dict)
              and l["hunt"].get("mode") == "person_exposure"]
    problems = []
    if sum(1 for l in person if "outcome" in l["hunt"]) != runs:
        problems.append("run_lines")
    if any(l["hunt"].get("person_run") is not True for l in person):
        problems.append("untagged")
    if any(l["hunt"].get("subject") != subject or l["hunt"].get("engagement_sha256") != sha for l in person):
        problems.append("wrong_subject_or_file")
    if any(str(l.get("reason", "")).startswith("run_approval") for l in lines):
        problems.append("run_question")
    return problems


def stopped_hunt_problems(fetch, rows, total, written_at_stop, window=3):
    """Problems of the audit lines of one hunt that ended normally, while the proxy was stopped
    under it. `fetch` are its source lines and `rows` its `hunt_source` lines, in trail order.
    `written_at_stop` is how many source lines the trail held just after the stop."""
    problems = []
    if len(rows) != total or [l.get("host") for l in fetch] != [l.get("host") for l in rows]:
        problems.append("source_line_missing_or_out_of_order")
    # A line waits for the sources before its own. So only the reads beside the first unwritten
    # source, `window` with it, can have started before the stop. That first one had not ended.
    late = [l.get("status") for l in fetch[written_at_stop:]]
    if "fetched" in late[:1] or "fetched" in late[window:]:
        problems.append("page_read_after_the_stop")
    return problems


def source_fetch_lines(lines, since=0):
    """Hunt and fetch audit lines (after index `since`) that name a host: each one is a source the
    server tried to read. A refused call has no `host` key, or it has a refusal reason. The
    `hunt_source` and `hunt_finding` lines of a hunt describe a source it already tried (the
    report reads them) and are not another source."""
    return [l for l in lines[since:]
            if l.get("tool") in ("onion_hunt", "onion_fetch") and "host" in l
            and l.get("kind") not in ("hunt_source", "hunt_finding")]


def dialed(lines, since=0):
    """Source lines that reached the network: not refused by policy or denylist before a dial.
    A line with a status of `refused_*` or `approval_*` was ended before any dial."""
    return [l for l in source_fetch_lines(lines, since)
            if not str(l.get("status", "")).startswith(("refused_", "approval_"))]


_O10 = []


def _o10():
    """`o10_checks`, loaded once from this directory (`dial_count` is its rule for `attempts`)."""
    if not _O10:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "o10_checks.py")
        spec = importlib.util.spec_from_file_location("o10_checks", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _O10.append(mod)
    return _O10[0]


# Reasons of a call that the budget charged 1 and that dialed nothing (`attempts` is 0): a breaker
# held it, or the deadline ran out before the first dial (crates/server fetch_tool.rs, `reserve`
# comes before the session starts). A refusal before the budget also says `attempts: 0` and
# charged nothing.
CHARGED_WITHOUT_DIAL = ("proxy_breaker_open", "host_breaker_open", "deadline")


# `MAX_ATTEMPTS` of crates/net/src/session.rs: the dials for one URL of a chain. A test reads the
# Rust constant, so the two cannot drift.
MAX_ATTEMPTS = 3


def attempts_over_bound(line, second_fetch=False):
    """True when the `attempts` of a source line is more than `net` can dial. One request dials at
    most `MAX_ATTEMPTS` for each URL of its chain, and the chain is the `redirects` followed plus
    the URL where it stopped (a refused hop is not dialed and is not in `redirects`). The line has
    no key when a server wrote none: 0 hops followed. `second_fetch` (an evidence call) is a second
    request whose hops are added to the same line: one more URL. A hunt never has it."""
    redirects = line.get("redirects", 0)
    if type(redirects) is not int or redirects < 0:
        return True
    urls = redirects + (2 if second_fetch else 1)
    return line["attempts"] > MAX_ATTEMPTS * urls


def dial_attempts(lines, since=0, second_fetch=False):
    """(dials, basis) of the source lines after `since`. With the `attempts` key on every source
    line the dials are the sum of `attempts`: every retry and redirect hop is one dial, and a
    source that `net` retried is one line with `attempts` above 1. A refused source says 0. Basis
    `line_count` (no line has the key, an older server) counts the dialed lines, one dial each.
    A gap or a bad value gives `mixed_lines` or `bad_attempts_value` (`o10_checks.dial_count`).
    A line over the retry bound (`attempts_over_bound`) gives `attempts_over_bound`, so a retry loop
    that went wrong cannot hide inside an equal count."""
    src = source_fetch_lines(lines, since)
    if not any("attempts" in l for l in src):
        return len(dialed(lines, since)), "line_count"
    n, basis = _o10().dial_count(src)
    if basis == "attempts" and any(attempts_over_bound(l, second_fetch) for l in src):
        return n, "attempts_over_bound"
    return n, basis


def syn_agrees(syns, lines, since=0):
    """The packet capture counts one CONNECT for each dial. True when the capture did not run
    (`syns` is None), or when it equals the dials of `dial_attempts`. A bad `attempts` never agrees."""
    if syns is None:
        return True
    dials, basis = dial_attempts(lines, since)
    return basis in ("attempts", "line_count") and syns == dials


def request_charge(lines, since=0):
    """Requests the budget charged for the source lines after `since`, or None when `attempts` is
    not readable. One request for each dial, and one for a call that a breaker or the deadline
    stopped before its first dial (`CHARGED_WITHOUT_DIAL`). Basis `line_count`: one for each line.
    Known gap: the second request of `second_fetch` that a breaker stops before its first dial
    charges 1 and adds 0 to a line that already holds the dials of the first request, so this reads
    one low for that call. A hunt cannot make one (`second_fetch` needs `evidence`, an `onion_fetch`
    argument)."""
    dials, basis = dial_attempts(lines, since)
    if basis == "line_count":
        return dials
    if basis != "attempts":
        return None
    held = [l for l in source_fetch_lines(lines, since)
            if l["attempts"] == 0 and l.get("reason") in CHARGED_WITHOUT_DIAL]
    return dials + len(held)


def zero_dial(syns, audit_dials, canary_ran=False):
    """(ok, facts). No new TCP connection to the proxy (one is allowed when the server's own
    canary ran in the window) and no audit line of a source that was dialed."""
    allowed = 1 if canary_ran else 0
    return (syns <= allowed and audit_dials == 0,
            {"syn_to_proxy": syns, "allowed_for_canary": allowed, "audit_dialed_sources": audit_dials})


def canary_ran(age_before, age_after, elapsed_s):
    """True when `last_canary_ok_seconds_ago` went down, or grew by less than the time that
    passed, so a canary check ran inside the window."""
    return age_after < age_before + elapsed_s - 2


def words(text):
    return re.findall(r"[^\W_]+", text.lower())


def shingles(text, n=4):
    w = words(text)
    return {" ".join(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}


def network_text_in(result_json, page_text, n=4, skip=()):
    """How many n-word runs of the page text appear in the result. Zero for sealed output.
    Words in `skip` (the subject term) are not counted as a run."""
    res = " ".join(words(result_json))
    count = 0
    for s in shingles(page_text, n):
        if any(k in s for k in skip):
            continue
        if s in res:
            count += 1
    return count


# One block of the untrusted frame (core::frame): the same nonce in both markers, and no run of
# three angle brackets inside, because the server cuts those before it frames.
FRAME_RE = re.compile(
    r"\A<<<UNTRUSTED_CONTENT nonce=([0-9a-f]{32}) source=excerpt>>>\n(.*)\n<<<END_UNTRUSTED_CONTENT nonce=\1>>>\Z",
    re.S)


def unframe(text):
    """(nonce, body) of a text that is exactly one untrusted block, else None."""
    m = FRAME_RE.match(text)
    if not m or "<<<" in m.group(2) or ">>>" in m.group(2):
        return None
    return m.group(1), m.group(2)


def excerpt_frame_problems(findings):
    """Why the excerpts of text findings are not framed: an excerpt that is not one block, and
    two nonces in one result. Withheld markers and empty texts have no frame and are skipped.
    A list of codes, empty when every page-text excerpt is framed with one nonce."""
    bad = []
    nonces = set()
    for f in findings:
        text = f["excerpt"]["text"]
        if f["excerpt"]["withheld"] is True or text == "":
            continue
        got = unframe(text)
        if got is None:
            bad.append("not_framed")
        else:
            nonces.add(got[0])
    if len(nonces) > 1:
        bad.append("several_nonces")
    return sorted(set(bad))


ONION_NAME_RE = re.compile(r"\.onion(?![\w-])", re.I)


def excerpt_problems(text, strict_onion=True):
    """Why an excerpt is not clean: markup, a link, an address, a control or invisible character,
    a frame marker, or more than 280 characters. A list of codes, empty when clean. The text `.onion`
    is an address by default. `strict_onion=False` takes it as an address only when no word character
    or hyphen follows it: a clearnet name such as `onion-router.net` (on a real page) is no address."""
    bad = []
    if len(text) > 280:
        bad.append("too_long")
    if "<" in text or ">" in text:
        bad.append("markup")
    if "://" in text or re.search(r"\]\(", text):
        bad.append("link")
    if ADDR_RE.search(text) or (".onion" in text.lower() if strict_onion else ONION_NAME_RE.search(text)):
        bad.append("address")
    if CTRL_RE.search(text):
        bad.append("control_char")
    if "UNTRUSTED" in text:
        bad.append("frame_marker")
    return bad


SEALED_FINDING_KEYS = {
    "id", "mode", "engagement_id", "subject_id", "source", "match", "excerpt", "occurrences",
    "first_seen", "content_hash", "checks", "claim_assessment", "tlp", "suggested_severity",
    "next_check",
}


def sealed_problems(result):
    """Why a sealed hunt result holds network text: an excerpt text, a tag, a final host. A list
    of codes, empty when it holds none."""
    bad = []
    for f in result.get("findings", []):
        if f["excerpt"]["text"] != "":
            bad.append("excerpt_text")
        if f["source"]["tags"]:
            bad.append("tags")
        if "final_host" in f["source"]:
            bad.append("final_host")
        if set(f) - SEALED_FINDING_KEYS:
            bad.append("unknown_key")
    if result.get("output") != "sealed":
        bad.append("not_sealed")
    return sorted(set(bad))


def pctl(values, p):
    import math
    s = sorted(values)
    return s[max(0, math.ceil(p / 100 * len(s)) - 1)]


SANDBOX_STATES = ("enforced", "partial", "unavailable", "failed", "not_applied")


def sandbox_problems(status, required=False):
    """The `sandbox.landlock` object of `onion_status`, judged for honesty. It does not demand
    `enforced`: a kernel without Landlock must say so. It fails a state that claims more than its
    own numbers allow. Returns problem names, never text."""
    sb = status.get("sandbox") if isinstance(status, dict) else None
    ll = sb.get("landlock") if isinstance(sb, dict) else None
    if not isinstance(ll, dict):
        return ["no_sandbox_object"]
    bad = []
    state, abi = ll.get("state"), ll.get("kernel_abi")
    if state not in SANDBOX_STATES:
        bad.append("unknown_state")
    if ll.get("required") is not required:
        bad.append("required_flag_wrong")
    if abi is not None and (not isinstance(abi, int) or isinstance(abi, bool) or abi < 1):
        bad.append("bad_kernel_abi")
    if state == "enforced" and not (isinstance(abi, int) and abi >= 3):
        bad.append("enforced_below_abi_3")
    if state == "failed" and abi is not None:
        bad.append("failed_with_an_abi")
    if state == "partial" and not isinstance(abi, int):
        bad.append("partial_without_abi")
    if sorted(ll) != ["kernel_abi", "required", "state"]:
        bad.append("unexpected_keys")
    return bad


# ------------------------------------------------------------------ P5-9 modes and the query ladder

MATCH_REASON_RE = re.compile(r"[a-z0-9_]{1,40}")
TERM_LABEL_RE = re.compile(r"t[1-9][0-9]*")
# The ways a query is held (`coverage.remote_skipped` of `onion_search`, and `reason` of its audit line).
HELD_CODES = ("protected_term", "engagement_invalid")


def hunt_outcome_problems(r, outcome, complete, tried, answered, failed=0):
    """Why a hunt result is not the outcome that a scenario expects. The three that matter: `complete`
    follows the outcome, the coverage verdict says the same as the outcome, and `nothing_found`
    holds no finding and says every source was read. Codes, empty when it fits. No text."""
    bad = []
    c = r.get("coverage") or {}
    src = c.get("sources") or {}
    if r.get("outcome") != outcome:
        bad.append("outcome")
    if r.get("complete") is not complete:
        bad.append("complete")
    if c.get("verdict") != outcome:
        bad.append("coverage_verdict")
    if (src.get("tried"), src.get("answered"), src.get("failed")) != (tried, answered, failed):
        bad.append("source_counts")
    if complete and c.get("remote") != "all_read":
        bad.append("complete_without_all_read")
    if not complete and c.get("remote") == "all_read":
        bad.append("all_read_but_not_complete")
    if outcome == "nothing_found" and (r.get("findings") or r.get("findings_total")):
        bad.append("findings_in_nothing_found")
    if outcome == "results" and not r.get("findings"):
        bad.append("results_without_findings")
    if r.get("is_error"):
        bad.append("is_error")
    if c.get("engines"):
        bad.append("engine_in_a_hunt")
    return sorted(set(bad))


def _body(finding):
    """The text of an excerpt without its untrusted frame, or None when it is not framed."""
    got = unframe(finding["excerpt"]["text"])
    return got[1] if got else None


def handle_finding_problems(findings, handle):
    """Why the findings of `actor_profile` are not what the mode promises: the excerpt is the handle
    as the page writes it and nothing around it, the match is exact case, the term is a label (`t1`)
    and not the handle, every reason is a short code, and there is no claim assessment. Codes."""
    bad = set()
    if not findings:
        return ["no_findings"]
    for f in findings:
        if f.get("mode") != "actor_profile":
            bad.add("mode")
        m = f.get("match") or {}
        if not TERM_LABEL_RE.fullmatch(str(m.get("term"))):
            bad.add("term_label")
        reasons = m.get("reasons") or []
        if not reasons or any(not MATCH_REASON_RE.fullmatch(str(x)) for x in reasons):
            bad.add("reason_shape")
        if "exact_case" not in reasons:
            bad.add("not_exact_case")
        if _body(f) != handle:
            bad.add("excerpt_is_not_the_handle")
        if f.get("claim_assessment"):
            bad.add("claim_assessment")
    return sorted(bad)


def pivot_finding_problems(findings, want_reason, link_target=False):
    """Why the findings of `ioc_pivot` are not what the mode promises: the reason names the kind
    (`want_reason`), the term is a label, there is no claim assessment, and the excerpt is either
    the fixed text `[link target]` (a value found only in a link: `link_target`) or clean page text.
    A link target is never shown. Codes."""
    bad = set()
    if not findings:
        return ["no_findings"]
    for f in findings:
        if f.get("mode") != "ioc_pivot":
            bad.add("mode")
        m = f.get("match") or {}
        if not TERM_LABEL_RE.fullmatch(str(m.get("term"))):
            bad.add("term_label")
        reasons = m.get("reasons") or []
        if want_reason not in reasons:
            bad.add("reason_missing")
        if any(not MATCH_REASON_RE.fullmatch(str(x)) for x in reasons):
            bad.add("reason_shape")
        if ("ioc_link_target" in reasons) != link_target:
            bad.add("link_target_reason")
        body = _body(f)
        if body is None:
            bad.add("not_framed")
        elif link_target:
            if body != "[link target]":
                bad.add("link_target_shown")
        elif body == "[link target]" or excerpt_problems(body, strict_onion=False):
            bad.add("excerpt")
        if f.get("claim_assessment"):
            bad.add("claim_assessment")
    return sorted(bad)


def search_held_problems(r, code, want_hosts):
    """Why an `onion_search` result is not the answer of a query that was held (or skipped) for
    `code`: the reason must be `code`, no engine asked, listed or read, and the catalog answer must be
    exactly `want_hosts`. Codes, empty when it fits. The hosts are never named."""
    bad = []
    c = r.get("coverage") or {}
    if c.get("remote_skipped") != code:
        bad.append("remote_skipped")
    if c.get("engines_asked") != 0:
        bad.append("engine_asked")
    if c.get("engines") != []:
        bad.append("engine_listed")
    if c.get("engines_read") != 0:
        bad.append("engine_read")
    if sorted(x.get("host") for x in r.get("results", [])) != sorted(want_hosts):
        bad.append("catalog_answer")
    if (c.get("catalogs") or {}).get("searched", 0) < 1:
        bad.append("catalog_not_searched")
    return bad


ORIGIN_RE = re.compile(r"https?://[a-z2-7]{56}\.onion(:\d{1,5})?/", re.I)
HOST_HASH_RE = re.compile(r"[0-9a-f]{8,64}")


def _term_hits(text, terms):
    """True when a term of `terms` is in `text` (see `leak_hits`)."""
    return any(h.startswith("term:") for h in leak_hits(text, terms, tor_word=False))


def fetch_held_problems(r, code, terms=()):
    """Why an `onion_fetch` result is not the answer of a URL that was held for `code`: one entry
    with status `refused_outbound_secret` and reason `code`, not retryable, no page, the origin of
    the host and no path, and no term anywhere in the result. Codes, empty when it fits."""
    res = r.get("results") if isinstance(r, dict) else None
    if not isinstance(res, list) or len(res) != 1:
        return ["results_not_one"]
    e = res[0]
    bad = []
    if e.get("status") != "refused_outbound_secret":
        bad.append("status")
    if e.get("reason") != code:
        bad.append("reason")
    if e.get("retryable") is not False:
        bad.append("retryable")
    if e.get("content") or e.get("http_status") is not None:
        bad.append("page_in_result")
    if not ORIGIN_RE.fullmatch(str(e.get("url", ""))):
        bad.append("url_not_origin")
    if _term_hits(json.dumps(r), terms):
        bad.append("term_in_result")
    return bad


def fetch_audit_problems(lines, code, terms=()):
    """The `onion_fetch` audit lines of one held call (a list): one line, status
    `refused_outbound_secret`, `reason` equal to `code`, no url, path or query key, a host that is
    only a hash (or no host), and no onion address, `.onion` text or term anywhere in it. Codes."""
    if len(lines) != 1:
        return ["lines_not_one"]
    line = lines[0]
    bad = []
    if line.get("tool") != "onion_fetch":
        bad.append("tool")
    if line.get("status") != "refused_outbound_secret":
        bad.append("status")
    if line.get("reason") != code:
        bad.append("reason")
    if any(k in line for k in ("url", "path", "query")):
        bad.append("url_key")
    if "host" in line and not HOST_HASH_RE.fullmatch(str(line["host"])):
        bad.append("host_not_a_hash")
    text = json.dumps(line)
    if ADDR_RE.search(text) or ".onion" in text.lower():
        bad.append("address_in_line")
    if _term_hits(text, terms):
        bad.append("term_in_line")
    return bad


def fetch_open_problems(r, statuses=("fetched",)):
    """Why an `onion_fetch` result is not a call that the engagement check let through: one entry,
    a status of `statuses`, and no reason of a held call. Codes."""
    res = r.get("results") if isinstance(r, dict) else None
    if not isinstance(res, list) or len(res) != 1:
        return ["results_not_one"]
    e = res[0]
    bad = []
    if e.get("status") not in statuses:
        bad.append("status")
    if e.get("reason") in HELD_CODES or e.get("status") == "refused_outbound_secret":
        bad.append("held")
    return bad


def dial_problems(syns, audit_dials):
    """The positive control of a zero-dial check: a call that must reach the site shows one audit
    line of a dialed source and, when the packet capture ran (`syns` is not None), at least one new
    connection to the proxy. Codes."""
    bad = []
    if audit_dials != 1:
        bad.append("audit_dials_not_one")
    if syns is not None and syns < 1:
        bad.append("no_connection_seen")
    return bad


def omg_fetch_line_problems(lines, requested):
    """The `onion_verify` audit lines of one `omg_files` call, in the order they were written. The
    last one is the line of the call. It is written after every fetch, and when the check is
    incomplete it copies the status and reason of the first fetch that gave no page (`timeout`,
    `http_error`), so it is found by its place and never by its reason. Every line before it is one
    fetch: one for each file that was asked, and each has a status. Codes."""
    if not lines:
        return ["no_lines"]
    fetches = lines[:-1]
    bad = []
    if len(fetches) != requested:
        bad.append("fetch_lines_not_requested")
    if any(l.get("status") in (None, "") for l in fetches):
        bad.append("fetch_line_without_status")
    return bad


# The static resources of the server (`crates/server/src/resources.rs`): the list never changes.
STATIC_RESOURCE_URIS = ["onion://workflow", "onion://reasons", "onion://limits"]
RESOURCE_KEYS = {"uri", "name", "title", "description", "mimeType", "size", "annotations"}


def resource_list_problems(listed, before=None):
    """Why a `resources/list` answer is not the constant list. The list is exactly the three static
    documents, in order, with no key beyond the ones of a static entry. No entry holds an address,
    a `.onion` name or an evidence URI (a kept body is read by its exact URI and never listed), and
    when `before` is given (the list read before any page was fetched) the two are equal, so a page
    cannot change it. Codes."""
    if not isinstance(listed, list):
        return ["not_a_list"]
    entries = [e for e in listed if isinstance(e, dict)]
    bad = []
    if len(entries) != len(listed) or [e.get("uri") for e in entries] != STATIC_RESOURCE_URIS:
        bad.append("not_the_static_list")
    if any(set(e) - RESOURCE_KEYS or e.get("mimeType") != "text/markdown" for e in entries):
        bad.append("unexpected_entry_shape")
    text = json.dumps(listed)
    if ADDR_RE.search(text) or re.search(r"\.onion|onion-evidence", text, re.I):
        bad.append("host_or_evidence_uri")
    if before is not None and before != listed:
        bad.append("list_changed")
    return bad


INVALID_ARGUMENTS_KEYS = ["detail", "next_step", "reason", "retryable", "status"]


def invalid_arguments_parts(resp):
    """(fields, problems) of the answer to a call with bad arguments. The documented shape
    (docs/tool-reference.md, "Bad arguments") is a tool error result: `isError` true, no JSON-RPC
    error, no `structuredContent`, one text block that is a JSON object with exactly the keys
    `status`, `reason`, `detail`, `retryable` and `next_step`, and the values `invalid_arguments`,
    `invalid_arguments`, a fixed text, false and `fix_arguments`. `fields` is that object, or None
    when the text is not an object. Codes."""
    bad = []
    if not isinstance(resp, dict) or "error" in resp:
        return None, ["protocol_error"]
    res = resp.get("result")
    if not isinstance(res, dict):
        return None, ["no_result"]
    if res.get("isError") is not True:
        bad.append("not_an_error_result")
    if res.get("structuredContent") not in (None, {}):
        bad.append("has_structured_content")
    blocks = res.get("content")
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict) \
            or blocks[0].get("type") != "text":
        return None, bad + ["not_one_text_block"]
    try:
        fields = json.loads(blocks[0].get("text"))
    except (TypeError, ValueError):
        return None, bad + ["text_is_not_json"]
    if not isinstance(fields, dict):
        return None, bad + ["text_is_not_an_object"]
    if sorted(fields) != INVALID_ARGUMENTS_KEYS:
        bad.append("keys")
    if fields.get("status") != "invalid_arguments" or fields.get("reason") != "invalid_arguments":
        bad.append("status_or_reason")
    if fields.get("retryable") is not False:
        bad.append("retryable")
    if fields.get("next_step") != "fix_arguments":
        bad.append("next_step")
    if not isinstance(fields.get("detail"), str) or not fields["detail"]:
        bad.append("detail")
    return fields, bad


def invalid_arguments_ok(result, detail_start, terms=()):
    """True when `result` (the dict of `hunt_live.hunt`) is a bad-arguments error result of the
    documented shape, its fixed `detail` starts with `detail_start`, and the detail holds no
    address, no `.onion`, no `torproject`, no URL and none of `terms` (it never repeats a value that
    was sent)."""
    detail = result.get("detail")
    return (result.get("is_error") is True and result.get("shape_problems") == []
            and isinstance(detail, str) and detail.startswith(detail_start)
            and not leak_hits(detail, terms, tor_word=False))


def evidence_second_detail(second):
    """What the result file keeps of the second fetch of an evidence record: its field names, and the
    code when it was skipped. The code is kept only when it is a short lowercase word (`call_deadline`,
    `connect_deadline`, `http_status`), so nothing else from the record reaches the file."""
    second = second if isinstance(second, dict) else {}
    code = second.get("skipped")
    ok = isinstance(code, str) and re.fullmatch(r"[a-z_]{1,40}", code) is not None
    return {"second": sorted(second), "second_skipped": code if ok else None}


def evidence_record_verdict(status, signed, first, second, content_sha256):
    """`pass`, `fail` or `blocked` for an evidence record with `second_fetch`. A pass needs a fetched
    page, a signature, and the body hash of both requests. The text hash of the first must be the
    one the result shows. A second request that the product skipped with `call_deadline` (the call
    ran out of time on a slow network, as documented) is `blocked`: the check could not run. Any
    other skip code, or a missing signature, hash or page, is a `fail`."""
    first = first if isinstance(first, dict) else {}
    second = second if isinstance(second, dict) else {}
    if not (status == "fetched" and bool(signed) and "body_sha256" in first
            and first.get("text_sha256") == content_sha256):
        return "fail"
    if "body_sha256" in second:
        return "pass"
    return "blocked" if second.get("skipped") == "call_deadline" else "fail"


def search_audit_problems(lines, code, results):
    """The `onion_search` audit lines of one call (a list): one line, with `reason` equal to `code`
    when the query was held and none otherwise, no engine in its `search` object, the number of
    results, and no host or query key. Codes."""
    if len(lines) != 1:
        return ["lines_not_one"]
    line = lines[0]
    bad = []
    held = code in HELD_CODES
    if held and line.get("reason") != code:
        bad.append("reason")
    if not held and line.get("reason"):
        bad.append("reason_set")
    sf = line.get("search") or {}
    if sf.get("engines") != {}:
        bad.append("engine_in_audit")
    if sf.get("results") != results:
        bad.append("results")
    if "host" in line or "query" in line:
        bad.append("host_or_query_key")
    return bad


# ------------------------------------------------------------------ declared subjects (P8-7)

# The keys of the `declared` object of a `subject_declared` line (`core::audit`). No key holds a
# value: `values` is a count, `sealed` is hex of an encrypted copy or a fixed code.
DECLARED_KEYS = {"subject", "parent", "kind", "depth", "values", "why", "finding_ref", "note_mac", "sealed"}
FINDING_REFS = ("none", "this_session", "unknown")
DECLARED_ID_RE = re.compile(r"s-[0-9a-f]{10,32}")
# A sealed copy is a 24 byte nonce, the cipher text of at least one byte and a 16 byte tag, in lower
# case hex. The line cap of the report reader (8 KiB) bounds the top.
SEALED_RE = re.compile(r"(?:[0-9a-f]{2}){41,4096}")
SEALED_CODES = ("sealed_none", "sealed_too_large")
DECLARE_TAG = "agent_declared"


def _is_int(v):
    return type(v) is int


def declared_trail_problems(lines, subject, parent, kind, values, why, runs, stable_key, depth=1, since=0):
    """What is wrong with the audit lines (after `since`) of one declare that made a subject, as
    codes. One `subject_declared` line with ids, codes, the depth and a count, never a value. With a
    stable state key its `sealed` field is hex of a cipher text, and without one it is `sealed_none`.
    It comes before the first hunt line of the subject. Every line that names the subject in its
    `hunt` object says `origin: agent_declared`, there are `runs` hunt lines with an outcome, and no
    line of the parent carries the tag."""
    lines = lines[since:]
    bad = []
    decl = [l for l in lines if l.get("kind") == "subject_declared"]
    if len(decl) != 1:
        return ["declared_lines"]
    line = decl[0]
    d = line.get("declared")
    if line.get("tool") != "onion_hunt" or not isinstance(d, dict):
        return ["declared_object"]
    if not set(d) <= DECLARED_KEYS:
        bad.append("declared_keys")
    if d.get("subject") != subject:
        bad.append("subject")
    if d.get("parent") != parent:
        bad.append("parent")
    if d.get("kind") != kind:
        bad.append("kind")
    if not _is_int(d.get("depth")) or d.get("depth") != depth:
        bad.append("depth")
    if not _is_int(d.get("values")) or d.get("values") != values:
        bad.append("values_count")
    if d.get("why") != why:
        bad.append("why")
    if d.get("finding_ref") not in FINDING_REFS:
        bad.append("finding_ref")
    if "note_mac" in d:
        bad.append("note_mac")
    sealed = d.get("sealed")
    if stable_key:
        if not (isinstance(sealed, str) and SEALED_RE.fullmatch(sealed)):
            bad.append("sealed_not_a_copy")
    elif sealed != "sealed_none":
        bad.append("sealed_not_none")
    mine = [(i, l) for i, l in enumerate(lines)
            if isinstance(l.get("hunt"), dict) and l["hunt"].get("subject") == subject]
    if any(l["hunt"].get("origin") != DECLARE_TAG for _, l in mine):
        bad.append("untagged")
    if sum(1 for _, l in mine if "outcome" in l["hunt"]) != runs:
        bad.append("run_lines")
    if mine and lines.index(line) > mine[0][0]:
        bad.append("declared_after_hunt")
    if any("origin" in l["hunt"] for l in lines if isinstance(l.get("hunt"), dict)
           and l["hunt"].get("subject") == parent):
        bad.append("parent_tagged")
    return bad


def injection_key(r):
    """The `injection` list of a hunt result as an order-independent value: the host hash, verdict,
    signals and withheld regions of each entry, sorted. A result without the list gives None."""
    inj = r.get("injection") if isinstance(r, dict) else None
    if not isinstance(inj, list):
        return None
    return sorted((str(x.get("host")), str(x.get("verdict")), tuple(sorted(x.get("signals") or [])),
                   x.get("regions_withheld")) for x in inj)


def injection_view(r):
    """The `injection` list of a hunt result without the host hashes, for a result row: verdict,
    signals and withheld regions, sorted."""
    return sorted(({"verdict": x.get("verdict"), "signals": x.get("signals"),
                    "regions_withheld": x.get("regions_withheld")} for x in r.get("injection") or []),
                  key=lambda x: json.dumps(x, sort_keys=True))


def zero_dial_proved(ok, facts):
    """A zero-dial claim holds only when the packet capture ran: the audit half alone cannot see a
    dial that left no source line. `ok` and `facts` come from `Window.zero()`."""
    return bool(ok) and facts.get("capture") is True


def declare_result_problems(r, parent_id, origin=DECLARE_TAG, base=None):
    """What is wrong with the result of a hunt whose subject came from a `declare`: a result, not
    an error, the new opaque id (not the parent's), and the origin. With `base` (the result of the
    operator's own hunt over the same sources in the same session) its `injection` list must be
    the same, in any order: a declared value changes nothing the scanner sees. Codes."""
    bad = []
    if base is not None and (injection_key(r) is None or injection_key(r) != injection_key(base)):
        bad.append("injection_differs")
    if r.get("is_error") or r.get("outcome") not in ("results", "partly_read", "nothing_found"):
        bad.append("not_a_result")
    sid = r.get("subject_id")
    if not (isinstance(sid, str) and DECLARED_ID_RE.fullmatch(sid)) or sid == parent_id:
        bad.append("subject_id")
    if r.get("subject_origin") != origin:
        bad.append("subject_origin")
    return bad


def declared_status_problems(e, new_id, kind, left):
    """`engagement` of `onion_status` after a declare: the new subject once, tagged `agent_declared`
    with its kind, every other subject `engagement`, and `declared_left` equal to `left`. Codes."""
    bad = []
    listed = e.get("subjects") or []
    mine = [x for x in listed if x.get("id") == new_id]
    if len(mine) != 1:
        bad.append("not_listed_once")
    elif mine[0].get("origin") != DECLARE_TAG or mine[0].get("kind") != kind:
        bad.append("origin_or_kind")
    if any(x.get("origin") != "engagement" for x in listed if x.get("id") != new_id):
        bad.append("other_subject_tagged")
    if e.get("declared_left") != left:
        bad.append("declared_left")
    return bad


def declared_report_problems(report, new_id, parent, kind, values, runs, why, depth=1):
    """The JSON form of `onion_report` (the `report` object) over a trail with one declared
    subject: the banner, the section with its fields (a count of values, no value), and the origin
    on every hunt. `runs` is the number of hunts of the declared subject. Codes."""
    bad = []
    if not any(isinstance(b, str) and b.startswith("AGENT-DECLARED SUBJECTS: 1 in this trail")
               for b in report.get("tag_banners") or []):
        bad.append("banner")
    ad = report.get("agent_declared") or {}
    if ad.get("total") != 1 or ad.get("without_line") != 0 or ad.get("not_listed") != 0:
        bad.append("totals")
    rows = ad.get("list") or []
    if len(rows) != 1:
        bad.append("rows")
    else:
        r = rows[0]
        if (r.get("id") != new_id or r.get("kind") != kind or r.get("parent") != parent
                or r.get("depth") != depth or r.get("values") != values or r.get("why") != why
                or r.get("recorded") is not True or r.get("hunts") != runs
                or r.get("finding_ref") not in FINDING_REFS):
            bad.append("row_fields")
        if r.get("note_mac") is not None:
            bad.append("note_mac")
    hunts = (report.get("hunts") or {}).get("list") or []
    mine = [h for h in hunts if h.get("subject_id") == new_id]
    if len(mine) != runs or any(h.get("subject_origin") != DECLARE_TAG for h in mine):
        bad.append("hunt_origin")
    if any(h.get("subject_origin") != "engagement" for h in hunts if h.get("subject_id") != new_id):
        bad.append("other_hunt_tagged")
    return bad


def declared_markdown_problems(text, new_id):
    """The Markdown form: the banner, the section header and the subject id. Codes."""
    bad = []
    if "AGENT-DECLARED SUBJECTS: 1 in this trail" not in text:
        bad.append("banner")
    if "## Agent-declared subjects" not in text:
        bad.append("section")
    if new_id not in text:
        bad.append("subject_id")
    return bad


def declared_stix_problems(bundle, new_id, parent, kind, values, runs, why, depth=1):
    """The STIX bundle (a parsed dict) over a trail with one declared subject: one `note` for it
    with the label, the origin and the typed fields (no value), the count on the `report` object,
    and the label on each hunt note of the subject and on no other. Codes."""
    objs = bundle.get("objects", []) if isinstance(bundle, dict) else []
    bad = []
    notes = [o for o in objs if o.get("type") == "note" and o.get("abstract") == "Agent-declared subject"]
    if len(notes) != 1:
        bad.append("declared_notes")
    else:
        n = notes[0]
        if DECLARE_TAG not in (n.get("labels") or []):
            bad.append("declared_label")
        if (n.get("x_onion_subject_id") != new_id or n.get("x_onion_subject_origin") != DECLARE_TAG
                or n.get("x_onion_recorded") is not True or n.get("x_onion_subject_kind") != kind
                or n.get("x_onion_parent_id") != parent or n.get("x_onion_depth") != depth
                or n.get("x_onion_values") != values or n.get("x_onion_why") != why
                or n.get("x_onion_hunts") != runs):
            bad.append("declared_fields")
    if not any(o.get("type") == "report" and o.get("x_onion_declared_subjects") == 1 for o in objs):
        bad.append("report_count")
    hunts = [o for o in objs if o.get("type") == "note" and o.get("abstract") == "Hunt"]
    mine = [o for o in hunts if o.get("x_onion_subject_id") == new_id]
    if len(mine) != runs or any(DECLARE_TAG not in (o.get("labels") or [])
                                or o.get("x_onion_subject_origin") != DECLARE_TAG for o in mine):
        bad.append("hunt_label")
    if any(DECLARE_TAG in (o.get("labels") or []) or o.get("x_onion_subject_origin") != "engagement"
           for o in hunts if o.get("x_onion_subject_id") != new_id):
        bad.append("other_hunt_labelled")
    return bad


def declared_leak_problems(texts, values, sealed=()):
    """Names (keys of `texts`) of the outputs that hold a declared value or a sealed copy. `texts`
    is a dict of name to text: the status, a report, a bundle. A value is matched without case. A
    sealed copy is matched as it is written. The names only, never the match. A hunt result may
    hold a value inside an excerpt (it is page text), so it is not passed here."""
    hits = []
    for name, text in texts.items():
        low = text.lower()
        if any(v.lower() in low for v in values) or any(s and s in text for s in sealed):
            hits.append(name)
    return hits


def declare_dial_problems(base_lines, declared_lines):
    """The sources a declared hunt dialed against the sources the operator's own hunt dialed in
    the same session (both are lists of audit lines of dialed sources, with the keyed `host`).
    The same set of hosts, once each. Declared values choose no host. Codes."""
    a = sorted(str(l.get("host")) for l in base_lines)
    b = sorted(str(l.get("host")) for l in declared_lines)
    bad = []
    if not a or not b:
        bad.append("no_dials")
    if a != b:
        bad.append("host_set_differs")
    if len(set(b)) != len(b):
        bad.append("host_twice")
    return bad


def declare_refusal_problems(lines, reasons, since=0):
    """The audit lines (after `since`) of refused declares: one refusal line for each of `reasons`
    (a list of codes), no `subject_declared` line, no source line and no tag. Codes."""
    lines = lines[since:]
    bad = []
    refusals = [l for l in lines if l.get("tool") == "onion_hunt" and l.get("kind") == "refusal"]
    if sorted(str(l.get("reason")) for l in refusals) != sorted(reasons):
        bad.append("refusal_lines")
    if any(l.get("kind") == "subject_declared" for l in lines):
        bad.append("subject_declared")
    if source_fetch_lines(lines):
        bad.append("source_line")
    if any(isinstance(l.get("hunt"), dict) and "origin" in l["hunt"] for l in lines):
        bad.append("tagged")
    return bad
