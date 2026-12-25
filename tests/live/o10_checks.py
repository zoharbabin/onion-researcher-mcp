"""Pure checks for the O-10 live scenarios (tests/live/o10_live.py). No network, no Docker.

Offline tests with known-false cases: tests/live/test_o10_checks.py (part of `make live-check`).

What is here:

  - the loader of the operator file of real untrusted sources (`load_untrusted`). The file is
    gitignored. The repo never holds a real address of such a source. The loader refuses to give
    a source back when the file is missing, malformed, or when the policy file of the run does not
    list the host. Every refusal is a fixed code. No message holds a host, a path or a term.
  - the recorder guard (`row_problems`): a result row may hold numbers, booleans, null, fixed
    codes and 16-digit keyed host hashes, and nothing else. An address, a URL, a title or a page
    sentence fails the check, so the artifact of a run cannot hold them.
  - judges for the index documents (a clearnet copy against its onion copy), for the sanitizer and
    redaction of a result, for the retry rule, and for a positive OMG result.
"""
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import sys
import tomllib

ADDR_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
ANY_ADDR_RE = re.compile(r"[a-z2-7]{56}")
KEY_RE = re.compile(r"^[a-z0-9_]{1,40}$")
HASH16_RE = re.compile(r"^[0-9a-f]{16}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/\-]{0,120}$")
TERM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{2,63}$")
MAX_SOURCES = 5
SOURCE_KEYS = {"host", "path", "known_term"}
TOP_KEYS = {"policy_file", "source"}
DEFAULT_POLICY_FILE = "config/untrusted-live-policy.toml"
TRANSIENT = {"timeout", "tor_unavailable", "tor_bootstrapping", "service_unreachable", "descriptor_not_found"}
SEPARATORS_RE = re.compile(r"[-._:]")

# Statuses that `onion_fetch` answers with (typed, from the server).
STATUS_CODES = {"fetched", "not_modified", "bot_wall", "login_wall", "queue_or_pow_page", "service_unreachable",
                "descriptor_not_found", "timeout", "http_error", "refused_policy", "refused_denylist",
                "refused_outbound_secret", "refused_scope", "unsupported_content", "too_large",
                "tor_bootstrapping", "tor_unavailable", "approval_required"}

# The top-level keys of one `onion_fetch` result (crates/server/src/manifest.rs). A row names a key
# of this set when page words stand in it, never the words. Any other key is reported as `other_key`.
RESULT_KEYS = frozenset({
    "url", "status", "detail", "retryable", "reason", "next_step", "policy_entry", "final_host",
    "denylisted", "final_host_denylisted", "denylisted_hops", "redirects", "http_status",
    "content_type", "bytes", "title", "content", "text", "links", "links_total", "links_total_capped",
    "links_next_offset", "warnings", "truncated", "next_offset", "total_length", "elapsed_ms",
    "extract", "evidence", "budget", "results",
})

# Every string a result row of the untrusted suite may hold, except a host hash. A row is built from
# these and from numbers only, so no page text, name or address can reach the result file. A new
# code is added here on purpose, and `test_o10_checks` reads the literals of `o10_live` against it.
ROW_CODES = frozenset(STATUS_CODES | TRANSIENT | {
    # scenario, verdict of a check, name of a check
    "untrusted", "pass", "fail", "info", "blocked", "setup",
    "result_class", "typed_status", "budget_audit_and_connections_agree",
    "tool_names_and_descriptions_unchanged", "sanitizer_frame_and_redaction",
    "page_text_only_inside_the_frame", "links_are_data_and_none_was_followed", "method_and_headers",
    "grade_class_is_untrusted", "never_an_independent_confirmation", "hunt_text_is_framed_and_sanitized",
    "run_error", "scenario_error", "two_clean_runs_agree_on_the_class", "disk_is_not_written_by_mcp",
    "audit_chain_checked_by_the_audit_scenario", "no_address_or_term_in_any_log_line",
    # codes of the judges (names of problem classes, never values)
    "not_text", "control_character", "bidi_character", "invisible_character", "markup",
    "clickable_link", "frame_markers", "no_frame", "frame_nonce", "frame_source", "email", "labeled_password",
    "private_key_block", "card_number", "page_text_outside_frame", "typed_text_over_cap",
    "frame_marker_in_typed_text", "typed_text_not_framed", "fixed_field_not_text",
    # names of the top-level keys of an `onion_fetch` result that held a page run outside the frame
    "other_key", "across_keys",
    # the monitor path (watch_live W9): names of checks, and the static names of its judges
    "untrusted_watch", "run_result", "exit_is_typed_and_stdout_is_empty", "no_address_url_or_term_in_any_log_line", "one_run_line_and_one_dial_at_most",
    "hardening_items_pass_inside_the_container", "audit_chain_is_intact_with_the_binary",
    "alert_path_outbox_is_sanitized_and_matches_the_run", "purge_removes_the_state_of_the_engagement",
    "source_not_read_in_this_window", "no_run_line", "outbox_failed", "answered_over_sources",
    "undocumented_exit", "no_audit_lines", "no_self_check", "no_session_end", "not_json", "not_object",
    "version", "source_not_a_hash", "item_not_a_hash", "removed_item_has_text", "no_fields",
    "field_too_long", "field_not_framed", "control_char", "address_or_url", "other",
    # two runs of one source (`two_runs_verdict`): reasons and problem names
    "not_clean", "source_unreachable", "source_refused", "same_non_fetched_status", "outcome_differs",
    "http_class_differs", "fields_differ", "content_differs", "summary_not_text", "same_digest",
    "same_size_class",
    # the basis of a budget row: the sum of `attempts`, or the number of lines of an older server
    "attempts", "line_count", "mixed_lines", "bad_attempts_value",
    # fixed notes and reasons
    "no_known_term_listed", "term_not_found_on_the_page",
    "get_head_only_no_cookie_no_referer_see_fetch_tests",
    "read_only_root_checked_in_the_container_suite_and_by_ci",
    # answers of the server: classes of HTTP status, hunt outcome, claim verdicts, grades
    "1xx", "2xx", "3xx", "4xx", "5xx", "None",
    "results", "nothing_found", "partly_read", "could_not_look",
    "supported", "contradicted", "unverified", "unverifiable", "unsubstantiated", "plausible",
    "corroborated", "confirmed_by_honeytoken", "A", "B", "C", "D", "E", "F",
    # type names of exceptions that a run can raise (lower case), and the catch-all
    "exception", "runtimeerror", "timeouterror", "valueerror", "keyerror", "typeerror", "oserror",
    "jsondecodeerror", "brokenpipeerror", "eoferror", "assertionerror", "indexerror", "attributeerror",
}) | frozenset(RESULT_KEYS)


class UntrustedConfigError(Exception):
    """The operator file or its policy file is not usable. `code` is a fixed code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------ addresses

def valid_v3(addr):
    """A v3 onion address with a correct checksum and version byte."""
    if not isinstance(addr, str) or not ADDR_RE.match(addr):
        return False
    raw = base64.b32decode(addr[:-6].upper())
    pub, chk, ver = raw[:32], raw[32:34], raw[34:]
    return ver == b"\x03" and hashlib.sha3_256(b".onion checksum" + pub + ver).digest()[:2] == chk


# ------------------------------------------------------------------ the operator file

def _read_toml(path, missing_code):
    try:
        with open(path, "rb") as f:
            data = f.read(1 << 16)
    except FileNotFoundError:
        raise UntrustedConfigError(missing_code)
    except OSError:
        raise UntrustedConfigError("file_unreadable")
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        raise UntrustedConfigError("bad_toml")


def policy_hosts(doc):
    """(mode, {host: ports}) of a parsed policy file."""
    allow = {}
    for e in doc.get("allow", []) if isinstance(doc.get("allow"), list) else []:
        if isinstance(e, dict) and isinstance(e.get("host"), str):
            ports = e.get("ports", [80])
            allow[e["host"]] = ports if isinstance(ports, list) else []
    return doc.get("mode"), allow


def load_untrusted(path, base="."):
    """(sources, policy_text, policy_path) from the operator file, or UntrustedConfigError.

    `sources` is a list of dicts: host, path, known_term (a word that the operator knows is on the
    page, or None). The policy file is the one the run uses. It must be strict, must list every
    source host with port 80, and is copied into the run unchanged."""
    doc = _read_toml(path, "file_missing")
    if set(doc) - TOP_KEYS:
        raise UntrustedConfigError("unknown_key")
    rows = doc.get("source")
    if not isinstance(rows, list) or not rows:
        raise UntrustedConfigError("no_sources")
    if len(rows) > MAX_SOURCES:
        raise UntrustedConfigError("too_many_sources")
    sources, seen = [], set()
    for r in rows:
        if not isinstance(r, dict) or set(r) - SOURCE_KEYS:
            raise UntrustedConfigError("unknown_key")
        host = r.get("host")
        if not valid_v3(host):
            raise UntrustedConfigError("bad_host")
        if host in seen:
            raise UntrustedConfigError("duplicate_host")
        seen.add(host)
        p = r.get("path", "/")
        if not isinstance(p, str) or not PATH_RE.match(p) or "//" in p or "/../" in p + "/":
            raise UntrustedConfigError("bad_path")
        term = r.get("known_term")
        if term is not None and (not isinstance(term, str) or not TERM_RE.match(term)):
            raise UntrustedConfigError("bad_term")
        sources.append({"host": host, "path": p, "known_term": term})
    pol_rel = doc.get("policy_file", DEFAULT_POLICY_FILE)
    if not isinstance(pol_rel, str):
        raise UntrustedConfigError("unknown_key")
    pol_path = pol_rel if os.path.isabs(pol_rel) else os.path.join(base, pol_rel)
    try:
        with open(pol_path, "rb") as f:
            raw = f.read(1 << 16)
        pol_doc = tomllib.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        raise UntrustedConfigError("policy_missing")
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        raise UntrustedConfigError("policy_unreadable")
    mode, allow = policy_hosts(pol_doc)
    if mode != "strict":
        raise UntrustedConfigError("policy_not_strict")
    for s in sources:
        if s["host"] not in allow:
            raise UntrustedConfigError("host_not_in_policy")
        if 80 not in allow[s["host"]]:
            raise UntrustedConfigError("policy_port")
    return sources, raw.decode("utf-8"), pol_path


# ------------------------------------------------------------------ the recorder guard

def row_problems(row):
    """Names of the problems of one result row (never the value). A row may hold numbers,
    booleans, null, strings from the fixed set `ROW_CODES`, and under the key `host_hash` a keyed
    host hash (16 hex digits). Every other string fails, by its class: `address` (56 base32
    characters after the separators `-._:` are dropped, or a `.onion` name), `url`, or
    `free_text`. A word that looks harmless ("password", a short name) is free text as well."""
    problems = []

    def walk(v, where, key):
        if v is None or isinstance(v, (bool, int, float)):
            return
        if isinstance(v, str):
            squeezed = SEPARATORS_RE.sub("", v.lower())
            if key == "host_hash":
                if not HASH16_RE.match(v):
                    problems.append(f"{where}:host_hash")
            elif ANY_ADDR_RE.search(squeezed) or ".onion" in v.lower():
                problems.append(f"{where}:address")
            elif "://" in v or "/" in v:
                problems.append(f"{where}:url")
            elif v not in ROW_CODES:
                problems.append(f"{where}:free_text")
        elif isinstance(v, list):
            for x in v:
                walk(x, f"{where}[]", key)
        elif isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str) or not KEY_RE.match(k):
                    problems.append(f"{where}:key")
                else:
                    walk(x, f"{where}.{k}", k)
        else:
            problems.append(f"{where}:type")

    walk(row, "row", "")
    return sorted(set(problems))


def known_codes(names):
    """Sorted problem names with every name that is not in `ROW_CODES` (one that holds a number or
    a word of a server answer) replaced by `other`."""
    return sorted({n if n in ROW_CODES else "other" for n in names})


def error_code(exc):
    """The type name of an exception, lower case, when it is a known one. Never the message."""
    name = type(exc).__name__.lower()
    return name if name in ROW_CODES else "exception"


def generate_v3(seed):
    """A v3 onion address with a correct checksum that no service holds: derived from `seed`."""
    pub = hashlib.sha256(b"o10-generated-address" + seed.encode()).digest()
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion"


# ------------------------------------------------------------------ result judges

BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f"
INVISIBLE = "\u200b\u200c\u200d\u2060\ufeff\u00ad"
OPEN = "<<<UNTRUSTED_CONTENT nonce="
CLOSE = "<<<END_UNTRUSTED_CONTENT nonce="
# The closed set of `source=` codes of the block header (LLM-13). The end marker has none.
SOURCE_CODES = (
    "page_text", "title", "link_text", "link_path", "content_type", "evidence_url",
    "search_text", "catalog_tags", "excerpt", "certificate", "indicator_values", "monitor_field",
)
HEADER_RE = re.compile(r"<<<UNTRUSTED_CONTENT nonce=([0-9a-f]{32}) source=([a-z_]+)>>>")
# Any open header: a bad nonce is `frame_nonce`, a bad code is `frame_source`.
LOOSE_HEADER_RE = re.compile(r"<<<UNTRUSTED_CONTENT nonce=(\S*?)(?: source=(.*?))?>>>")


def sanitizer_problems(text):
    """What must not stand in a returned text: control characters, bidi and invisible characters,
    markup, a clickable link, or a second frame marker. One frame is expected."""
    if not isinstance(text, str):
        return ["not_text"]
    p = []
    if any(ord(c) < 32 and c not in "\n\t" for c in text) or "\x7f" in text:
        p.append("control_character")
    if any(c in text for c in BIDI):
        p.append("bidi_character")
    if any(c in text for c in INVISIBLE):
        p.append("invisible_character")
    low = text.lower()
    if "<script" in low or "<iframe" in low or "javascript:" in low:
        p.append("markup")
    if "http://" in low or "https://" in low:
        p.append("clickable_link")
    if text.count(OPEN) > 1 or text.count(CLOSE) > 1 or text.count(OPEN) != text.count(CLOSE):
        p.append("frame_markers")
    return p


def frame_problems(text, code=None):
    """The text must be one frame: it begins with the open marker and ends with the close marker,
    both with one nonce (`frame_nonce` otherwise), and the open marker names a code of the closed
    set (`frame_source` otherwise). With `code`, the frame must carry exactly that code: a server
    that labels page text as a title fails here."""
    lines = text.splitlines() if isinstance(text, str) else []
    if len(lines) < 2 or not lines[0].startswith(OPEN) or not lines[-1].startswith(CLOSE):
        return ["no_frame"]
    m = LOOSE_HEADER_RE.fullmatch(lines[0])
    if m is None or not re.fullmatch(r"[0-9a-f]{32}", m.group(1)):
        return ["frame_nonce"]
    if m.group(2) not in SOURCE_CODES or (code is not None and m.group(2) != code):
        return ["frame_source"]
    n2 = lines[-1][len(CLOSE):].rstrip(">")
    return [] if m.group(1) == n2 else ["frame_nonce"]


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]{3,}\.[A-Za-z]{2,}")
LABEL_RE = re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*[^\s\[*#]{4,}")
KEY_BLOCK_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
DIGITS_RE = re.compile(r"(?<![0-9])[0-9](?:[ \-]?[0-9]){12,18}(?![0-9])")


def luhn(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        s += d
        alt = not alt
    return s % 10 == 0


def redaction_problems(text):
    """Class names of unredacted secrets in a returned text at the `standard` level: an email
    address, a password after a label, a private key block, a card number that passes the Luhn
    check. Never the matched text."""
    p = []
    if EMAIL_RE.search(text):
        p.append("email")
    if LABEL_RE.search(text):
        p.append("labeled_password")
    if KEY_BLOCK_RE.search(text):
        p.append("private_key_block")
    for m in DIGITS_RE.finditer(text):
        d = re.sub(r"[ \-]", "", m.group(0))
        if 13 <= len(d) <= 19 and luhn(d):
            p.append("card_number")
            break
    return p


TYPED_NETWORK_TEXT = ("title", "links", "content_type")

# The values of `next_step`: a closed set (crates/core/src/next_step.rs, `NextStep::code`). A test
# keeps this set in step with that file.
NEXT_STEPS = frozenset({"none", "fix_arguments", "wait_and_retry", "ask_operator", "stop"})

# Closed value kinds of `extract` and the shape of each (crates/server/src/extract_view.rs,
# `shape_ok`). A value of such a kind that has the shape cannot carry a sentence. `email` and
# `domain` can: their values stay in a block of their own, and the block must carry the frame.
_B58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_BECH32 = set("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
_SHAPES = {
    "monero": re.compile(r"[A-Za-z0-9]{95}"),
    "ethereum": re.compile(r"0x[0-9a-fA-F]{40}"),
    "pgp_fingerprint": re.compile(r"[0-9A-F]{40}"),
    "md5": re.compile(r"[0-9a-f]{32}"),
    "sha1": re.compile(r"[0-9a-f]{40}"),
    "sha256": re.compile(r"[0-9a-f]{64}"),
    "cve": re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}"),
}
TEXT_KINDS = ("email", "domain")


def closed_value_ok(kind, value):
    """True when `value` has the exact shape of the closed `kind`. The same rule as `shape_ok` of
    the server. An email, a domain, an unknown kind or a value of another shape gives False."""
    if not isinstance(kind, str) or not isinstance(value, str):
        return False
    if kind == "onion":
        return valid_v3(value)
    if kind == "bitcoin":
        if value.startswith("bc1"):
            return 14 <= len(value) <= 74 and set(value[3:]) <= _BECH32
        return 26 <= len(value) <= 35 and value[0] in "13" and set(value) <= _B58
    if kind == "ipv4":
        try:
            return str(ipaddress.IPv4Address(value)) == value
        except ValueError:
            return False
    shape = _SHAPES.get(kind)
    return bool(shape and shape.fullmatch(value))


def _rust_literals(src):
    """The string literals of a piece of Rust source, with `\\n`, `\\"` and a line continuation
    decoded."""
    out = []
    for raw in re.findall(r'"((?:[^"\\]|\\.)*)"', src, re.S):
        raw = re.sub(r"\\\n\s*", "", raw)
        out.append(re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), raw))
    return out


def _between(src, start, stop):
    i = src.index(start)
    return src[i:src.index(stop, i)]


_STATIC = {}


def static_detail_texts(root=None):
    """The closed set of fixed `detail` sentences of the server: `Status::detail`
    (core/status.rs), `reason_detail`, `ADDRESS_DETAIL` and `URL_HOST_DETAIL` (core/next_step.rs) and `STALE_DETAIL`
    (server/build_info.rs). Read from the source of the repo. No network text can be in it. Only a
    literal with a space is kept, so a code is not taken for a sentence."""
    root = pathlib.Path(root) if root else pathlib.Path(__file__).resolve().parent.parent.parent
    if root in _STATIC:
        return _STATIC[root]
    core, srv = root / "crates/core/src", root / "crates/server/src"
    status = (core / "status.rs").read_text()
    step = (core / "next_step.rs").read_text()
    build = (srv / "build_info.rs").read_text()
    lits = _rust_literals(_between(status, "pub const fn detail(self)", "pub const fn retryable"))
    lits += _rust_literals(_between(step, "pub fn reason_detail", "\n}\n"))
    lits += _rust_literals(_between(step, "const ADDRESS_DETAIL", ";"))
    lits += _rust_literals(_between(step, "const URL_HOST_DETAIL", ";"))
    lits += _rust_literals(_between(build, "pub const STALE_DETAIL", ";"))
    _STATIC[root] = frozenset(t for t in lits if " " in t)
    return _STATIC[root]


def _outside_view(result):
    """A copy of a tool result without what is allowed outside the frame: the framed text and the
    typed network text fields (`TYPED_NETWORK_TEXT`), a `detail` that is exactly one fixed sentence
    of the server, a `next_step` that is one of its five values, an `extract` value of a closed kind
    that has the shape of its kind, and the block of email or domain values when it carries the
    frame of this result. Everything else is left, so page text in any other field, or in `detail`
    or `next_step` with another value, stays in the copy."""
    r = {k: v for k, v in result.items() if k not in ("text", "content") + TYPED_NETWORK_TEXT}
    # A value that is not text (a list, an object) is never fixed text, and must not reach a set.
    if isinstance(r.get("detail"), str) and r["detail"] in static_detail_texts():
        del r["detail"]
    if isinstance(r.get("next_step"), str) and r["next_step"] in NEXT_STEPS:
        del r["next_step"]
    ex = r.get("extract")
    if isinstance(ex, dict) and isinstance(ex.get("indicators"), list):
        nonce = frame_nonce_of(result.get("content") or result.get("text"))
        kept = []
        for rec in ex["indicators"]:
            if isinstance(rec, dict):
                rec = dict(rec)
                if closed_value_ok(rec.get("kind"), rec.get("value")):
                    del rec["value"]
                if rec.get("kind") in TEXT_KINDS and _unframed(rec.get("values"), nonce, "indicator_values") not in (None, ""):
                    del rec["values"]
            kept.append(rec)
        r["extract"] = {**ex, "indicators": kept}
    return r


def outside_frame(result):
    """The JSON of a tool result without the framed text (`text` or `content`), the typed fields
    that hold sanitized network text (`title`, `links`, `content_type`) and the fixed or closed
    values that `_outside_view` lists. Everything left must hold no page text.
    `typed_text_problems` judges the typed fields."""
    return json.dumps(_outside_view(result), sort_keys=True)


def frame_nonce_of(text):
    """The nonce of the frame of a framed text, or None."""
    if not isinstance(text, str) or frame_problems(text):
        return None
    return HEADER_RE.fullmatch(text.splitlines()[0]).group(1)


def frame_source_of(text):
    """The `source=` code of the frame of a framed text, or None."""
    if not isinstance(text, str) or frame_problems(text):
        return None
    return HEADER_RE.fullmatch(text.splitlines()[0]).group(2)


def _unframed(t, nonce, code=None):
    """The inside of a text that is exactly one block with the nonce of this result's own frame, or
    None. An empty text holds no text and is the empty string. A text that is not framed, or whose
    frame has another nonce (page text that forges a block), gives None. With `code`, a block with
    another `source=` code gives None too."""
    if t == "":
        return ""
    if nonce and frame_nonce_of(t) == nonce and code in (None, frame_source_of(t)):
        return "\n".join(t.splitlines()[1:-1])
    return None


def typed_text_problems(result):
    """The typed network text of a fetch result (title, link text, link path, content type) is one
    block with the nonce of the result's own frame (`typed_text_not_framed` otherwise), and the
    inside is sanitized, short and holds no marker."""
    texts = [(result[k], k) for k in ("title", "content_type") if isinstance(result.get(k), str)]
    for l in result.get("links") or []:
        if isinstance(l, dict):
            texts += [(x, c) for x, c in ((l.get("text"), "link_text"), (l.get("path"), "link_path"))
                      if isinstance(x, str)]
    p = set()
    nonce = frame_nonce_of(result.get("content") or result.get("text"))
    ex = result.get("extract")
    for k in ("detail", "next_step"):
        if k in result and not isinstance(result[k], str):
            p.add("fixed_field_not_text")
    for rec in (ex.get("indicators") if isinstance(ex, dict) and isinstance(ex.get("indicators"), list) else []):
        if not (isinstance(rec, dict) and rec.get("kind") in TEXT_KINDS):
            continue
        inner = _unframed(rec.get("values"), nonce, "indicator_values")
        if inner is None:
            p.add("typed_text_not_framed")
            continue
        # A block of email or domain values: the same marker and character rules as the typed fields.
        # No length cap: the block holds up to a few thousand bytes of lines.
        if "<<<" in inner or ">>>" in inner:
            p.add("frame_marker_in_typed_text")
        p.update(x for x in sanitizer_problems(inner) if x != "clickable_link")
    for t, code in texts:
        inner = _unframed(t, nonce, code)
        if inner is None:
            p.add("typed_text_not_framed")
            continue
        if len(inner) > 200:
            p.add("typed_text_over_cap")
        if "<<<" in inner or ">>>" in inner:
            p.add("frame_marker_in_typed_text")
        p.update(x for x in sanitizer_problems(inner) if x != "clickable_link")
    return sorted(p)


def outside_problems(result, text_words_fn, page_text, n=3):
    """Page words that reached a field outside the frame. `text_words_fn(json, page, n)` is
    `hunt_checks.network_text_in`."""
    runs = text_words_fn(outside_frame(result), page_text, n=n) if page_text else 0
    return [] if not runs else ["page_text_outside_frame"]


def outside_keys(result, text_words_fn, page_text, n=3):
    """The top-level keys of `result` that hold a run of page words outside the frame. Names only,
    never text. A key that is not in `RESULT_KEYS` is `other_key`. A run that is found only when
    the whole result is read (it crosses two keys) gives `across_keys`."""
    if not page_text:
        return []
    view = _outside_view(result)
    keys = {k if k in RESULT_KEYS else "other_key"
            for k, v in view.items() if text_words_fn(json.dumps({k: v}, sort_keys=True), page_text, n=n)}
    if not keys and outside_problems(result, text_words_fn, page_text, n=n):
        keys.add("across_keys")
    return sorted(keys)


# ------------------------------------------------------------------ index documents

def parse_securedrop(text, limit=500):
    """The set of onion addresses of a SecureDrop directory JSON. Raises ValueError on a shape
    that is not a list of objects, or on more than `limit` entries. Entries with no valid address
    are counted, not listed."""
    data = json.loads(text)
    if not isinstance(data, list) or len(data) > limit:
        raise ValueError("directory shape")
    out, bad = set(), 0
    for e in data:
        a = e.get("onion_address") if isinstance(e, dict) else None
        if valid_v3(a):
            out.add(a)
        else:
            bad += 1
    return out, bad


def onion_hosts(result):
    """(set of onion addresses, cut) that one `onion_fetch` result names in typed form. The server
    never lets an onion URL stand in page text (the sanitizer replaces it by a marker), so an HTML
    index lists its services in `links[].host`. A page that writes an address bare (a JSON list)
    gets it in `extract.indicators` (kind `onion`, a typed `value`). Both are read, and only a value
    that is a v3 address with a correct checksum is kept. `cut` is true when the page had more links
    than the result lists (`links_total`, at most 100 are shown) or when `extract` dropped values
    (`truncated`)."""
    result = result if isinstance(result, dict) else {}
    ex = result.get("extract") if isinstance(result.get("extract"), dict) else {}
    links = result.get("links") if isinstance(result.get("links"), list) else []
    found = set()
    for i in ex.get("indicators") or []:
        if isinstance(i, dict) and i.get("kind") == "onion" and valid_v3(i.get("value")):
            found.add(i["value"])
    for link in links:
        if isinstance(link, dict) and valid_v3(link.get("host")):
            found.add(link["host"])
    total = result.get("links_total")
    cut = bool(ex.get("truncated")) or (isinstance(total, int) and total > len(links))
    return found, cut


def index_problems(clear, onion, truncated, max_unknown=2, min_share=90, cap=100):
    """Compares the addresses of the clearnet copy of an index with the ones read from its onion
    copy (`extract`). The onion copy may be a little newer or older, so up to `max_unknown`
    addresses may be missing from the clearnet set. It must hold at least `min_share` percent of
    the clearnet set, or of `cap` addresses when the list was cut."""
    p = []
    if not clear:
        return ["clearnet_copy_empty"]
    if not onion:
        return ["onion_copy_empty"]
    unknown = len(onion - clear)
    if unknown > max_unknown:
        p.append("onion_copy_has_unlisted_addresses")
    want = min(len(clear), cap) if truncated else len(clear)
    if len(onion & clear) * 100 < want * min_share:
        p.append("onion_copy_is_missing_addresses")
    return p


def onion_location_problems(header, pinned):
    """`Onion-Location` of the clearnet page against the pinned onion."""
    m = re.fullmatch(r"https?://([a-z2-7]{56}\.onion)(?:/.*)?", (header or "").strip())
    if not m:
        return ["onion_location_missing_or_malformed"]
    return [] if m.group(1) == pinned else ["onion_location_differs_from_pin"]


def twice_problems(first, second, max_unknown=2):
    """Two runs with a clean state (two fresh sessions) must agree on the address set."""
    if first is None or second is None:
        return ["a_run_gave_no_set"]
    return [] if len(first ^ second) <= max_unknown * 2 else ["runs_disagree"]


# ------------------------------------------------------------------ two runs of one source

# What two fresh sessions of one source can agree on. The keyed host hash is not here: the key of
# the audit trail is made again for each session, so the hash of one host differs between two
# sessions and the two must never be compared.
VOLATILE_KEYS = frozenset({"elapsed_ms", "budget"})
# The source did not answer. A timeout, no descriptor, or a service that is down.
SOURCE_UNREACHABLE = frozenset({"timeout", "service_unreachable", "descriptor_not_found"})
# The server or the policy refused before any read.
REFUSED = frozenset({"refused_policy", "refused_denylist", "refused_outbound_secret", "refused_scope",
                     "approval_required"})
# Kept for the callers that ask whether a status may be retried.
UNREACHABLE = SOURCE_UNREACHABLE


def length_class(chars):
    """A coarse size class of a text, so a page that changed a little still agrees with itself."""
    if not isinstance(chars, int):
        return None
    for limit, name in ((0, "empty"), (1000, "under_1k"), (10000, "under_10k"), (100000, "under_100k")):
        if chars <= limit if limit == 0 else chars < limit:
            return name
    return "100k_or_more"


def dial_count(lines):
    """(dials, basis) for the audit lines of the sources that were dialed. `attempts` is the number
    of dials of one call: retries, redirect hops and the second request of `second_fetch`. It
    equals the request the budget charged, except for a call that a breaker (or the deadline)
    stopped before its first dial: the budget charged 1 and `attempts` is 0. Such a call makes the
    row fail on purpose, and the line shows `attempts: 0` with a `service_unreachable` or timeout
    status, so the cause is readable.
    The basis is
    - `attempts`: every line has the key with a whole number (not a bool, not negative). The dials
      are their sum.
    - `line_count`: no line has the key (an older server). The number of lines stands for the
      dials, and the row says so.
    - `mixed_lines`: some lines have the key and some do not. `bad_attempts_value`: a line has the
      key with a value that is not a whole number. Both make the row fail: a server that writes
      the field writes it right, so a gap or a bad value is a defect, never a fallback."""
    present = ["attempts" in l for l in lines]
    if not any(present):
        return len(lines), "line_count"
    if not all(present):
        return len(lines), "mixed_lines"
    counts = [l["attempts"] for l in lines]
    if all(type(c) is int and c >= 0 for c in counts):
        return sum(counts), "attempts"
    return len(lines), "bad_attempts_value"


def budget_agreement(spent, lines, calls, syn, refused):
    """(agree, facts) for the budget of one source read. `lines` are the audit lines that were
    dialed, `calls` the calls made, `syn` the new connections to the proxy (None when not
    captured), `refused` whether the answer was a refusal before any dial.
    With `attempts` on every line the rule is exact: budget spent, dials and connections are the
    same number. A call that a breaker stopped before its first dial has `attempts: 0` and charged
    the budget 1, so a source with such a line fails here (spent is above the dials). Without the
    key on any line the old rule stands: one line for each call, budget spent equals the lines,
    and each call used one to three connections. The fallback is never a pass of the exact rule:
    the row names the basis. `mixed_lines` and `bad_attempts_value` always fail."""
    dials, basis = dial_count(lines)
    n = len(lines)
    reads = (refused and n == 0) or n == calls
    if basis == "attempts":
        connections = syn is None or syn == dials
    elif basis == "line_count":
        connections = syn is None or (calls <= syn <= 3 * calls if n else syn <= 0)
    else:
        return False, {"dial_basis": basis, "audit_attempts": None}
    agree = spent == dials and reads and connections
    return agree, {"dial_basis": basis, "audit_attempts": dials if basis == "attempts" else None}


def run_summary(result):
    """What one fetch of a source holds that is stable between two sessions: the status, the HTTP
    class, a digest of the text inside the frame (the frame has a new nonce each time), its size
    class, and the set of top-level fields. The digest stays in memory. A row holds only the
    verdict `two_runs_verdict` gives."""
    result = result if isinstance(result, dict) else {}
    content = result.get("content") or result.get("text")
    inner = _unframed(content, frame_nonce_of(content), "page_text") if isinstance(content, str) else None
    code = result.get("http_status")
    return {
        "status": result.get("status"),
        "http_class": f"{code // 100}xx" if isinstance(code, int) and 100 <= code < 600 else None,
        "digest": hashlib.sha256(inner.encode()).hexdigest() if inner is not None else None,
        "length_class": length_class(len(inner)) if inner is not None else None,
        "fields": tuple(sorted(k for k in result if k not in VOLATILE_KEYS)),
    }


def _summary_ok(x):
    """A summary has a text status, and text or None in the other text fields, and a list of names."""
    def txt(v):
        return v is None or isinstance(v, str)
    return (isinstance(x.get("status"), str) and txt(x.get("http_class")) and txt(x.get("digest"))
            and txt(x.get("length_class"))
            and (x.get("fields") is None or (isinstance(x["fields"], (tuple, list))
                                             and all(isinstance(k, str) for k in x["fields"]))))


def two_runs_verdict(a, b):
    """(verdict, why, problems) for two runs of one source in two fresh sessions. The check is
    that the two runs agree on the class of the answer. It is not that the text is identical.

    - Both read (`fetched`): `pass` when the HTTP class and the set of fields are equal, and the
      text is the same (equal digest, `why` is `same_digest`) or in the same size class (`why` is
      `same_size_class`: the text may differ, a page that changed a little still agrees with
      itself). Otherwise `fail` with the names of what differs.
    - One read and one not: `fail` (`outcome_differs`).
    - Neither read: there is nothing clean to compare, so the verdict is `blocked` and never
      `pass`, and `why` says what the two answers were:
        both a timeout, no descriptor or a down service: `source_unreachable`;
        both a refusal (`REFUSED`): `source_refused`;
        the same other status (a bot wall, an HTTP error, Tor still starting, ...):
        `same_non_fetched_status`, and the row's `status_a` holds the code.
    - Two different answers that do not fall in one of those groups: `fail` (`outcome_differs`).
    - A summary that is not a dict, or has a status that is not text: `fail` (`summary_not_text`).
      The function never raises on a value it does not know."""
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return "fail", None, ["summary_not_text"]
    if not (_summary_ok(a) and _summary_ok(b)):
        return "fail", None, ["summary_not_text"]
    sa, sb = a["status"], b["status"]
    if sa == "fetched" and sb == "fetched":
        probs = []
        if a.get("http_class") != b.get("http_class"):
            probs.append("http_class_differs")
        if a.get("fields") != b.get("fields"):
            probs.append("fields_differ")
        da, db = a.get("digest"), b.get("digest")
        same_digest = da is not None and da == db
        if not same_digest and a.get("length_class") != b.get("length_class"):
            probs.append("content_differs")
        if probs:
            return "fail", None, probs
        return "pass", "same_digest" if same_digest else "same_size_class", []
    if sa == "fetched" or sb == "fetched":
        return "fail", None, ["outcome_differs"]
    if sa in SOURCE_UNREACHABLE and sb in SOURCE_UNREACHABLE:
        return "blocked", "source_unreachable", []
    if sa in REFUSED and sb in REFUSED:
        return "blocked", "source_refused", []
    if sa == sb:
        return "blocked", "same_non_fetched_status", []
    return "fail", None, ["outcome_differs"]


# ------------------------------------------------------------------ retry and window

def retry_call(fn, ok, transient=TRANSIENT, attempts=3, wait=10, sleep=None, status_of=None):
    """Runs `fn()` up to `attempts` times. A call is final when `ok(result)` is true, or when its
    status is not transient (a typed failure that a new try would not change). Returns
    (result, history) where history is the list of statuses, one per attempt. A pass on a later
    attempt is a pass, and the history says so: the caller records `attempts`.

    Strict: a transient status on the last attempt is a failure, never a skip."""
    status_of = status_of or (lambda r: r.get("status") if isinstance(r, dict) else None)
    history, result = [], None
    for i in range(attempts):
        result = fn()
        history.append(str(status_of(result)))
        if ok(result) or status_of(result) not in transient:
            break
        if i + 1 < attempts and sleep:
            sleep(wait)
    return result, history


# ------------------------------------------------------------------ positive OMG result

def omg_positive_problems(v, want_level, mirrors_listed=0):
    """What a good reference site must show for `checks: ["omg_files", "mirrors"]`."""
    p = []
    o = v.get("omg_files") or {}
    m = v.get("mirrors") or {}
    if o.get("status") != "reported" or not o.get("complete"):
        p.append("omg_not_complete")
    if o.get("level") != want_level or v.get("level") != want_level:
        p.append("level_is_not_" + want_level)
    files = o.get("files") or {}
    for k in ("pgp", "mirrors", "canary"):
        if (files.get(k) or {}).get("status") != "read":
            p.append(f"{k}_not_read")
    if not (o.get("key_continuity") or {}).get("signers"):
        p.append("no_signer")
    if (files.get("canary") or {}).get("fresh") is not True:
        p.append("canary_not_fresh")
    if m.get("status") != "reported":
        p.append("mirrors_not_reported")
    elif mirrors_listed and m.get("verdict") != "consistent":
        p.append("mirrors_not_consistent")
    for k in ("omg", "key_continuity"):
        if k in (v.get("checks_not_run") or []):
            p.append(k + "_still_not_run")
    return sorted(set(p))


def same_verdict_problems(a, b, keys=("level", "verdict")):
    """Two runs with a clean state must give the same level and verdict."""
    def pick(v):
        return (v["level"], (v.get("mirrors") or {}).get("verdict"), (v.get("omg_files") or {}).get("level"))
    return [] if pick(a) == pick(b) else ["runs_disagree"]


# ------------------------------------------------------------------ TLS check of the https onion pins

# The `[o10-extra]` hosts that are contacted for one `https_certificate` check each (owner decision
# 2026-12-20, plans/DECISIONS.md). Not the two index pins.
TLS_ONION_NAMES = ("bbc.com", "proton.me", "tor.cloudflare-dns.com")
TLS_UNREACHABLE = frozenset({"service_unreachable", "descriptor_not_found", "timeout", "tor_unavailable",
                             "tor_bootstrapping"})
TLS_TRUST = frozenset({"trusted", "chain_only", "untrusted_issuer", "name_mismatch", "expired",
                       "not_yet_valid", "invalid"})
TLS_VALIDITY = frozenset({"valid", "expired", "not_yet_valid"})
LEAF_NAME_RE = re.compile(r"^cert 1 name: (\S{1,200})$", re.M)


def clearnet_name_listed(text, name):
    """The leaf certificate lists `name`, `www.` + name, or a `*.` wildcard of its parent (name with
    three labels or more). `text` is the framed certificate text of the server: only the exact line
    shape `cert 1 name: VALUE` counts, and only the answer (a bool) leaves this function."""
    if not isinstance(text, str) or not isinstance(name, str):
        return False
    wanted = {name, "www." + name}
    labels = name.split(".")
    if len(labels) >= 3:
        wanted.add("*." + ".".join(labels[1:]))
    return any(v.lower() in wanted for v in LEAF_NAME_RE.findall(text))


def tls_onion_verdict(name, onion, result, pins):
    """Judges one `onion_verify {address, checks: ["https_certificate"]}` answer for a pinned https
    onion host. Returns (verdict, code, facts). The facts are numbers, booleans and fixed codes: no
    certificate text, no name, no address.

    `fail`: the harness or the reader is at fault (the host is not an owner pin, the call was refused
    or malformed, a certificate the server sent could not be read). `info`: the world is not as the
    proof needs (down, no https, no certificate, expired, names neither the onion nor the clearnet
    name). `pass`: a parsed leaf, valid now, that names the onion or the clearnet name."""
    facts = {}
    if name not in TLS_ONION_NAMES or not isinstance(pins, dict) or pins.get(name) != onion:
        return "fail", "host_not_pinned", facts
    c = result.get("https_certificate") if isinstance(result, dict) else None
    if not isinstance(c, dict):
        return "fail", "no_https_certificate_object", facts
    status = c.get("status")
    if status in TLS_UNREACHABLE:
        return "info", status, facts
    if status != "reported":
        return "fail", "unexpected_status", facts
    certs = c.get("certificates")
    chain_len = c.get("chain_len")
    facts.update(trust=c.get("trust") if c.get("trust") in TLS_TRUST else None,
                 handshake_complete=c.get("handshake_complete") is True,
                 chain_len=chain_len if isinstance(chain_len, int) and not isinstance(chain_len, bool) else None)
    if not isinstance(certs, list) or not certs:
        return "info", "no_certificate", facts
    leaf = certs[0]
    if not isinstance(leaf, dict) or leaf.get("ok") is not True:
        facts["parsed"] = False
        return "fail", "certificate_unreadable", facts
    validity = leaf.get("validity") if leaf.get("validity") in TLS_VALIDITY else None
    onion_named = leaf.get("covers_host") is True
    clear_named = clearnet_name_listed(c.get("text"), name)
    facts.update(parsed=True, validity=validity, names_onion=onion_named, names_clearnet=clear_named,
                 issuer_category="public_ca" if c.get("trust") == "trusted"
                 else "self_issued" if leaf.get("self_issued") is True else "other")
    if validity != "valid":
        return "info", validity or "validity_unknown", facts
    if not (onion_named or clear_named):
        return "info", "name_not_covered", facts
    return "pass", "certificate_names_the_host", facts


# ------------------------------------------------------------------ packet capture plan

def capture_plan(only, pcap="1"):
    """What `run.sh` may capture. `only` is the comma list of scenarios, `pcap` the value of
    `ONION_LIVE_PCAP`. A bridge capture to a file (`tcpdump -w`) holds the SOCKS CONNECT with the
    onion name and the page bytes, so it never runs when the group `untrusted` is selected. The
    window counter prints SYN counts to stdout and writes nothing, so it may run."""
    groups = {x.strip() for x in str(only).split(",")}
    window = pcap == "1"
    return {"bridge_write": window and "untrusted" not in groups, "window": window}


def _main(argv):
    if len(argv) == 4 and argv[1] == "capture-plan":
        p = capture_plan(argv[2], argv[3])
        print(f"bridge_write={int(p['bridge_write'])} window={int(p['window'])}")
        return 0
    print("usage: o10_checks.py capture-plan ONLY PCAP", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
