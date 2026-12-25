"""Pure checks for the live run of the `watch` service (tests/live/watch_live.py). No I/O, no
network, no Docker.

Every check returns facts and never the text it matched, so a failure line holds no address, term
or page text. Each one has a known-false case in tests/live/test_watch_checks.py (in
`make live-check`): a planted violation must make it fail.
"""
import importlib.util
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("hunt_checks", os.path.join(HERE, "hunt_checks.py"))
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)

RUN_RE = re.compile(
    r"^watch: run monitor=(?P<monitor>[a-z0-9_-]+) sources=(?P<sources>\d+) answered=(?P<answered>\d+) "
    r"new=(?P<new>\d+) changed=(?P<changed>\d+) removed=(?P<removed>\d+) down=(?P<down>\d+) "
    r"up=(?P<up>\d+) degraded=(?P<degraded>\d+) outbox_failed=(?P<outbox_failed>\d+)"
    r"(?: index_added=(?P<index_added>\d+) index_known=(?P<index_known>\d+) index_refused=(?P<index_refused>\d+) "
    r"index_evicted=(?P<index_evicted>\d+) index_error=(?P<index_error>[a-z0-9_]+))?$", re.M)
REFUSED_RE = re.compile(r"^watch: refused monitor=(?P<monitor>[a-z0-9_-]+) reason=(?P<reason>[a-z0-9_]+)$", re.M)
HEX32 = re.compile(r"[0-9a-f]{32}")
SUBJECT_ID = re.compile(r"s-[0-9a-f]{10}")

# The exit codes of docs/reference/monitors.md ("Exit codes").
EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_REFUSED, EXIT_NOT_READY, EXIT_BUDGET, EXIT_SIGNAL = 0, 1, 2, 3, 4, 5, 75
DOCUMENTED_EXITS = {0, 1, 2, 3, 4, 5, 75, 77, 78}

# What the audit line of a source that was read from the site can say about a failure.
SITE_FAILURES = {"timeout", "service_unreachable", "descriptor_not_found", "http_error"}
HARDENING_ITEMS = ("non_root", "no_capabilities", "no_new_privileges", "seccomp_filter", "read_only_root",
                   "no_default_route", "socks_greeting", "policy_parses")


def parse_runs(text, monitor=None):
    """The run lines of a stderr text, as dicts of ints (and the monitor id)."""
    out = []
    for m in RUN_RE.finditer(text):
        # The index fields are there only when `[watch] local_index` is true.
        d = {k: (v if k in ("monitor", "index_error") else int(v)) for k, v in m.groupdict().items() if v is not None}
        if monitor is None or d["monitor"] == monitor:
            out.append(d)
    return out


def parse_refusals(text, monitor=None):
    return [m.groupdict() for m in REFUSED_RE.finditer(text)
            if monitor is None or m.group("monitor") == monitor]


def run_problems(run, sources=None, answered=None, down=None):
    """Why a run line is not what a scenario expects. A list of codes, empty when it fits. `new`,
    `changed` and `removed` are checked by the caller, which knows the page."""
    if run is None:
        return ["no_run_line"]
    bad = []
    for key, want in (("sources", sources), ("answered", answered), ("down", down)):
        if want is not None and run[key] != want:
            bad.append(f"{key}_{run[key]}_want_{want}")
    if run["outbox_failed"] != 0:
        bad.append("outbox_failed")
    if run["answered"] > run["sources"]:
        bad.append("answered_over_sources")
    return bad


def is_complete(run):
    """The run read every listed source. The CLI prints no coverage verdict, so this is the only
    form of `complete` that the output shows."""
    return run["sources"] > 0 and run["answered"] == run["sources"]


def exit_problems(code, want):
    """`want` is one code or a set. An exit code that the guide does not list fails always."""
    wanted = {want} if isinstance(want, int) else set(want)
    bad = []
    if code not in DOCUMENTED_EXITS:
        bad.append("undocumented_exit")
    if code not in wanted:
        bad.append(f"exit_{code}_want_{sorted(wanted)}")
    return bad


def log_scan(name, text, terms=()):
    """(ok, facts) for the stderr of a watch container: no address, `.onion`, URL, `torproject`,
    word `tor` or watch term. Compose's own progress lines are not in it (the driver uses
    `--progress quiet`)."""
    return hc.scan_log(name, text, terms, tor_word=True)


def audit_problems(lines):
    """Why the audit lines of a watch container are not whole: no startup self-check, a hardening
    item that is not `pass`, or no `session_end`. Codes, empty when fine."""
    if not lines:
        return ["no_audit_lines"]
    bad = []
    checks = [l for l in lines if l.get("kind") == "self_check"]
    if not checks:
        bad.append("no_self_check")
    else:
        got = checks[0].get("checks", {})
        for item in HARDENING_ITEMS:
            if got.get(item) != "pass":
                bad.append(f"{item}_{got.get(item)}")
    if lines[-1].get("kind") != "session_end":
        bad.append("no_session_end")
    return bad


def fetch_lines(lines):
    """Audit lines of source reads of a watch process (tool `onion_fetch` with a `host`)."""
    return hc.source_fetch_lines(lines)


def dialed_lines(lines):
    return hc.dialed(lines)


def zero_dial(lines):
    """(ok, facts) for a run that must not dial: no audit line of a source that left the server.
    Refused sources have a line with a `refused_*` status, and they are not dials."""
    d = dialed_lines(lines)
    return not d, {"audit_dialed_sources": len(d), "audit_source_lines": len(fetch_lines(lines)),
                   "statuses": sorted({str(l.get("status")) for l in fetch_lines(lines)})}


def typed_failure(lines):
    """(ok, statuses): every dialed source line failed with a status that is about the site, and
    none read a page."""
    d = dialed_lines(lines)
    st = sorted({str(l.get("status")) for l in d})
    return bool(d) and all(s in SITE_FAILURES for s in st), st


FRAME_RE = re.compile(
    r"<<<UNTRUSTED_CONTENT nonce=([0-9a-f]{32}) source=monitor_field>>>\n(.*)\n<<<END_UNTRUSTED_CONTENT nonce=\1>>>", re.S)


def unframe(value):
    """(nonce, inner) when the value is exactly one UNTRUSTED_CONTENT block, else None. The inner
    text holds no marker of its own."""
    m = FRAME_RE.fullmatch(value) if isinstance(value, str) else None
    if m is None or "<<<" in m.group(2) or ">>>" in m.group(2):
        return None
    return m.group(1), m.group(2)


def outbox_problems(text, want_events=None, max_field=200):
    """Why an outbox is not clean. Every line is JSON of format 2 with the keys the guide lists,
    hashes (32 hex) for `source` and `item`, no address or URL anywhere, every field value exactly
    one UNTRUSTED_CONTENT block (one nonce for the line) whose inner text has no control character
    and at most `max_field` characters. `want_events` is a set: an event outside it fails.
    Returns (codes, counts by event)."""
    bad = set()
    events = {}
    for raw in text.splitlines():
        if not raw.strip():
            continue
        try:
            o = json.loads(raw)
        except ValueError:
            bad.add("not_json")
            continue
        if not isinstance(o, dict):
            bad.add("not_object")
            continue
        ev = o.get("event")
        events[ev] = events.get(ev, 0) + 1
        if o.get("v") != 2:
            bad.add("version")
        for k in ("at", "engagement", "monitor", "mode", "subject", "source", "source_n"):
            if k not in o:
                bad.add(f"missing_{k}")
        # The monitors file names the subject by a label. The outbox shows the opaque id only.
        if not SUBJECT_ID.fullmatch(str(o.get("subject", ""))):
            bad.add("subject_not_opaque")
        if not HEX32.fullmatch(str(o.get("source", ""))):
            bad.add("source_not_a_hash")
        if ev in ("item_new", "item_changed", "item_removed") and not HEX32.fullmatch(str(o.get("item", ""))):
            bad.add("item_not_a_hash")
        if ev == "item_removed" and "fields" in o:
            bad.add("removed_item_has_text")
        if ev in ("item_new", "item_changed"):
            fields = o.get("fields")
            if not isinstance(fields, dict) or not fields:
                bad.add("no_fields")
            else:
                nonces = set()
                for v in fields.values():
                    if v == "":
                        continue  # an empty value holds no text and stays empty
                    framed = unframe(v)
                    if framed is None:
                        bad.add("field_not_framed")
                        continue
                    nonces.add(framed[0])
                    if len(framed[1]) > max_field:
                        bad.add("field_too_long")
                    elif hc.CTRL_RE.search(framed[1]):
                        bad.add("control_char")
                if len(nonces) > 1:
                    bad.add("field_nonces_differ")
        if want_events is not None and ev not in want_events:
            bad.add(f"event_{ev}")
        flat = raw
        if hc.ADDR_RE.search(flat) or ".onion" in flat.lower() or "://" in flat:
            bad.add("address_or_url")
    return sorted(bad), events


def parse_stat(text):
    """Rows of `stat -c '%a %u:%g %s %n'`: (mode, owner, size, path)."""
    rows = []
    for line in text.splitlines():
        parts = line.split(" ", 3)
        if len(parts) == 4 and parts[0].isdigit() and parts[2].isdigit():
            rows.append((parts[0], parts[1], int(parts[2]), parts[3]))
    return rows


def state_problems(rows, need_files=("log", "salt", "outbox.jsonl")):
    """Why a state volume listing is wrong: a folder that is not 0700 or a file that is not 0600,
    an owner that is not 65532:65532, or an engagement folder without the files named in
    `need_files` (at least one folder must hold them all). `index` and `expiry` may be there too."""
    bad = set()
    folders = {}
    for mode, owner, _size, path in rows:
        is_dir = path in ("/state",) or re.fullmatch(r"/state/e-[0-9a-f]{32}", path)
        if owner != "65532:65532":
            bad.add("owner")
        if is_dir and mode != "700":
            bad.add("dir_mode")
        if not is_dir and mode != "600":
            bad.add("file_mode")
        m = re.fullmatch(r"/state/(e-[0-9a-f]{32})/([^/]+)", path)
        if m:
            folders.setdefault(m.group(1), set()).add(m.group(2))
        elif not is_dir:
            bad.add("unexpected_path")
    if not any(set(need_files) <= files for files in folders.values()):
        bad.add("files_missing")
    extra = {f for files in folders.values() for f in files} - set(need_files) - {"index", "expiry"}
    if extra:
        bad.add("unexpected_file")
    return sorted(bad)


def folders_of(rows):
    """name -> sorted file names, for the engagement folders of a listing."""
    out = {}
    for _mode, _owner, _size, path in rows:
        m = re.fullmatch(r"/state/(e-[0-9a-f]{32})(?:/([^/]+))?", path)
        if m:
            out.setdefault(m.group(1), [])
            if m.group(2):
                out[m.group(1)].append(m.group(2))
    return {k: sorted(v) for k, v in out.items()}


def listing_denied(text):
    """True when a listing by another user was refused and showed nothing."""
    return "permission denied" in text.lower() and not re.search(r"\be-[0-9a-f]{32}\b", text)


def read_only_refused(text):
    return "read-only file system" in text.lower()


def mount_read_only(inspect_mounts, dest="/state"):
    """True when the container mounts `dest` read-only. `inspect_mounts` is the `.Mounts` list of
    `docker inspect`. A missing mount is False."""
    for m in inspect_mounts or []:
        if m.get("Destination") == dest:
            return m.get("RW") is False
    return False


def hardening_problems(inspect, user="65532:65532"):
    """Why a container (the `docker inspect` object) is not the hardened watcher: a user other than
    the image user, a writable root, capabilities, no `no-new-privileges`, or no seccomp profile
    that denies by default."""
    hc_ = inspect.get("HostConfig", {})
    bad = []
    if inspect.get("Config", {}).get("User") != user:
        bad.append("user")
    if hc_.get("ReadonlyRootfs") is not True:
        bad.append("writable_root")
    if "ALL" not in (hc_.get("CapDrop") or []):
        bad.append("caps_not_dropped")
    opts = hc_.get("SecurityOpt") or []
    if "no-new-privileges:true" not in opts and "no-new-privileges" not in opts:
        bad.append("no_new_privileges")
    prof = [o for o in opts if o.startswith("seccomp=")]
    if not prof or "SCMP_ACT_ERRNO" not in prof[0]:
        bad.append("no_default_deny_profile")
    if hc_.get("Privileged"):
        bad.append("privileged")
    if hc_.get("PortBindings"):
        bad.append("published_port")
    return bad


def gap_problems(first_ms, second_ms, gap_s, tolerance_s=0):
    """`first_ms` is the earliest time the first run on a host can have started, and `second_ms` the
    time the second read on that host ended (audit times, ms). The second run started at least `gap_s`
    after the first one, so it ended at least `gap_s` after `first_ms`. A run made at once ends
    seconds after the first."""
    d = (second_ms - first_ms) / 1000
    if d < 0:
        return ["out_of_order"]
    return [] if d >= gap_s - tolerance_s else [f"gap_{round(d)}s_want_{gap_s - tolerance_s}"]


def stop_problems(code, seconds, limit_s):
    """A container that was stopped with SIGTERM: exit 0, within the limit. 137 is a kill."""
    bad = []
    if code != 0:
        bad.append(f"exit_{code}")
    if seconds >= limit_s:
        bad.append("too_slow")
    return bad


def log_ends_whole(last_byte):
    """The state log ends with a line feed: no torn tail after a stop."""
    return last_byte == b"\n"


def missing_syscalls(traced, allowed):
    """Syscalls the watcher made that watch.json does not allow. `execve` and the calls of the
    tracer itself are not in `traced` by the caller's choice (the first execve is strace's)."""
    return sorted(set(traced) - set(allowed))


def allowed_names(profile):
    """Every syscall name that a seccomp profile allows, on any architecture."""
    return {n for e in profile["syscalls"] if e["action"] == "SCMP_ACT_ALLOW" for n in e["names"]}


def no_other_hosts(addresses, pinned, generated):
    """The hosts a run's policy allows must be pinned Tor Project services or addresses this run
    made up. Returns the count of others (0 is fine)."""
    return len([a for a in addresses if a not in pinned and a not in generated])


# ------------------------------------------------------------------ W8: onion_monitor_findings

EVENT_KINDS = ("item_new", "item_changed", "item_removed", "source_down", "source_up", "parser_degraded")
HISTORY_KEYS = ["first_seen", "history", "history_total", "last_seen", "monitor_id", "runs_listed", "runs_read",
                "source", "totals"]
# The top level keys of an `onion_monitor_findings` result with no `history`: the keys of
# `render()` in crates/server/src/monitor_tool.rs (the schema in crates/server/src/manifest.rs lists
# them, and `history` and `source_history` come only with `history`). `next_step` is on every `ok`
# result.
DEFAULT_KEYS = ["engagement_id", "events_offset", "kind", "monitor_id", "more", "next_events_offset", "next_since_run",
                "next_step", "returned", "runs", "runs_in_log", "runs_matching", "since_at", "since_run", "status",
                "unattributed_updates"]


def run_view_facts(result):
    """From the run view of a result: per (monitor, source hash) the runs that listed it, the runs that
    read it and the events of each kind per run. The oracle for the history view. `None` when the
    view is cut or paged, because then the numbers are not all there."""
    if result.get("more") or result.get("unattributed_updates"):
        return None
    facts = {}
    for r in result.get("runs", []):
        if r.get("events_cut") or r.get("events_skipped"):
            return None
        for s in r.get("sources", []):
            f = facts.setdefault((r["monitor_id"], s["source"]),
                                 {"listed": [], "read": [], "per_run": {}, "totals": dict.fromkeys(EVENT_KINDS, 0)})
            f["listed"].append((r["run"], r["at"]))
            if s["read"]:
                f["read"].append((r["run"], r["at"]))
            counts = dict.fromkeys(EVENT_KINDS, 0)
            for e in s["events"]:
                counts[e["event"]] += 1
            if len(s["events"]) != s["events_total"]:
                return None
            if any(counts.values()):
                f["per_run"][r["run"]] = (r["at"], counts)
            for k, n in counts.items():
                f["totals"][k] += n
    return facts


def history_problems(default, zero, hist, n, first_new=None):
    """`default` is the call with no `history`, `zero` the call with `history` 0, `hist` the call with
    `history` n. All three use the same other arguments and show every run (no cut, no page).
    `first_new` is the `new=` count of the first run line of the watcher. Returns problem names."""
    bad = []
    if default.get("kind") != "onion_monitor_findings" or default.get("status") != "ok":
        return ["default_not_ok"]
    if sorted(default) != DEFAULT_KEYS:
        bad.append("default_keys_differ_from_the_documented_set")
    if zero != default:
        bad.append("history_0_differs_from_default")
    if hist.get("history") != n or not isinstance(hist.get("source_history"), dict):
        return bad + ["history_n_has_no_section"]
    if {k: v for k, v in hist.items() if k not in ("history", "source_history")} != default:
        bad.append("history_n_moved_other_keys")
    facts = run_view_facts(default)
    if facts is None:
        return bad + ["run_view_is_cut"]
    sh = hist["source_history"]
    src = sh.get("sources", [])
    if sh.get("returned") != len(src) or sh.get("sources_total") != len(facts) or len(src) > 50:
        bad.append("source_counts")
    seen = set()
    for s in src:
        if sorted(s) != HISTORY_KEYS:
            bad.append("source_keys")
            continue
        key = (s["monitor_id"], s["source"])
        f = facts.get(key)
        if f is None or key in seen:
            bad.append("source_not_in_run_view")
            continue
        seen.add(key)
        if not HEX32.fullmatch(s["source"]):
            bad.append("source_not_hex")
        if (s["runs_listed"], s["runs_read"]) != (len(f["listed"]), len(f["read"])):
            bad.append("runs_listed_or_read")
        for field, runs in (("first_seen", f["read"][:1]), ("last_seen", f["read"][-1:])):
            want = {"run": runs[0][0], "at": runs[0][1]} if runs else None
            if s[field] != want:
                bad.append(field)
        if s["totals"] != f["totals"]:
            bad.append("totals_differ_from_run_view")
        if s["history_total"] != len(f["per_run"]):
            bad.append("history_total")
        want_entries = [dict(counts, run=run, at=at) for run, (at, counts) in sorted(f["per_run"].items())][-n:]
        if s["history"] != want_entries:
            bad.append("entries_differ_from_run_view")
        if len(s["history"]) > n or len(s["history"]) > 10:
            bad.append("too_many_entries")
    if len(seen) != min(len(facts), 50):
        bad.append("sources_missing")
    if first_new is not None:
        # The first run that had new items (an earlier run can be a retry of a read that timed out).
        news = {run: 0 for f in facts.values() for run, (_at, c) in f["per_run"].items() if c["item_new"]}
        for f in facts.values():
            for run, (_at, c) in f["per_run"].items():
                if run in news:
                    news[run] += c["item_new"]
        got = news[min(news)] if news else None
        if got != first_new:
            bad.append("first_run_item_new_differs_from_the_watcher_line")
    return sorted(set(bad))


def monitor_filter_problems(hist_all, hist_mon, monitor):
    """A `monitor_id` narrows the history to that monitor and changes nothing in its entries."""
    a = hist_all.get("source_history", {}).get("sources", [])
    m = hist_mon.get("source_history", {}).get("sources", [])
    bad = []
    if not m:
        bad.append("no_sources")
    if any(s.get("monitor_id") != monitor for s in m):
        bad.append("other_monitor_in_filtered")
    if m != [s for s in a if s.get("monitor_id") == monitor]:
        bad.append("filtered_differs_from_slice")
    return bad


# ------------------------------------------------------------------ W10: the local index end to end

PAGE_FRAME_RE = re.compile(
    r"<<<UNTRUSTED_CONTENT nonce=[0-9a-f]{32} source=page_text>>>\n(.*)\n<<<END_UNTRUSTED_CONTENT nonce=[0-9a-f]{32}>>>",
    re.S)
V3_RE = re.compile(r"[a-z2-7]{56}")
KEY_MISSING = "state_key_file_missing"


# Words that the tool and this suite print in their own output (keys, codes, outcomes). A query word
# must not be one of them, or it would show in a result row or a log as a plain word and look like a leak.
OWN_WORDS = frozenset("""
results result outcome searched search coverage catalogs catalog engines engine looked remote budget status
answer scenario check problems problem pass fail blocked info index local nothing found asked skipped
requests bytes hosts host warnings warning elapsed approval allowed mirrors sources source reason detail
retryable denylist denylisted capped dropped passed failed attempts monitor monitors engagement
""".split())


def word_in(text, word):
    """True when `word` is in `text` as a whole word (letters and digits on both sides end it), in any
    case. A word that is only part of a longer word does not count."""
    return bool(word) and re.search(rf"(?<![a-z0-9]){re.escape(word.lower())}(?![a-z0-9])", text.lower()) is not None


def pick_word(content, shortest=7, longest=20, first_tokens=500, avoid=OWN_WORDS):
    """A long word that the page repeats, from `content` of an `onion_fetch` result (one page_text
    block). Ascii letters only, and not one of `avoid` (the tool's own output words). Only the first tokens count, so the word is far inside the cap of
    2048 distinct words per indexed page. The most frequent word wins, then the longer, then the
    first in order. `None` when no word comes up twice. The word is kept in memory only."""
    m = PAGE_FRAME_RE.search(content) if isinstance(content, str) else None
    if m is None:
        return None
    seen = {}
    for t in re.findall(r"[^\W_]+", m.group(1))[:first_tokens]:
        t = t.lower()
        if t.isascii() and t.isalpha() and shortest <= len(t) <= longest and t not in avoid:
            seen[t] = seen.get(t, 0) + 1
    best = sorted(seen.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))[:1]
    return best[0][0] if best and best[0][1] >= 2 else None


def index_run_problems(run):
    """The run line of a watcher with `local_index = true` that read one page: it added a document and
    the save did not fail."""
    if run is None:
        return ["no_run_line"]
    if "index_added" not in run:
        return ["no_index_fields"]
    bad = []
    if run["index_added"] < 1:
        bad.append("index_added_below_1")
    if run["index_error"] != "none":
        bad.append("index_error")
    if run["index_refused"] or run["index_evicted"]:
        bad.append("index_refused_or_evicted")
    return bad


def _host_is(row_host, host):
    return row_host in (host, host.removesuffix(".onion"))


def index_hit_problems(result, host, searches_left):
    """`onion_search` over an index that holds a page of `host`, with no engine on: the host is a row
    that only the index gave, the index was searched, no engine was asked, and the search budget is
    what it was before the call (`searches_left` is the value of `onion_status` before)."""
    if not isinstance(result, dict) or not isinstance(result.get("coverage"), dict):
        return ["no_result"]
    cov, bad = result["coverage"], []
    rows = result.get("results") or []
    if result.get("outcome") != "results":
        bad.append("outcome_not_results")
    mine = [r for r in rows if _host_is(r.get("host"), host)]
    if len(mine) != 1:
        bad.append("host_not_one_row")
    elif mine[0].get("engines") != ["local_index"]:
        bad.append("engines_not_local_index_only")
    if any("local_index" in (r.get("engines") or []) and not _host_is(r.get("host"), host) for r in rows):
        bad.append("index_gave_another_host")
    if cov.get("index") != "searched":
        bad.append("index_not_searched")
    if cov.get("engines_asked") != 0 or cov.get("engines"):
        bad.append("an_engine_was_asked")
    if index_budget_problems(searches_left, (result.get("budget") or {}).get("searches_left")):
        bad.append("search_budget_changed")
    return bad


def index_miss_problems(result):
    """A word that is not on the page: the index looked and nothing came back."""
    if not isinstance(result, dict) or not isinstance(result.get("coverage"), dict):
        return ["no_result"]
    bad = []
    if result.get("outcome") != "nothing_found":
        bad.append("outcome_not_nothing_found")
    if result.get("results"):
        bad.append("results_not_empty")
    if result["coverage"].get("index") != "searched":
        bad.append("index_not_searched")
    return bad


def index_no_key_problems(result):
    """`mcp` with no copy of the state key: the code, and not one row from the index."""
    if not isinstance(result, dict) or not isinstance(result.get("coverage"), dict):
        return ["no_result"]
    bad = []
    if result.get("outcome") != "could_not_look":
        bad.append("outcome_not_could_not_look")
    if result["coverage"].get("index") != KEY_MISSING:
        bad.append("code_not_state_key_file_missing")
    if any("local_index" in (r.get("engines") or []) for r in result.get("results") or []):
        bad.append("index_row_without_key")
    return bad


def result_file_problems(text, words=()):
    """The text of a result file: no `.onion`, no address, no URL, no 56 character v3 name, and none
    of `words` (the query word, kept in memory only). Names of the classes only."""
    bad = hc.leak_hits(text, (), tor_word=False)
    if V3_RE.search(text.lower()):
        bad.append("v3_shaped_name")
    bad += [f"word:{i}" for i, w in enumerate(words) if word_in(text, w)]
    return sorted(set(bad))


def index_status_problems(search):
    """The `search` object of `onion_status` for a session with no engine: search is on, no engine is
    listed, and there is a search budget to spend (so an unchanged budget shows that nothing was used)."""
    if not isinstance(search, dict):
        return ["no_search_object"]
    bad = []
    if search.get("available") is not True:
        bad.append("search_not_available")
    if search.get("engines") != []:
        bad.append("an_engine_is_listed")
    left = search.get("searches_left")
    if not isinstance(left, int) or isinstance(left, bool) or left <= 0:
        bad.append("no_search_budget")
    return bad


def index_word_problems(fetch_status, word):
    """The page was read and gave a word to search for."""
    bad = []
    if fetch_status != "fetched":
        bad.append("page_not_fetched")
    if not isinstance(word, str) or not word:
        bad.append("no_word")
    elif word in OWN_WORDS or not word.isascii() or not word.isalpha():
        bad.append("bad_word")
    return bad


_NOT_GIVEN = object()


def index_budget_problems(before, after, in_result=_NOT_GIVEN):
    """The search budget of `onion_status` before and after a search that the index answered, and the
    value in the result. A missing value (`None`) on any side is a failure, not a match."""
    vals = (before, after) if in_result is _NOT_GIVEN else (before, after, in_result)
    if any(not isinstance(v, int) or isinstance(v, bool) for v in vals):
        return ["budget_value_missing"]
    return [] if len(set(vals)) == 1 else ["search_budget_changed"]


def search_audit_problems(audit, searches, dialed):
    """The audit lines of one `mcp` session: exactly `searches` lines of `onion_search` (one per call)
    and `dialed` reads that reached the network. A session that logged no search line fails, also when it
    dialed nothing."""
    bad = []
    n = len([l for l in audit if l.get("tool") == "onion_search"])
    if n != searches:
        bad.append(f"search_lines_{n}_want_{searches}")
    d = len(dialed_lines(audit))
    if d != dialed:
        bad.append(f"dialed_{d}_want_{dialed}")
    return bad
