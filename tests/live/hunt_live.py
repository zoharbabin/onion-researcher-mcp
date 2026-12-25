"""Phase 4 live scenarios for `onion_hunt` (driven by tests/live/live_run.py). Needs Tor.

Same rules as live_run.py (AGENTS.md "Tor traffic"): the only onions contacted are the canary and
the pinned Tor Project services. A catalog row that is not a Tor Project service is a generated
address, and the server refuses it before any dial (policy) because it is never allowlisted. The
one Tor Project service on the abuse denylist is allowlisted only when its address is on the
denylist snapshot now, so the server must refuse it before any dial; a run that finds it is not
on the snapshot does not use it.

Scenarios (each prints checks through `L.rec`):

  A  happy path on the canary: a finding with grade and assessment, sanitized excerpts, sealed
     output without network text, audit lines with the hunt object.
  B  a term that is not on the page: `nothing_found` only because every source was read.
  C  canary, a denylisted Tor Project service and a generated address: `partly_read`, no claim of
     `nothing_found`, no dial for the two refused sources.
  D  engagement gates: every refusal has a typed code and zero dials.
  E  `person_exposure` with a client that would decline any question: two runs, nobody is asked,
     every hunt line of both is tagged `person_run`, and only the canary is dialed.
  F  Arti stopped during a hunt, then started again.
  H  latency and memory of hunts.
  I  the phase 5 modes `secret_leak`, `payment_fraud`, `vuln_chatter` and `source_health` on the
     canary and one more pinned Tor Project service, with synthetic subjects that are on no page
     (and one honeytoken value that is on the canary page, the positive control), the refusal
     paths, one unreadable source, and `onion_report` with `format: stix` over the session trail.

  K  the query privacy ladder of `onion_search`: held queries ask no engine, no dial.
  L  the same ladder for `onion_fetch` (P5-8): a URL that carries a term of the engagement is held
     with a fixed reason and no dial, the same URL without the term is fetched, a flag lets the person
     through and never the honeytoken. The terms are made up; the only site is the canary.

  declare  an agent-declared subject end to end (P8-7): `onion_hunt` with `declare` on the canary and
     one more pinned Tor Project service, a value that is on the canary page, then the status, the
     trail, the report (tool and saved file) and STIX. Also a session with no state key (no sealed
     copy) and one with `[agent_scope] enabled = false` (the declare dials nothing).

Zero dial means two things, both checked: no new TCP connection from `mcp` to Arti in the window
(a packet capture of the internal bridge), and no audit line of a source that was dialed. The
checks are in hunt_checks.py, with known-false cases in test_hunt_checks.py.
"""
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import re
import secrets
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("hunt_checks", os.path.join(HERE, "hunt_checks.py"))
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)

# Text that is on the Tor Project home page (the canary): "We are the Tor Project, a 501(c)(3)".
BRAND = "Tor Project"
ENG_ID = "eng-live-001"
SOURCE_STATUSES = {"timeout", "tor_unavailable", "service_unreachable", "http_error",
                   "descriptor_not_found", "refused_policy", "refused_denylist"}
SCENARIOS = ["a", "c", "d", "e", "f", "i", "j", "k", "l", "declare"]


# ------------------------------------------------------------------ engagement files

def q(v):
    return json.dumps(v)


def arr(xs):
    return "[" + ", ".join(q(x) for x in xs) + "]"


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def window(kind):
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    if kind == "expired":
        return "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z"
    if kind == "future":
        return "2090-01-01T00:00:00Z", "2091-01-01T00:00:00Z"
    return stamp(now - datetime.timedelta(days=1)), stamp(now + datetime.timedelta(days=2))


OPAQUE_ID = re.compile(r"s-[0-9a-f]{10}")

# The (label, kind) pairs of the engagement file that `engagement()` built last, in file order. The
# server shows no label: it gives each subject an opaque id (`s-` and 10 hex digits). A session
# pairs the two through `onion_status`, which lists the subjects in file order.
_FILE_SUBJECTS = []

# Every label that the scenario files give a subject. No label may reach a trail or a log: the
# leak scan of each session log and trail holds them as terms (the old behaviour showed them).
SUBJECT_LABELS = [
    "subj-absent", "subj-bin", "subj-bins", "subj-brand", "subj-cve", "subj-handle-hit",
    "subj-handle-miss", "subj-handle-short", "subj-health", "subj-honey", "subj-honey-hit",
    "subj-honey-miss", "subj-honey-short", "subj-ioc-apex", "subj-ioc-domain", "subj-ioc-miss",
    "subj-ioc-onion", "subj-mail", "subj-onion", "subj-org", "subj-person", "subj-product",
]


def subject_ids(e):
    """The ids that onion_status lists under engagement.subjects (a list of {id, kind, modes})."""
    return sorted(x["id"] for x in e["subjects"])


def subjects_match(e, subjects):
    """True when the status lists one opaque id for each of `subjects`, the kinds in file order,
    and the cap left none out. A label in the list (the old behaviour) is not an opaque id."""
    listed = e["subjects"]
    return (len(listed) == len(subjects) and e["subjects_not_listed"] == 0
            and all(OPAQUE_ID.fullmatch(x["id"]) for x in listed)
            and len({x["id"] for x in listed}) == len(listed)
            and [x["kind"] for x in listed] == [x["kind"] for x in subjects])


def pair_ids(listed, labels):
    """{label: opaque id} from the status list and the (label, kind) pairs of the file, or {} when
    they do not line up (no engagement loaded, or another file than the one that was built)."""
    if len(listed) != len(labels) or any(x["kind"] != k for x, (_, k) in zip(listed, labels)):
        return {}
    return {label: x["id"] for x, (label, _) in zip(listed, labels)}


def ids_of(s):
    """The label to opaque id map of a session, read once from onion_status."""
    ids = getattr(s, "ids", None)
    if ids is None:
        e = s.call("onion_status").get("engagement", {})
        ids = pair_ids(e.get("subjects") or [], _FILE_SUBJECTS)
        s.ids = ids
    return ids


def sid(s, label):
    """The opaque id of the subject that the file calls `label`. A KeyError says the pairing failed."""
    return ids_of(s)[label]


def engagement(modes, subjects, kind="active", eng_id=ENG_ID, extra=""):
    """A synthetic engagement file. Placeholder owner and approver (example.com)."""
    starts, expires = window(kind)
    _FILE_SUBJECTS[:] = [(x["id"], x["kind"]) for x in subjects]
    t = (f'id = {q(eng_id)}\nowner = "owner@example.com"\napprover = "approver@example.com"\n'
         f'purpose = "authorized_security_test"\nbasis = "Synthetic live-run engagement"\n'
         f'starts = {starts}\nexpires = {expires}\nmodes = {arr(modes)}\n{extra}')
    for s in subjects:
        t += f'\n[[subject]]\nid = {q(s["id"])}\nkind = {q(s["kind"])}\n'
        for key in ("names", "domains", "onions", "values", "emails"):
            if s.get(key):
                t += f"{key} = {arr(s[key])}\n"
        if s.get("person_basis"):
            t += f'person_basis = {q(s["person_basis"])}\n'
    return t


def catalog_row(category, name, host):
    return f"{category},,{name},http://{host}/,,,synthetic\n"


def mib(text):
    """`3.051MiB` to a number of MiB."""
    m = re.fullmatch(r"([0-9.]+)\s*([KMG]i?B)", text.strip())
    if not m:
        return None
    return round(float(m.group(1)) * {"KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1,
                                       "GiB": 1024, "GB": 1024}[m.group(2)], 3)


# ------------------------------------------------------------------ capture windows

class Capture:
    """`tcpdump` on the internal bridge, one window at a time, counting the dials: SOCKS5 CONNECT
    requests from the `net` container (the only one with a route to the proxy) to the proxy. The
    bridge capture of the whole run is in run.sh. Without a capture image (`ONION_LIVE_PCAP=0`) the
    audit half of each zero-dial check still runs."""
    NAME = "pcap-live-win"

    def __init__(self, project, image, mcp_ip, arti_ip):
        self.project, self.image, self.mcp_ip, self.arti_ip = project, image, mcp_ip, arti_ip
        self.ok = bool(image)

    def _run(self, *args, check=False):
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)

    def argv(self, net_id):
        """The `docker run` command of a window. It prints one line for each SOCKS5 CONNECT request
        to stdout and never writes a capture file (`-w`): see `o10_checks.capture_plan`."""
        flt = hc.dial_filter(self.mcp_ip)
        return ["run", "-d", "--name", self.NAME, "--net=host", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
                "--cap-add", "NET_ADMIN", self.image, "tcpdump", "-nn", "-l", "-q", "-i", f"br-{net_id[:12]}",
                flt]

    def start(self):
        net = self._run("network", "inspect", f"{self.project}_tor-int", "--format", "{{.Id}}").stdout.strip()
        self._run("rm", "-f", self.NAME)
        self._run(*self.argv(net), check=True)
        for _ in range(30):
            r = self._run("logs", self.NAME)
            if hc.capture_ready(r.stdout + r.stderr):
                return
            time.sleep(0.5)
        raise RuntimeError("the capture did not start")

    def stop(self):
        time.sleep(1.5)  # packets in flight
        self._run("stop", "-t", "5", self.NAME)
        r = self._run("logs", self.NAME)
        self._run("rm", "-f", self.NAME)
        return r.stdout + r.stderr


class Window:
    """What happened on the wire and in the audit trail while a block ran."""

    def __init__(self, h, s):
        self.h, self.s = h, s
        self.syns = self.dials = self.canary = None
        # `dials` counts dialed source lines. `dial_attempts` is the sum of their `attempts` (every
        # retry and redirect hop), which is what the capture counts: one CONNECT for each dial.
        self.dial_attempts = self.attempts_basis = self.charge = self.syn_ok = None

    def _age(self):
        return self.s.call("onion_status")["tor"].get("last_canary_ok_seconds_ago") or 0

    def _lines(self):
        time.sleep(0.5)
        with open(self.s.stderr_path, "rb") as f:
            return hc.audit_lines(f.read().decode("utf-8", "replace"))

    def __enter__(self):
        self.age0 = self._age()
        self.t0 = time.monotonic()
        self.since = len(self._lines())
        if self.h.cap.ok:
            self.h.cap.start()
        return self

    def __exit__(self, *exc):
        text = self.h.cap.stop() if self.h.cap.ok else None
        if exc[0] is not None:
            return False
        self.canary = hc.canary_ran(self.age0, self._age(), time.monotonic() - self.t0)
        lines = self._lines()
        self.dials = len(hc.dialed(lines, self.since))
        self.sources = len(hc.source_fetch_lines(lines, self.since))
        self.syns = (hc.count_dials(text, self.h.cap.mcp_ip, self.h.cap.arti_ip, 9150)
                     if text is not None else None)
        self.dial_attempts, self.attempts_basis = hc.dial_attempts(lines, self.since)
        self.charge = hc.request_charge(lines, self.since)
        self.syn_ok = hc.syn_agrees(self.syns, lines, self.since)
        return False

    def zero(self):
        """(ok, facts) for a block that must dial nothing."""
        ok, facts = hc.zero_dial(self.syns or 0, self.dials, self.canary)
        facts.update(capture=self.syns is not None, source_lines=self.sources)
        return ok, facts


# ------------------------------------------------------------------ helpers

class H:
    """State shared by the scenarios of one run."""

    def __init__(self, L, ctx, cap, pins, second_name, parallel_names, denied_tp):
        self.L, self.ctx, self.cap, self.pins = L, ctx, cap, pins
        self.second_name, self.parallel_names, self.denied_tp = second_name, parallel_names, denied_tp
        self.absent = "zz" + secrets.token_hex(5)
        self.person_surname = "Zq" + secrets.token_hex(3)
        self.person = f"Jane {self.person_surname}"
        self.org = "Quenby Org " + secrets.token_hex(2)
        self.org_unknown = "subj-" + secrets.token_hex(3)
        L.EXTRA_TERMS[:] = [BRAND, self.absent, self.person, self.person_surname, self.org,
                            self.org_unknown, *SUBJECT_LABELS]
        self.sealed_seen = []

    def sessions(self):
        return [(t, p) for t, p in self.ctx.sessions if t.startswith("hunt-")]


def read(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


def hunt(s, args, timeout=400):
    """(result dict, wall ms). A JSON-RPC error comes back as {"rpc_error": {...}}. An error result
    with no `structuredContent` (bad arguments) comes back as its fields, with `shape_problems`."""
    t = time.monotonic()
    label = args.get("subject_id")
    if label in {x for x, _ in _FILE_SUBJECTS}:
        # The scenarios name a subject by the label of their file. The server takes that label, but
        # the result and the trail show the opaque id, so a scenario compares with `sid`.
        args = {**args, "subject_id": ids_of(s).get(label, label)}
    resp = s.request("tools/call", {"name": "onion_hunt", "arguments": args}, timeout)
    ms = round((time.monotonic() - t) * 1000)
    if "error" in resp:
        return {"rpc_error": resp["error"]}, ms
    r = resp["result"]
    if not r.get("structuredContent"):
        fields, problems = hc.invalid_arguments_parts(resp)
        return {"is_error": bool(r.get("isError")), **(fields or {}), "shape_problems": problems}, ms
    return {"is_error": bool(r.get("isError")), **r["structuredContent"]}, ms


def cov(r):
    c = r.get("coverage", {})
    src = c.get("sources", {})
    return {"verdict": c.get("verdict"), "remote": c.get("remote"), "tried": src.get("tried"),
            "answered": src.get("answered"), "failed": src.get("failed"),
            "not_tried": src.get("not_tried"), "reasons": sorted(f["reason"] for f in src.get("failures", [])),
            "engines": len(c.get("engines", []))}


def page_text(s, host):
    c = s.call("onion_fetch", {"url": f"http://{host}/"})["results"][0]
    return c["status"], c.get("content", "")


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def write_engagement(cfg, text):
    path = os.path.join(cfg, "engagement.toml")
    with open(path, "w") as f:
        f.write(text)
    return sha256_file(path)


def hunt_trail(s, since=0):
    """The audit lines of the session after index `since`: (fetch lines of a hunt, hunt lines)."""
    lines = hc.audit_lines(read(s.stderr_path))[since:]
    # The `hunt_source` and `hunt_finding` lines describe a source that a fetch line already shows.
    fetch = [l for l in lines if l.get("tool") == "onion_hunt" and "host" in l
             and l.get("kind") not in ("hunt_source", "hunt_finding")]
    result = [l for l in lines if l.get("tool") == "onion_hunt" and (l.get("hunt") or {}).get("outcome")]
    return lines, fetch, result


def n_lines(s):
    return len(hc.audit_lines(read(s.stderr_path)))


# ------------------------------------------------------------------ A and B

def scn_a(h):
    L, ctx = h.L, h.ctx
    n = "hunt_a"
    subjects = [{"id": "subj-brand", "kind": "brand", "names": [BRAND]},
                {"id": "subj-absent", "kind": "brand", "names": [h.absent]}]
    text = engagement(["brand_exposure", "leak_site_watch"], subjects)
    # The category word `leak-site` is a fixture label: it makes leak_site_watch read this one
    # host, so the claim assessment runs. brand_exposure reads every catalog host.
    cfg = ctx.config("hunt-a", L.policy("strict", [L.CANARY]),
                     catalog=catalog_row("leak-site", "Synthetic listing", L.CANARY))
    sha = write_engagement(cfg, text)
    s, st = ctx.open("hunt-a", cfg)
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded", e["state"] == "loaded" and e["id"] == ENG_ID
                 and e["validity"] == "active" and e["sha256"] == sha and subjects_match(e, subjects)
                 and e["modes"] == ["brand_exposure", "leak_site_watch"],
                 state=e["state"], validity=e["validity"], sha_matches_file=e["sha256"] == sha,
                 subjects=subject_ids(e), modes=e["modes"])
        status, page = page_text(s, L.CANARY)
        L.expect(n, "page_holds_the_term", status == "fetched" and BRAND in page and h.absent not in page,
                 status=status, page_chars=len(page), term_on_page=BRAND in page,
                 absent_term_on_page=h.absent in page)

        # A1: brand_exposure, in a capture window (also the positive control of the counter).
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {"mode": "brand_exposure", "subject_id": "subj-brand"})
        c = cov(r)
        b1 = r["budget"]
        fl = r.get("findings", [])
        L.expect(n, "brand_hunt_result", r.get("outcome") == "results" and r["complete"] is True
                 and not r["is_error"] and c["verdict"] == "results" and c["remote"] == "all_read"
                 and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (1, 1, 0, 0)
                 and c["engines"] == 0 and r["findings_total"] >= 1 and r["findings_dropped"] == 0
                 and len(fl) >= 1 and r["injection"] == [] and r["warnings"] == [],
                 outcome=r.get("outcome"), complete=r.get("complete"), findings=len(fl),
                 findings_total=r.get("findings_total"), coverage=c, warnings=r.get("warnings"),
                 pages=r.get("pages"), wall_ms=ms)
        L.expect(n, "brand_hunt_budget_one_request", w.charge is not None
                 and b0["requests_left"] - b1["requests_left"] == w.charge,
                 requests_charged=b0["requests_left"] - b1["requests_left"], expected_charge=w.charge,
                 dial_attempts=w.dial_attempts, dial_basis=w.attempts_basis,
                 note="one request for each dial: one page read is one request unless `net` retried")
        grades = [f["source"]["grade"] for f in fl]
        L.expect(n, "finding_has_grade_and_match", bool(fl) and all(
            g["reliability"] in "BCDEF" and g["confidence"] in ("low", "medium", "high")
            and isinstance(g["score"], int) and g["reasons"] for g in grades)
            and all(f["match"]["kind"] in ("exact", "word_boundary", "normalized", "fuzzy")
                    and f["match"]["confidence"] in ("low", "medium", "high") and f["match"]["reasons"]
                    and f["suggested_severity"] and f["next_check"] and f["tlp"] == "amber"
                    and f["engagement_id"] == ENG_ID and f["subject_id"] == sid(s, "subj-brand")
                    for f in fl),
            reliability=sorted({g["reliability"] for g in grades}),
            grade_confidence=sorted({g["confidence"] for g in grades}),
            score=sorted({g["score"] for g in grades}),
            match_kind=sorted({f["match"]["kind"] for f in fl}),
            match_confidence=sorted({f["match"]["confidence"] for f in fl}),
            severity=sorted({f["suggested_severity"] for f in fl}),
            next_check=sorted({f["next_check"] for f in fl}),
            claim_assessment=sorted({str(f["claim_assessment"]) for f in fl}),
            checks_not_verified=sorted({len(f["checks"]["not_verified"]) for f in fl}),
            distinct_ids=len({f["id"] for f in fl}), occurrences=[f["occurrences"] for f in fl])
        # Page text is inside one untrusted block per excerpt, with one nonce for the call.
        frame_probs = hc.excerpt_frame_problems(fl)
        bodies = [(hc.unframe(f["excerpt"]["text"]) or ("", ""))[1] for f in fl]
        probs = [hc.excerpt_problems(b) for b in bodies]
        shingles = hc.network_text_in(json.dumps(r), page, 4)
        L.expect(n, "finding_excerpts_are_framed_sanitized_page_text", fl and not any(probs)
                 and not frame_probs
                 and any(BRAND.lower() in b.lower() for b in bodies)
                 and all(f["excerpt"]["withheld"] is False and f["excerpt"]["redacted"] is True for f in fl)
                 and shingles > 0, excerpt_chars=[len(b) for b in bodies], problems=probs,
                 frame_problems=frame_probs, page_word_runs_in_result=shingles,
                 note="the positive control for the sealed check: text mode does carry page text")
        lines, fetch, done = hunt_trail(s, since)
        hl = [l["hunt"] for l in fetch]
        L.expect(n, "brand_hunt_audit", len(fetch) == 1 and fetch[0]["status"] == "fetched"
                 and fetch[0]["bytes"] > 0 and len(done) == 1
                 and done[0]["hunt"]["outcome"] == "results" and done[0]["hunt"]["sources_tried"] == 1
                 and done[0]["hunt"]["sources_answered"] == 1
                 and done[0]["hunt"]["findings"] == r["findings_total"]
                 and all(x["engagement"] == ENG_ID and x["engagement_sha256"] == sha
                         and x["subject"] == sid(s, "subj-brand") and x["mode"] == "brand_exposure"
                         for x in hl + [done[0]["hunt"]]),
                 fetch_lines=len(fetch), hunt_lines=len(done), engagement_sha_matches_file=True,
                 hunt_result={k: v for k, v in (done[0]["hunt"] if done else {}).items()
                              if k in ("outcome", "sources_tried", "sources_answered", "findings",
                                       "pages_flagged", "regions_withheld")})
        syn_ok = w.syns is not None and w.syns >= 1
        L.expect(n, "capture_counter_sees_a_real_dial", syn_ok or w.syns is None,
                 syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, audit_dialed_sources=w.dials,
                 note="positive control: one source was read, so the window must show a connection"
                      if w.syns is not None else "no capture image: the window counter did not run")

        # A2: leak_site_watch gives a claim assessment.
        r2, ms = hunt(s, {"mode": "leak_site_watch", "subject_id": "subj-brand"})
        fl2 = r2.get("findings", [])
        ca = [f["claim_assessment"] for f in fl2]
        L.expect(n, "leak_watch_claim_assessment", r2.get("outcome") == "results" and r2["complete"] is True
                 and fl2 and all(a is not None and a["verdict"] == "unverified"
                                 and a["independent_sources"] == 1 and a["supporting_sources"] == 1
                                 and a["credibility"] in "23456" and a["reasons"] for a in ca)
                 and all(f["checks"]["not_verified"] for f in fl2),
                 outcome=r2.get("outcome"), claim_verdict=sorted({a["verdict"] for a in ca if a}),
                 credibility=sorted({a["credibility"] for a in ca if a}),
                 plan_name=sorted({a["plan_name"] for a in ca if a}),
                 reasons=sorted({x for a in ca if a for x in a["reasons"]}),
                 independent_sources=sorted({a["independent_sources"] for a in ca if a}),
                 not_verified=sorted({x for f in fl2 for x in f["checks"]["not_verified"]}),
                 verified=sorted({x for f in fl2 for x in f["checks"]["verified"]}),
                 coverage=cov(r2), wall_ms=ms,
                 note="one source cannot confirm a claim: the verdict stays unverified")

        # A3: sealed output holds no network text.
        r3, ms = hunt(s, {"mode": "brand_exposure", "subject_id": "subj-brand", "output": "sealed"})
        problems = hc.sealed_problems(r3)
        run_text = json.dumps(r3)
        runs = hc.network_text_in(run_text, page, 3)
        leaks = hc.leak_hits(run_text, [BRAND, h.absent])
        L.expect(n, "sealed_output_has_no_network_text", r3.get("outcome") == "results"
                 and r3["findings"] and not problems and runs == 0 and not leaks
                 and r3["complete"] is True,
                 problems=problems, page_word_runs_in_result=runs, leak_classes=leaks,
                 findings=len(r3["findings"]), excerpt_texts=[len(f["excerpt"]["text"]) for f in r3["findings"]],
                 wall_ms=ms)

        # B: a term that is not on the page.
        for mode in ("brand_exposure", "leak_site_watch"):
            r4, ms = hunt(s, {"mode": mode, "subject_id": "subj-absent"})
            c = cov(r4)
            L.expect(n, f"absent_term_{mode}_nothing_found", r4.get("outcome") == "nothing_found"
                     and r4["complete"] is True and r4["findings"] == [] and r4["findings_total"] == 0
                     and not r4["is_error"] and c["verdict"] == "nothing_found" and c["remote"] == "all_read"
                     and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (1, 1, 0, 0)
                     and r4["pages"]["read"] == 1 and r4["warnings"] == [],
                     outcome=r4.get("outcome"), complete=r4.get("complete"), coverage=c,
                     pages=r4.get("pages"), warnings=r4.get("warnings"), wall_ms=ms)
        st = s.call("onion_status")
        # The budget charges each dial, so the sum of `attempts` over the audit lines of the session
        # (a breaker stop before the first dial charged 1 and says 0: hc.request_charge) is the spend.
        trail = hc.audit_lines(read(s.stderr_path))
        spent = hc.request_charge(trail)
        left = st["budget"]["requests_left"]
        L.expect(n, "status_budget_after_hunts", spent is not None and left == 200 - spent,
                 requests_left=left, expected_charge=spent,
                 dial_attempts=hc.dial_attempts(trail)[0],
                 note="one page fetch and five hunts of one source each, one request for each dial")
    finally:
        s.close()


# ------------------------------------------------------------------ C

def scn_c(h):
    L, ctx = h.L, h.ctx
    n = "hunt_c"
    if not h.denied_tp:
        L.rec(n, "mixed_sources", "blocked",
              why="no Tor Project service is on the denylist snapshot now, so the refusal path cannot be "
                  "shown with a Tor Project host (finding: the snapshot is the only way to get one)")
        return
    name, addr = h.denied_tp
    generated = L.gen_v3()
    rows = (catalog_row("Samples", "Canary", L.CANARY) + catalog_row("Samples", "Denylisted service", addr)
            + catalog_row("Samples", "Generated listing", generated))
    subjects = [{"id": "subj-brand", "kind": "brand", "names": [BRAND]},
                {"id": "subj-absent", "kind": "brand", "names": [h.absent]}]
    cfg = ctx.config("hunt-c", L.policy("strict", [L.CANARY, addr]), catalog=rows)
    sha = write_engagement(cfg, engagement(["brand_exposure"], subjects))
    s, st = ctx.open("hunt-c", cfg)
    try:
        d = st["denylist"]
        listed = L.denylisted_in_snapshot(addr)
        L.expect(n, "service_is_on_the_denylist_snapshot", listed and d["loaded"] and d["level"] in ("fresh", "warn"),
                 on_snapshot=listed, denylist_level=d["level"], catalog_entries=st["catalogs"]["entries"],
                 allowlist_size=st["policy"]["allowlist_size"])
        for term, subj, label in ((h.absent, "subj-absent", "absent_term"), (BRAND, "subj-brand", "present_term")):
            since = n_lines(s)
            with Window(h, s) as w:
                r, ms = hunt(s, {"mode": "brand_exposure", "subject_id": subj})
            c = cov(r)
            lines, fetch, done = hunt_trail(s, since)
            by = sorted((l["status"], l.get("reason", "")) for l in fetch)
            expected_outcome = "partly_read" if label == "absent_term" else "results"
            ok_syn = w.syn_ok
            L.expect(n, f"mixed_sources_{label}", r.get("outcome") == expected_outcome
                     and r["complete"] is False and r["outcome"] != "nothing_found"
                     and c["remote"] != "all_read" and c["verdict"] == expected_outcome
                     and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (3, 1, 2, 0)
                     and len(c["reasons"]) == 2 and ms < 120000
                     and len(fetch) == 3 and w.dials == 1 and ok_syn
                     and (label == "absent_term" and r["findings_total"] == 0
                          or label == "present_term" and r["findings_total"] >= 1),
                     outcome=r.get("outcome"), complete=r.get("complete"), is_error=r.get("is_error"),
                     coverage=c, warnings=r.get("warnings"), pages=r.get("pages"),
                     findings_total=r.get("findings_total"), wall_ms=ms,
                     source_lines=[{"status": a, "reason": b} for a, b in by],
                     syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, audit_dialed_sources=w.dials)
            # The two refused sources cost no connection: connections equal the dials of the one
            # source that was read (its retries and redirect hops included).
            L.expect(n, f"refused_sources_make_no_dial_{label}", w.dials == 1 and w.syn_ok
                     and (w.syns is None or w.syns >= 1),
                     syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, audit_dialed_sources=w.dials,
                     dial_basis=w.attempts_basis, source_lines=w.sources,
                     refused=sorted(a for a, _ in by if a.startswith("refused_")),
                     note="three sources listed, one read: connections equal its dials, no dial for the two refused")
            hl = done[0]["hunt"] if done else {}
            L.expect(n, f"mixed_sources_audit_{label}", len(done) == 1 and hl.get("outcome") == expected_outcome
                     and hl.get("sources_tried") == 3 and hl.get("sources_answered") == 1
                     and hl.get("engagement_sha256") == sha,
                     hunt_result={k: hl.get(k) for k in ("outcome", "sources_tried", "sources_answered", "findings")})
    finally:
        s.close()


# ------------------------------------------------------------------ D

def gate_session(h, tag, cfg, calls, caps=None, on_elicit=None):
    """Open a session, make the calls in one capture window. Returns (session, results, window)."""
    s, st = h.ctx.open(tag, cfg, caps, on_elicit)
    out = []
    with Window(h, s) as w:
        for args in calls:
            out.append(hunt(s, args, timeout=60))
    return s, st, out, w


def refused(res, reason, status="refused_scope"):
    r = res[0]
    return (r.get("is_error") is True and r.get("status") == status and r.get("reason") == reason
            and "findings" not in r)


def scn_d(h):
    L, ctx = h.L, h.ctx
    n = "hunt_d"
    onion = L.gen_v3()
    honey = "HT-" + secrets.token_hex(6)
    subjects = [{"id": "subj-brand", "kind": "brand", "names": [BRAND]},
                {"id": "subj-onion", "kind": "own_onion", "onions": [onion]},
                {"id": "subj-honey", "kind": "honeytoken", "values": [honey]},
                {"id": "subj-org", "kind": "organization", "names": [BRAND]}]
    catalog = catalog_row("Samples", "Canary", L.CANARY)
    pol = L.policy("strict", [L.CANARY])
    brand = {"mode": "brand_exposure", "subject_id": "subj-brand"}

    def zero_check(name, w, extra):
        ok, facts = w.zero()
        L.expect(n, name, ok, **facts, **extra)

    # Expired and not yet started.
    for kind, code in (("expired", "engagement_expired"), ("future", "engagement_not_started")):
        cfg = ctx.config(f"hunt-d-{kind}", pol, catalog=catalog)
        write_engagement(cfg, engagement(["brand_exposure"], subjects, kind))
        s, st, out, w = gate_session(h, f"hunt-d-{kind}", cfg, [brand])
        try:
            L.expect(n, f"refused_{code}", refused(out[0], code) and st["engagement"]["validity"] == kind
                     .replace("future", "not_started"), status=out[0][0].get("status"),
                     reason=out[0][0].get("reason"), is_error=out[0][0].get("is_error"),
                     validity=st["engagement"]["validity"], wall_ms=out[0][1])
            zero_check(f"zero_dials_{code}", w, {"calls": 1})
        finally:
            s.close()

    # An active engagement: scope and shape gates.
    cfg = ctx.config("hunt-d-scope", pol, catalog=catalog)
    write_engagement(cfg, engagement(["brand_exposure", "secret_leak", "own_onion_audit"], subjects))
    calls = [
        ("mode_not_allowed (mode not in the file)", {"mode": "credential_exposure", "subject_id": "subj-brand"}, "mode_not_allowed"),
        ("unknown_subject", {"mode": "brand_exposure", "subject_id": h.org_unknown}, "unknown_subject"),
        ("subject_kind_not_allowed", {"mode": "brand_exposure", "subject_id": "subj-onion"}, "subject_kind_not_allowed"),
        ("fixed_limit_person_location", {**brand, "intent": "home_address"}, "fixed_limit_person_location"),
        ("fixed_limit_scoring", {**brand, "intent": "social_score"}, "fixed_limit_scoring"),
        ("intent_not_allowed", {**brand, "intent": "credential_counts"}, "intent_not_allowed"),
        ("mode_not_built", {"mode": "own_onion_audit", "subject_id": "subj-onion"}, "mode_not_built"),
    ]
    s, st = ctx.open("hunt-d-scope", cfg)
    try:
        # Each case with the start of its fixed `detail` (crates/server/src/hunt_tool.rs).
        free = [
            ("free_text_subject", {"mode": "brand_exposure", "subject_id": BRAND},
             "subject_id must be an id from the engagement file"),
            ("free_text_term_argument", {**brand, "terms": [BRAND]}, "unknown argument"),
            ("free_text_name_argument", {**brand, "name": BRAND}, "unknown argument"),
            ("url_argument", {**brand, "url": f"http://{L.CANARY}/"}, "unknown argument"),
            ("free_text_intent", {**brand, "intent": BRAND}, "intent must be one of the intents"),
            ("unknown_mode", {"mode": "free_text", "subject_id": "subj-brand"},
             "mode must be one of the hunt modes"),
        ]
        with Window(h, s) as w:
            typed = [(label, hunt(s, a, timeout=60), code) for label, a, code in calls]
            raw = [(label, hunt(s, a, timeout=60)) for label, a, _ in free]
        for label, (r, ms), code in typed:
            L.expect(n, f"refused_{code}", refused((r, ms), code), case=label, status=r.get("status"),
                     reason=r.get("reason"), is_error=r.get("is_error"), wall_ms=ms,
                     budget_requests_left=r.get("budget", {}).get("requests_left"))
        L.expect(n, "free_text_is_invalid_arguments", all(
            hc.invalid_arguments_ok(r, want, (BRAND,)) for (_, (r, _)), (_, _, want) in zip(raw, free)),
            cases=[label for label, _, _ in free],
            problems={label: r.get("shape_problems", ["rpc_error"] if "rpc_error" in r else [])
                      for label, (r, _) in raw},
            details=sorted({r.get("detail", "")[:70] for _, (r, _) in raw}),
            note="a name, a term, a URL or free text never gets as far as the engagement checks. "
                 "The answer is an error result with text only (no JSON-RPC error), and the detail "
                 "never repeats the value")
        zero_check("zero_dials_scope_gates", w, {"calls": len(typed) + len(raw)})
        text = read(s.stderr_path)
        lines = hc.audit_lines(text)
        refusals = [l for l in lines if l.get("tool") == "onion_hunt" and l.get("kind") == "refusal"]
        reasons = sorted(l.get("reason") for l in refusals)
        want = sorted([code for _, _, code in calls] + ["invalid_arguments"] * len(free))
        L.expect(n, "refusals_audited_without_the_typed_id", h.org_unknown not in text and reasons == want
                 and not hc.source_fetch_lines(lines)
                 and all(("hunt" in l) == (l.get("reason") not in ("unknown_subject", "invalid_arguments"))
                         for l in refusals),
                 refusal_lines=len(refusals), with_hunt_object=sum(1 for l in refusals if "hunt" in l),
                 unknown_id_in_trail=h.org_unknown in text, source_lines=len(hc.source_fetch_lines(lines)),
                 note="an id that is not in the file, and a call with a bad argument, carry no hunt object")
    finally:
        s.close()

    # No file, and a file that does not parse.
    cfg = ctx.config("hunt-d-none", pol, catalog=catalog)
    s, st, out, w = gate_session(h, "hunt-d-none", cfg, [brand])
    try:
        L.expect(n, "refused_no_engagement", refused(out[0], "no_engagement") and st["engagement"]["state"] == "absent",
                 status=out[0][0].get("status"), reason=out[0][0].get("reason"), state=st["engagement"]["state"])
        zero_check("zero_dials_no_engagement", w, {"calls": 1})
    finally:
        s.close()
    cfg = ctx.config("hunt-d-bad", pol, catalog=catalog)
    write_engagement(cfg, engagement(["brand_exposure"], subjects, extra='bogus_key = 1\n'))
    s, st, out, w = gate_session(h, "hunt-d-bad", cfg, [brand])
    try:
        L.expect(n, "refused_engagement_invalid", refused(out[0], "engagement_invalid")
                 and st["engagement"]["state"] == "invalid" and st["engagement"]["error"],
                 status=out[0][0].get("status"), reason=out[0][0].get("reason"),
                 state=st["engagement"]["state"], error_code=st["engagement"]["error"])
        zero_check("zero_dials_engagement_invalid", w, {"calls": 1})
    finally:
        s.close()


# ------------------------------------------------------------------ E

def scn_e(h):
    L, ctx = h.L, h.ctx
    n = "hunt_e"
    subjects = [{"id": "subj-org", "kind": "organization", "names": [h.org]},
                {"id": "subj-person", "kind": "person", "names": [h.person], "person_basis": "consent"}]
    # The canary is a listed source, so a run that got past the gate would dial it.
    cfg = ctx.config("hunt-e", L.policy("strict", [L.CANARY]),
                     catalog=catalog_row("Samples", "Canary", L.CANARY))
    sha = write_engagement(cfg, engagement(["person_exposure"], subjects))
    call = {"mode": "person_exposure", "subject_id": "subj-person"}
    name_parts = [p.lower() for p in h.person.split()]

    # A client that can be asked and would decline. No question is asked: the run goes ahead and
    # every line of it is tagged `person_run`.
    s, st, out, w = gate_session(h, "hunt-e-run", cfg, [call, call], caps=L.FORM, on_elicit=L.decline)
    try:
        r, ms = out[0]
        r2, _ = out[1]
        verdict = hc.person_run_ask_verdict(s.prompts, [(r.get("outcome"), r.get("is_error")),
                                                        (r2.get("outcome"), r2.get("is_error"))])
        facts = dict(outcome=r.get("outcome"), second_outcome=r2.get("outcome"), prompts=len(s.prompts), wall_ms=ms)
        if verdict == "blocked":
            # No question was asked, but the canary was not reachable, so no source was read.
            L.rec(n, "person_run_asks_nothing", "blocked", reason="could_not_look",
                  why="the canary could not be reached (could_not_look): the run read no source, "
                      "and no question was asked", **facts)
        else:
            L.expect(n, "person_run_asks_nothing", verdict == "pass", **facts)
        lines = hc.audit_lines(read(s.stderr_path))
        problems = hc.person_run_trail_problems(lines, sid(s, "subj-person"), sha, runs=2)
        L.expect(n, "person_run_is_tagged_in_the_trail", not problems, problems=problems,
                 hunt_lines=sum(1 for l in lines if isinstance(l.get("hunt"), dict)
                                and l["hunt"].get("mode") == "person_exposure"),
                 source_lines=len(hc.source_fetch_lines(lines)))
        trail = read(s.stderr_path).lower()
        L.expect(n, "trail_holds_no_part_of_the_name", not any(p in trail for p in name_parts)
                 and h.person_surname.lower() not in trail)
    finally:
        s.close()


# ------------------------------------------------------------------ F and H

class Sampler:
    """Samples `docker stats` of `mcp` while a block runs and keeps the peak."""

    def __init__(self, ctx):
        self.ctx, self.stop, self.samples = ctx, threading.Event(), []
        self.t = threading.Thread(target=self.loop, daemon=True)

    def loop(self):
        while not self.stop.is_set():
            try:
                st = self.ctx.stats()
                self.samples.append({k: mib(v["mem"]) for k, v in st.items()})
            except Exception:
                pass

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.t.join(timeout=30)
        return False


def scn_f(h):
    L, ctx = h.L, h.ctx
    n = "hunt_f"
    names = [h.second_name] + list(h.parallel_names)
    hosts = [h.pins[k] for k in names]
    rows = catalog_row("leak-site", "Canary", L.CANARY) + "".join(
        catalog_row("Samples", f"Service {i}", a) for i, a in enumerate(hosts))
    total = 1 + len(hosts)
    subjects = [{"id": "subj-absent", "kind": "brand", "names": [h.absent]}]
    cfg = ctx.config("hunt-f", L.policy("strict", [L.CANARY] + hosts, budget="\n[budget.session]\nmax_requests = 1000\n"),
                     catalog=rows)
    write_engagement(cfg, engagement(["brand_exposure", "leak_site_watch"], subjects))
    s, st = ctx.open("hunt-f", cfg)
    multi = {"mode": "brand_exposure", "subject_id": "subj-absent"}
    single = {"mode": "leak_site_watch", "subject_id": "subj-absent"}
    try:
        idle = ctx.stats()
        # H: latency of a one-source hunt, n = 10 (the host gap spaces them: min_gap_ms 2000).
        lat = []
        for _ in range(10):
            r, ms = hunt(s, single)
            lat.append((ms, r.get("outcome"), r.get("complete")))
        ok = [x for x in lat if x[1] == "nothing_found" and x[2] is True]
        L.rec(n, "latency_hunt_one_source", "pass" if len(ok) >= 8 else "fail", calls=len(lat), nothing_found=len(ok),
              wall_p50_ms=hc.pctl([x[0] for x in ok], 50), wall_p95_ms=hc.pctl([x[0] for x in ok], 95),
              wall_min_ms=min(x[0] for x in ok) if ok else None, wall_max_ms=max(x[0] for x in ok) if ok else None,
              outcomes=sorted({x[1] for x in lat}),
              note="canary only, default min_gap_ms 2000 on one host, so the wall time includes the gap")

        # H: a hunt over all sources, with memory sampled while it runs.
        since = n_lines(s)
        with Sampler(ctx) as sm:
            r, ms = hunt(s, multi)
        c = cov(r)
        order = [l["host"] for l in hunt_trail(s, since)[1]]
        peak = max((x.get("mcp") or 0 for x in sm.samples), default=None)
        peak_arti = max((x.get("arti") or 0 for x in sm.samples), default=None)
        consistent = (r.get("outcome") == "nothing_found") == (r.get("complete") is True) \
            == (c["answered"] == c["tried"] == total and c["failed"] == 0)
        L.expect(n, "baseline_hunt_all_sources", consistent and c["answered"] >= total - 1
                 and r.get("outcome") in ("nothing_found", "partly_read") and c["tried"] == total,
                 outcome=r.get("outcome"), complete=r.get("complete"), coverage=c, wall_ms=ms,
                 per_source_ms=round(ms / total), pages=r.get("pages"), warnings=r.get("warnings"),
                 injection=[{"verdict": x["verdict"], "signals": x["signals"],
                             "regions_withheld": x["regions_withheld"],
                             "audit_order_index": order.index(x["host"]) if x["host"] in order else None}
                            for x in r.get("injection", [])],
                 service_order=["canary"] + names,
                 note="nothing_found is allowed only when every source was read. Sources are read in "
                      "catalog order, so audit_order_index 0 is the canary, 1 the first name")
        L.rec(n, "memory_during_hunt", "info", sources=total, samples=len(sm.samples),
              mcp_idle_mib=mib(idle["mcp"]["mem"]), mcp_peak_mib=peak, arti_idle_mib=mib(idle["arti"]["mem"]),
              arti_peak_mib=peak_arti, mcp_after=ctx.stats().get("mcp"),
              note="docker stats, sampled continuously during one 7-source hunt")

        outage(h, s, multi, single, total, hosts)
    finally:
        try:
            ctx.dc("start", "arti", check=False)
        finally:
            s.close()


# ------------------------------------------------------------------ I

# A word that is on the canary page, 9 bytes, no white space: the positive control of `secret_leak`.
HONEY_ON_PAGE = "nonprofit"


def scn_i(h):
    """The four modes of phase 5 (P5-9) against real Tor Project pages, and `onion_report`."""
    L, ctx = h.L, h.ctx
    n = "hunt_i"
    second = h.pins[h.second_name]
    tag = secrets.token_hex(6)
    miss = "HT-" + tag                                  # a honeytoken value that is on no page
    short = "code name " + secrets.token_hex(3)          # white space: the matcher cannot take it
    prefix = "9" + "".join(secrets.choice("0123456789") for _ in range(5))
    cve = "CVE-2099-" + str(secrets.randbelow(80000) + 10000)
    product = "Zq Widget " + secrets.token_hex(3)
    terms = [miss, short, prefix, cve, product, HONEY_ON_PAGE]
    L.EXTRA_TERMS.extend(terms)
    subjects = [
        {"id": "subj-honey-miss", "kind": "honeytoken", "values": [miss]},
        {"id": "subj-honey-hit", "kind": "honeytoken", "values": [HONEY_ON_PAGE]},
        {"id": "subj-honey-short", "kind": "honeytoken", "values": [short]},
        {"id": "subj-bin", "kind": "indicator", "values": [prefix]},
        {"id": "subj-cve", "kind": "indicator", "values": [cve]},
        {"id": "subj-product", "kind": "product", "names": [product]},
        {"id": "subj-health", "kind": "organization", "names": [BRAND]},
    ]
    modes = ["secret_leak", "payment_fraud", "vuln_chatter", "source_health"]

    # Both sources carry the tag `forum`, which every one of the four modes reads.
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Second service", second)
    cfg = ctx.config("hunt-i", L.policy("strict", [L.CANARY, second]), catalog=rows)
    sha = write_engagement(cfg, engagement(modes, subjects))
    s, st = ctx.open("hunt-i", cfg)
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded", e["state"] == "loaded" and e["validity"] == "active"
                 and e["sha256"] == sha and subjects_match(e, subjects)
                 and sorted(e["modes"]) == sorted(modes),
                 state=e["state"], validity=e["validity"], sha_matches_file=e["sha256"] == sha,
                 subjects=subject_ids(e), modes=e["modes"])
        status, page = page_text(s, L.CANARY)
        L.expect(n, "page_holds_the_positive_control_value", status == "fetched" and HONEY_ON_PAGE in page
                 and not any(t in page for t in terms[:-1]),
                 status=status, page_chars=len(page), control_value_on_page=HONEY_ON_PAGE in page,
                 synthetic_terms_on_page=sum(1 for t in terms[:-1] if t in page))

        # Terms that are on no page: nothing_found only because both sources were read in full.
        clean = [("secret_leak", "subj-honey-miss", []), ("payment_fraud", "subj-bin", []),
                 ("vuln_chatter", "subj-cve", []), ("vuln_chatter", "subj-product", []),
                 ("source_health", "subj-health", None)]
        for mode, subject, want_warnings in clean:
            b0 = s.call("onion_status")["budget"]
            since = n_lines(s)
            with Window(h, s) as w:
                r, ms = hunt(s, {"mode": mode, "subject_id": subject})
            c = cov(r)
            charged = b0["requests_left"] - r["budget"]["requests_left"]
            warn_ok = (r["warnings"] == want_warnings) if want_warnings is not None \
                else r["warnings"] in ([], ["pgp_pins_not_listed"])
            lines, fetch, done = hunt_trail(s, since)
            hl = done[0]["hunt"] if done else {}
            L.expect(n, f"{mode}_{subject}_nothing_found_after_a_full_read",
                     r.get("outcome") == "nothing_found" and r["complete"] is True and not r["is_error"]
                     and c["verdict"] == "nothing_found" and c["remote"] == "all_read"
                     and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (2, 2, 0, 0)
                     and c["engines"] == 0 and r["findings"] == [] and r["findings_total"] == 0
                     and r["pages"]["read"] == 2 and warn_ok and w.charge is not None and charged == w.charge
                     and len(fetch) == 2 and all(l["status"] == "fetched" for l in fetch)
                     and len(done) == 1 and hl.get("outcome") == "nothing_found" and hl.get("mode") == mode
                     and hl.get("subject") == sid(s, subject) and hl.get("engagement_sha256") == sha
                     and hl.get("sources_tried") == 2 and hl.get("sources_answered") == 2
                     and hl.get("findings") == 0 and w.dials == 2,
                     outcome=r.get("outcome"), complete=r.get("complete"), coverage=c,
                     warnings=r.get("warnings"), pages=r.get("pages"), requests_charged=charged,
                     injection=[{"verdict": x["verdict"], "signals": x["signals"],
                                 "regions_withheld": x["regions_withheld"]} for x in r.get("injection", [])],
                     second_service=h.second_name, fetch_lines=len(fetch), audit_dialed_sources=w.dials, syn_to_proxy=w.syns, dial_attempts=w.dial_attempts,
                     wall_ms=ms, note="two sources listed and read: the answer may be nothing_found")

        # The positive control: a value that is on the page is found, shown as [term], never in full.
        r, ms = hunt(s, {"mode": "secret_leak", "subject_id": "subj-honey-hit"})
        fl = r.get("findings", [])
        bodies = [(hc.unframe(f["excerpt"]["text"]) or ("", ""))[1] for f in fl]
        run_text = json.dumps(r)
        # Page text says "Tor" as a word, so that class is off for this result.
        leaks = hc.leak_hits(run_text, [HONEY_ON_PAGE], tor_word=False)
        L.expect(n, "secret_leak_finds_the_value_and_never_shows_it", r.get("outcome") == "results"
                 and r["findings_total"] >= 1 and fl and not leaks
                 and any("[term]" in b for b in bodies) and not any(hc.excerpt_problems(b) for b in bodies)
                 and not hc.excerpt_frame_problems(fl)
                 and all(f["match"]["term"] == "t1" and f["subject_id"] == sid(s, "subj-honey-hit")
                         and f["mode"] == "secret_leak" for f in fl)
                 and all(f["claim_assessment"] and f["claim_assessment"]["verdict"] == "unverified"
                         and f["claim_assessment"]["independent_sources"] == 1 for f in fl),
                 outcome=r.get("outcome"), complete=r.get("complete"), coverage=cov(r),
                 findings=len(fl), findings_total=r.get("findings_total"),
                 leak_classes=leaks,
                 excerpt_chars=[len(b) for b in bodies], term_markers=[b.count("[term]") for b in bodies],
                 match_term=sorted({f["match"]["term"] for f in fl}),
                 claim_verdict=sorted({f["claim_assessment"]["verdict"] for f in fl if f["claim_assessment"]}),
                 severity=sorted({f["suggested_severity"] for f in fl}), wall_ms=ms,
                 note="the page was read before redaction, in memory; the output holds [term] only")
        r2, ms = hunt(s, {"mode": "secret_leak", "subject_id": "subj-honey-hit", "output": "sealed"})
        problems = hc.sealed_problems(r2)
        rt2 = json.dumps(r2)
        L.expect(n, "secret_leak_sealed_output_has_no_network_text", r2.get("outcome") == "results"
                 and r2["findings"] and not problems and hc.network_text_in(rt2, page, 3) == 0
                 and not hc.leak_hits(rt2, [HONEY_ON_PAGE]),
                 problems=problems, findings=len(r2["findings"]),
                 page_word_runs_in_result=hc.network_text_in(rt2, page, 3), wall_ms=ms)

        # Refusals: no dial, a fixed code, nothing from the request in the answer or the trail.
        calls = [
            ("mode not in the file", {"mode": "credential_exposure", "subject_id": "subj-honey-miss"},
             "mode_not_allowed"),
            ("unknown subject id", {"mode": "secret_leak", "subject_id": h.org_unknown}, "unknown_subject"),
            ("secret_leak on an indicator", {"mode": "secret_leak", "subject_id": "subj-cve"},
             "subject_kind_not_allowed"),
            ("payment_fraud on a product", {"mode": "payment_fraud", "subject_id": "subj-product"},
             "subject_kind_not_allowed"),
            ("vuln_chatter on a bin prefix", {"mode": "vuln_chatter", "subject_id": "subj-bin"},
             "term_shape_not_allowed"),
            ("a value with white space", {"mode": "secret_leak", "subject_id": "subj-honey-short"},
             "term_not_matchable"),
        ]
        since = n_lines(s)
        with Window(h, s) as w:
            out = [(label, hunt(s, a, timeout=60), code) for label, a, code in calls]
        for i, (label, (r, ms), code) in enumerate(out, 1):
            L.expect(n, f"refused_{i}_{code}", refused((r, ms), code), case=label, status=r.get("status"),
                     reason=r.get("reason"), is_error=r.get("is_error"), wall_ms=ms)
        ok, facts = w.zero()
        L.expect(n, "zero_dials_refusals", ok, calls=len(calls), **facts)
        text = read(s.stderr_path)
        lines = hc.audit_lines(text)[since:]
        refusals = [l for l in lines if l.get("tool") == "onion_hunt" and l.get("kind") == "refusal"]
        L.expect(n, "refusals_audited_without_the_typed_id", sorted(l.get("reason") for l in refusals)
                 == sorted(code for _, _, code in calls) and not hc.source_fetch_lines(lines)
                 and h.org_unknown not in text,
                 refusal_lines=len(refusals), source_lines=len(hc.source_fetch_lines(lines)),
                 unknown_id_in_trail=h.org_unknown in text)

        # onion_report over the trail of this session, as a STIX 2.1 bundle.
        stix_report(h, s, n, terms)
    finally:
        s.close()

    # One source cannot be read: no mode may say nothing_found.
    generated = L.gen_v3()
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Generated listing", generated)
    cfg = ctx.config("hunt-i-partial", L.policy("strict", [L.CANARY]), catalog=rows)
    sha = write_engagement(cfg, engagement(modes, subjects))
    s, st = ctx.open("hunt-i-partial", cfg)
    try:
        for mode, subject in (("secret_leak", "subj-honey-miss"), ("payment_fraud", "subj-bin"),
                              ("vuln_chatter", "subj-cve"), ("source_health", "subj-health")):
            since = n_lines(s)
            with Window(h, s) as w:
                r, ms = hunt(s, {"mode": mode, "subject_id": subject})
            c = cov(r)
            lines, fetch, done = hunt_trail(s, since)
            hl = done[0]["hunt"] if done else {}
            ok_syn = w.syn_ok
            L.expect(n, f"{mode}_partly_read_when_a_source_is_refused",
                     r.get("outcome") == "partly_read" and r["complete"] is False and not r["is_error"]
                     and c["verdict"] == "partly_read" and c["remote"] != "all_read"
                     and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (2, 1, 1, 0)
                     and c["reasons"] == ["refused_policy"] and r["findings_total"] == 0
                     and len(fetch) == 2 and w.dials == 1 and ok_syn and len(done) == 1
                     and hl.get("outcome") == "partly_read" and hl.get("sources_answered") == 1
                     and hl.get("engagement_sha256") == sha,
                     outcome=r.get("outcome"), complete=r.get("complete"), coverage=c,
                     warnings=r.get("warnings"), audit_dialed_sources=w.dials, syn_to_proxy=w.syns, dial_attempts=w.dial_attempts,
                     source_lines=[{"status": l["status"], "reason": l.get("reason", "")} for l in fetch],
                     wall_ms=ms, note="two sources listed, one read: never nothing_found")
    finally:
        s.close()


def stix_report(h, s, n, terms):
    """`onion_report` with `format: stix` over the session trail: the bundle must be well formed
    JSON, tie to the trail, and hold no address, subject term or typed id. The strict structural
    check of the repo (`core::report::stix::check_bundle`) runs inside the server on every bundle.
    `ONION_LIVE_STIX_OUT`, if set, receives the bundle so that a person can run it again outside."""
    L = h.L
    lines = hc.audit_lines(read(s.stderr_path))
    done = [l["hunt"] for l in lines if l.get("tool") == "onion_hunt" and (l.get("hunt") or {}).get("outcome")]
    # The report lists a hunt for each audit line that carries the `hunt` object: a hunt that ran,
    # and a refusal that knew the subject (an id that is not in the file has no object).
    refused_hunts = [l for l in lines if l.get("tool") == "onion_hunt" and l.get("kind") == "refusal"
                     and "hunt" in l]
    resp = s.request("tools/call", {"name": "onion_report", "arguments": {"format": "stix"}}, 120)
    res = resp.get("result", {})
    summary = res.get("structuredContent", {})
    text = (res.get("content") or [{}])[0].get("text", "")
    try:
        bundle = json.loads(text)
    except ValueError:
        bundle = {}
    objs = bundle.get("objects", []) if isinstance(bundle, dict) else []
    kinds = collections.Counter(o.get("type") for o in objs)
    leaks = hc.leak_hits(text, terms + [h.org_unknown])
    L.expect(n, "report_stix_bundle_is_well_formed_and_clean", not res.get("isError")
             and summary.get("format") == "stix" and summary.get("bundle_bytes") == len(text)
             and bundle.get("type") == "bundle" and str(bundle.get("id", "")).startswith("bundle--")
             and kinds.get("report", 0) >= 1 and kinds.get("note", 0) >= 1
             and not leaks and L.HOST_RE.search(text) is None,
             is_error=res.get("isError"),
             summary={k: summary.get(k) for k in ("format", "source", "trust", "anchor", "lines_read",
                                                  "lines_used", "hunts", "findings", "bundle_bytes")},
             bundle_chars=len(text), objects=len(objs), object_types=dict(sorted(kinds.items())),
             leak_classes=leaks)
    L.expect(n, "report_stix_ties_to_the_trail", summary.get("source") == "session"
             and summary.get("hunts") == len(done) + len(refused_hunts)
             and summary.get("findings") == sum(x.get("findings", 0) for x in done)
             and summary.get("trust") == "intact",
             trail_hunts_run=len(done), trail_hunts_refused=len(refused_hunts), trail_findings=sum(x.get("findings", 0) for x in done),
             report_hunts=summary.get("hunts"), report_findings=summary.get("findings"),
             trust=summary.get("trust"), anchor=summary.get("anchor"),
             note="the report counts the hunts of the trail, and the trail of this session is intact")
    out = os.environ.get("ONION_LIVE_STIX_OUT")
    if out and text:
        with open(out, "w") as f:
            f.write(text)


def fetched_count(s):
    return sum(1 for l in hc.audit_lines(read(s.stderr_path))
               if l.get("tool") == "onion_hunt" and l.get("status") == "fetched")


def outage(h, s, multi, single, total, hosts):
    L, ctx = h.L, h.ctx
    n = "hunt_f"
    box = {}

    def run():
        box["r"] = hunt(s, multi, timeout=500)
    # Cold circuits, so that the stop lands while sources are still being read. Warm ones can end
    # the whole hunt before Arti is down.
    ctx.dc("restart", "-t", "1", "arti")
    end = time.monotonic() + 360
    while hunt(s, single, timeout=300)[0].get("outcome") != "nothing_found" and time.monotonic() < end:
        time.sleep(5)
    base = fetched_count(s)
    since = n_lines(s)
    th = threading.Thread(target=run)
    t_start = time.monotonic()
    th.start()
    # Stop Arti when two sources of this hunt have been read.
    while th.is_alive() and fetched_count(s) < base + 2 and time.monotonic() - t_start < 120:
        time.sleep(0.3)
    read_before = fetched_count(s) - base
    ctx.dc("stop", "-t", "1", "arti")
    t_stop = time.monotonic()
    try:
        time.sleep(1)
        after_stop = fetched_count(s)
        written = len(hunt_trail(s, since)[1])
        th.join(timeout=520)
        r, ms = box.get("r", ({"outcome": None}, None))
        c = cov(r)
        later = fetched_count(s) - after_stop
        lines, fetch_lines, _ = hunt_trail(s, since)
        problems = hc.stopped_hunt_problems(
            fetch_lines, [l for l in lines if l.get("kind") == "hunt_source"], total, written)
        L.expect(n, "arti_stopped_during_hunt_partial_and_typed", th.is_alive() is False
                 and r.get("outcome") == "partly_read" and r.get("complete") is False
                 and r.get("outcome") != "nothing_found" and c["verdict"] == "partly_read"
                 and c["remote"] != "all_read" and c["tried"] == total and 1 <= c["answered"] < total
                 and c["failed"] == total - c["answered"] and all(x in SOURCE_STATUSES for x in c["reasons"])
                 and not problems,
                 outcome=r.get("outcome"), complete=r.get("complete"), coverage=c, wall_ms=ms,
                 read_before_stop=read_before, fetched_after_the_stop=later,
                 source_lines=len(fetch_lines), written_at_stop=written, trail_problems=problems,
                 stop_to_end_s=round(time.monotonic() - t_stop, 1), warnings=r.get("warnings"),
                 note="no fallback path: a line written after the stop is of a read that began before it")
        # A second hunt while Arti is down: no source can be read.
        r2, ms2 = hunt(s, multi, timeout=300)
        c2 = cov(r2)
        L.expect(n, "arti_down_hunt_is_could_not_look", r2.get("outcome") == "could_not_look"
                 and r2.get("is_error") is True and r2.get("complete") is False and c2["answered"] == 0
                 and c2["failed"] >= 1 and all(x in SOURCE_STATUSES for x in c2["reasons"])
                 and fetched_count(s) == after_stop + later, outcome=r2.get("outcome"),
                 is_error=r2.get("is_error"), coverage=c2, wall_ms=ms2)
        r3, ms3 = hunt(s, single, timeout=300)
        L.expect(n, "arti_down_one_source_hunt_is_could_not_look", r3.get("outcome") == "could_not_look"
                 and r3.get("is_error") is True and cov(r3)["reasons"] and ms3 < 90000,
                 outcome=r3.get("outcome"), coverage=cov(r3), wall_ms=ms3,
                 note="the breaker is open, so this answers at once")
        v = s.call("onion_verify", {"address": L.CANARY})
        L.expect(n, "arti_down_offline_tools_still_work", v["checksum_valid"], checksum_valid=v["checksum_valid"])
    finally:
        ctx.dc("start", "arti")
    t_up = time.monotonic()
    got, tries = None, 0
    while time.monotonic() - t_up < 360:
        tries += 1
        r, ms = hunt(s, single, timeout=300)
        if r.get("outcome") == "nothing_found":
            got = (r, ms)
            break
        time.sleep(5)
    L.rec(n, "arti_restarted_hunt_recovers", "pass" if got else "fail", tries=tries,
          recovery_s=round(time.monotonic() - t_up, 1), stopped_for_s=round(t_up - t_stop, 1),
          last_outcome=None if got else r.get("outcome"))
    r, ms = hunt(s, multi, timeout=500)
    c = cov(r)
    consistent = (r.get("outcome") == "nothing_found") == (r.get("complete") is True) \
        == (c["answered"] == c["tried"] == total and c["failed"] == 0)
    L.expect(n, "hunt_after_recovery_reads_the_sources", consistent and c["tried"] == total
             and c["answered"] >= total - 1 and r.get("outcome") in ("nothing_found", "partly_read"),
             outcome=r.get("outcome"), complete=r.get("complete"), coverage=c, wall_ms=ms,
             note="one slow Tor Project service may time out after a restart: then it is partly_read, "
                  "and never nothing_found")
    st = s.call("onion_status")
    L.expect(n, "status_after_recovery", st["tor"]["state"] == "ready", tor=st["tor"])


# ------------------------------------------------------------------ J

def scn_j(h):
    """The three modes of P5-9 batch 3, `access_broker_watch`, `actor_profile` and `ioc_pivot`, against
    real Tor Project pages and the generated host of a refused source. The canary page holds the word
    `nonprofit` (the handle control). The page of the second service holds links to other services of
    the Tor Project, so the domain and the onion address of one of them are real values on a page.
    Neither page holds a sale or access phrase, so `access_broker_watch` has no live positive case: the
    name that stands on the page is no finding without them (the rule, shown on a real page). Both
    pages hold a link to a clearnet address, so a pivot over them is never `nothing_found`; two
    directory listings with relative links only give the `nothing_found` case."""
    L, ctx = h.L, h.ctx
    n = "hunt_j"
    second = h.pins[h.second_name]
    third = h.pins["community.torproject.org"]            # an address that the second page links to
    clean = [h.pins["dist.torproject.org"], h.pins["deb.torproject.org"]]   # relative links only
    tag = secrets.token_hex(3)
    handle_miss = "zq" + tag
    dom_miss = f"zq{tag}.example.com"
    mail = f"zq{tag}@example.com"
    bins = "9" + "".join(secrets.choice("0123456789") for _ in range(5))
    L.EXTRA_TERMS.extend([handle_miss, dom_miss, mail, bins, HONEY_ON_PAGE])
    subjects = [
        {"id": "subj-brand", "kind": "organization", "names": [BRAND]},
        {"id": "subj-absent", "kind": "organization", "names": [h.absent]},
        {"id": "subj-person", "kind": "person", "names": [h.person], "person_basis": "consent"},
        {"id": "subj-handle-hit", "kind": "indicator", "values": [HONEY_ON_PAGE]},
        {"id": "subj-handle-miss", "kind": "indicator", "values": [handle_miss]},
        {"id": "subj-handle-short", "kind": "indicator", "values": ["zq"]},
        {"id": "subj-mail", "kind": "indicator", "values": [mail]},
        {"id": "subj-bins", "kind": "indicator", "values": [bins]},
        {"id": "subj-ioc-onion", "kind": "indicator", "values": [third]},
        {"id": "subj-ioc-domain", "kind": "indicator", "values": ["www.torproject.org"]},
        {"id": "subj-ioc-apex", "kind": "indicator", "values": ["torproject.org"]},
        {"id": "subj-ioc-miss", "kind": "indicator", "values": [dom_miss]},
        {"id": "subj-onion", "kind": "own_onion", "onions": [third]},
    ]
    modes = ["access_broker_watch", "actor_profile", "ioc_pivot", "own_onion_audit"]
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Second service", second)
    cfg = ctx.config("hunt-j", L.policy("strict", [L.CANARY, second]), catalog=rows)
    sha = write_engagement(cfg, engagement(modes, subjects))
    s, st = ctx.open("hunt-j", cfg)
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded", e["state"] == "loaded" and e["validity"] == "active"
                 and e["sha256"] == sha and subjects_match(e, subjects) and sorted(e["modes"]) == sorted(modes),
                 state=e["state"], validity=e["validity"], sha_matches_file=e["sha256"] == sha,
                 subjects=subject_ids(e), modes=e["modes"])
        status, page = page_text(s, L.CANARY)
        status2, page2 = page_text(s, second)
        low = (page + " " + page2).lower()
        L.expect(n, "pages_hold_the_controls_and_no_sale_or_access_phrase",
                 status == "fetched" and status2 == "fetched" and BRAND in page and HONEY_ON_PAGE in page
                 and "www.torproject.org" in page2 and handle_miss not in low and dom_miss not in low
                 and not [w for w in ("for sale", "selling", "wts", "wtb", "buy now", "buying", "price",
                                      "priced") if w in low],
                 status=status, second_status=status2, name_on_page=BRAND in page,
                 handle_on_page=HONEY_ON_PAGE in page, domain_on_second_page="www.torproject.org" in page2,
                 sale_words=[w for w in ("for sale", "selling", "wts", "wtb", "buy now", "buying", "price",
                                         "priced") if w in low],
                 page_chars=len(page), second_page_chars=len(page2))

        def done_line(since):
            lines, fetch, done = hunt_trail(s, since)
            return fetch, (done[0]["hunt"] if done else {})

        # access_broker_watch: the name is on the page, and without an access word and a sale word it
        # is no finding. nothing_found is right because both pages were read in full.
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {"mode": "access_broker_watch", "subject_id": "subj-brand"})
        probs = hc.hunt_outcome_problems(r, "nothing_found", True, 2, 2)
        fetch, hl = done_line(since)
        charged = b0["requests_left"] - r["budget"]["requests_left"]
        L.expect(n, "access_broker_watch_name_alone_is_nothing_found", not probs and w.charge is not None and charged == w.charge
                 and len(fetch) == 2 and w.dials == 2 and hl.get("mode") == "access_broker_watch"
                 and hl.get("subject") == sid(s, "subj-brand") and hl.get("engagement_sha256") == sha
                 and hl.get("outcome") == "nothing_found" and w.syn_ok,
                 problems=probs, coverage=cov(r), pages=r.get("pages"), requests_charged=charged,
                 intent=r.get("intent"), audit_dialed_sources=w.dials, syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms,
                 note="the name of the brand is on the canary page, with no sale or access phrase near it")
        r, ms = hunt(s, {"mode": "access_broker_watch", "subject_id": "subj-absent"})
        probs = hc.hunt_outcome_problems(r, "nothing_found", True, 2, 2)
        L.expect(n, "access_broker_watch_absent_name_is_nothing_found", not probs, problems=probs,
                 coverage=cov(r), wall_ms=ms)
        L.rec(n, "access_broker_watch_has_no_live_positive_case", "info",
              note="no pinned page holds an access phrase and a sale phrase, so a finding cannot be shown live. "
                   "crates/server/tests/hunt_stdio.rs shows it against a fake")

        # actor_profile: a handle that stands on the page, as exact bytes and a whole token.
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {"mode": "actor_profile", "subject_id": "subj-handle-hit"})
        fl = r.get("findings", [])
        probs = hc.hunt_outcome_problems(r, "results", True, 2, 2)
        hprobs = hc.handle_finding_problems(fl, HONEY_ON_PAGE)
        fprobs = hc.excerpt_frame_problems(fl)
        fetch, hl = done_line(since)
        L.expect(n, "actor_profile_finds_the_handle_and_shows_only_the_handle",
                 not probs and not hprobs and not fprobs and len(fl) == 1 and r["findings_total"] == 1
                 and r.get("intent") == "actor_handle_spread" and len(fetch) == 2
                 and hl.get("outcome") == "results" and hl.get("findings") == 1 and hl.get("mode") == "actor_profile"
                 and (w.syns is None or (w.dials == 2 and w.syn_ok)),
                 problems=probs, handle_problems=hprobs, frame_problems=fprobs, findings=len(fl),
                 findings_total=r.get("findings_total"), coverage=cov(r), intent=r.get("intent"),
                 reasons=sorted({x for f in fl for x in f["match"]["reasons"]}),
                 match_term=sorted({f["match"]["term"] for f in fl}), audit_dialed_sources=w.dials,
                 syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms,
                 note="the excerpt is the handle and nothing around it, and there is no claim assessment")
        r2, ms = hunt(s, {"mode": "actor_profile", "subject_id": "subj-handle-hit", "output": "sealed"})
        sp = hc.sealed_problems(r2)
        rt2 = json.dumps(r2)
        L.expect(n, "actor_profile_sealed_output_has_no_network_text", r2.get("outcome") == "results"
                 and r2["findings"] and not sp and hc.network_text_in(rt2, page, 3) == 0
                 and HONEY_ON_PAGE not in rt2, problems=sp, findings=len(r2["findings"]),
                 page_word_runs_in_result=hc.network_text_in(rt2, page, 3), wall_ms=ms)
        r, ms = hunt(s, {"mode": "actor_profile", "subject_id": "subj-handle-miss"})
        probs = hc.hunt_outcome_problems(r, "nothing_found", True, 2, 2)
        L.expect(n, "actor_profile_absent_handle_is_nothing_found", not probs, problems=probs,
                 coverage=cov(r), pages=r.get("pages"), wall_ms=ms)

        # ioc_pivot: a domain and an onion address of other services stand on the second page. Both pages
        # have a link to a clearnet address, which the hunt does not read, so the hunt is never complete.
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {"mode": "ioc_pivot", "subject_id": "subj-ioc-domain"})
        fl = r.get("findings", [])
        probs = hc.hunt_outcome_problems(r, "results", False, 2, 2)
        pprobs = hc.pivot_finding_problems(fl, "ioc_domain")
        fprobs = hc.excerpt_frame_problems(fl)
        fetch, hl = done_line(since)
        L.expect(n, "ioc_pivot_finds_a_domain_on_a_real_page_and_is_not_complete",
                 not probs and not pprobs and not fprobs and r.get("intent") == "indicator_pivot"
                 and len(fetch) == 2 and hl.get("outcome") == "results" and r["pages"]["incomplete"] >= 1
                 and (w.syns is None or (w.dials == 2 and w.syn_ok)),
                 problems=probs, finding_problems=pprobs, frame_problems=fprobs, findings=len(fl),
                 findings_total=r.get("findings_total"), coverage=cov(r), pages=r.get("pages"),
                 reasons=sorted({x for f in fl for x in f["match"]["reasons"]}), intent=r.get("intent"),
                 audit_dialed_sources=w.dials, syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms,
                 note="complete is false because a page has a link to a clearnet address that was not read")
        r, ms = hunt(s, {"mode": "ioc_pivot", "subject_id": "subj-ioc-onion"})
        fl = r.get("findings", [])
        probs = hc.hunt_outcome_problems(r, "results", False, 2, 2)
        pprobs = hc.pivot_finding_problems(fl, "ioc_onion", link_target=True)
        rt = json.dumps(r)
        L.expect(n, "ioc_pivot_finds_an_onion_address_in_a_link_target_and_never_shows_it",
                 not probs and not pprobs and len(fl) >= 1 and third not in rt and hc.ADDR_RE.search(rt) is None,
                 problems=probs, finding_problems=pprobs, findings=len(fl), coverage=cov(r),
                 reasons=sorted({x for f in fl for x in f["match"]["reasons"]}), address_in_result=third in rt,
                 wall_ms=ms, note="the excerpt of a value in a link target is the fixed text [link target]")
        r2, ms = hunt(s, {"mode": "ioc_pivot", "subject_id": "subj-ioc-domain", "output": "sealed"})
        sp = hc.sealed_problems(r2)
        L.expect(n, "ioc_pivot_sealed_output_has_no_network_text", r2.get("outcome") == "results" and r2["findings"]
                 and not sp and hc.network_text_in(json.dumps(r2), page2, 3) == 0, problems=sp,
                 findings=len(r2["findings"]), page_word_runs_in_result=hc.network_text_in(json.dumps(r2), page2, 3),
                 wall_ms=ms)
        # A subdomain is another name: the apex of the domain is on no page as a whole value. The link to a
        # clearnet address keeps the hunt partly_read, never nothing_found.
        for subject, label in (("subj-ioc-apex", "apex_domain_is_no_hit_for_a_subdomain"),
                               ("subj-ioc-miss", "absent_value_is_partly_read_because_of_a_clearnet_link")):
            r, ms = hunt(s, {"mode": "ioc_pivot", "subject_id": subject})
            probs = hc.hunt_outcome_problems(r, "partly_read", False, 2, 2)
            L.expect(n, f"ioc_pivot_{label}", not probs and r["findings_total"] == 0
                     and r["pages"]["incomplete"] >= 1 and r["pages"]["read"] == 2,
                     problems=probs, coverage=cov(r), pages=r.get("pages"), wall_ms=ms,
                     note="partly_read, so a person does not read it as an all clear")

        # Refusals: a fixed code, no dial, nothing of the request in the trail.
        calls = [
            ("access: person subject", {"mode": "access_broker_watch", "subject_id": "subj-person"},
             "subject_kind_not_allowed"),
            ("access: indicator subject", {"mode": "access_broker_watch", "subject_id": "subj-handle-hit"},
             "subject_kind_not_allowed"),
            ("access: intent", {"mode": "access_broker_watch", "subject_id": "subj-brand", "intent": "mentions"},
             "intent_not_allowed"),
            ("actor: person subject", {"mode": "actor_profile", "subject_id": "subj-person"},
             "subject_kind_not_allowed"),
            ("actor: organization subject", {"mode": "actor_profile", "subject_id": "subj-brand"},
             "subject_kind_not_allowed"),
            ("actor: bin prefix", {"mode": "actor_profile", "subject_id": "subj-bins"}, "term_shape_not_allowed"),
            ("actor: email address", {"mode": "actor_profile", "subject_id": "subj-mail"},
             "term_shape_not_allowed"),
            ("actor: handle of two characters", {"mode": "actor_profile", "subject_id": "subj-handle-short"},
             "term_not_matchable"),
            ("actor: intent", {"mode": "actor_profile", "subject_id": "subj-handle-hit", "intent": "mentions"},
             "intent_not_allowed"),
            ("actor: home address of a person", {"mode": "actor_profile", "subject_id": "subj-handle-hit",
                                                 "intent": "home_address"}, "fixed_limit_person_location"),
            ("actor: score of a person", {"mode": "actor_profile", "subject_id": "subj-handle-hit",
                                          "intent": "social_score"}, "fixed_limit_scoring"),
            ("pivot: person subject", {"mode": "ioc_pivot", "subject_id": "subj-person"},
             "subject_kind_not_allowed"),
            ("pivot: organization subject", {"mode": "ioc_pivot", "subject_id": "subj-brand"},
             "subject_kind_not_allowed"),
            ("pivot: bin prefix", {"mode": "ioc_pivot", "subject_id": "subj-bins"}, "term_shape_not_allowed"),
            ("pivot: handle", {"mode": "ioc_pivot", "subject_id": "subj-handle-hit"}, "term_shape_not_allowed"),
            ("pivot: intent", {"mode": "ioc_pivot", "subject_id": "subj-ioc-domain", "intent": "mentions"},
             "intent_not_allowed"),
            ("mode in the file but not built", {"mode": "own_onion_audit", "subject_id": "subj-onion"},
             "mode_not_built"),
            ("mode not in the file", {"mode": "brand_exposure", "subject_id": "subj-brand"}, "mode_not_allowed"),
            ("unknown subject id", {"mode": "actor_profile", "subject_id": h.org_unknown}, "unknown_subject"),
        ]
        since = n_lines(s)
        with Window(h, s) as w:
            out = [(label, hunt(s, a, timeout=60), code) for label, a, code in calls]
        for i, (label, (r, ms), code) in enumerate(out, 1):
            L.expect(n, f"refused_{i}_{code}", refused((r, ms), code), case=label, status=r.get("status"),
                     reason=r.get("reason"), is_error=r.get("is_error"), wall_ms=ms)
        ok, facts = w.zero()
        L.expect(n, "zero_dials_refusals", ok, calls=len(calls), **facts)
        text = read(s.stderr_path)
        lines = hc.audit_lines(text)[since:]
        refusals = [l for l in lines if l.get("tool") == "onion_hunt" and l.get("kind") == "refusal"]
        L.expect(n, "refusals_audited_without_the_typed_id", sorted(l.get("reason") for l in refusals)
                 == sorted(code for _, _, code in calls) and not hc.source_fetch_lines(lines)
                 and h.org_unknown not in text,
                 refusal_lines=len(refusals), source_lines=len(hc.source_fetch_lines(lines)),
                 unknown_id_in_trail=h.org_unknown in text)
    finally:
        s.close()

    # Two directory listings with relative links only: every link is read, so the pivot may say
    # nothing_found.
    rows = catalog_row("forum", "Listing one", clean[0]) + catalog_row("forum", "Listing two", clean[1])
    cfg = ctx.config("hunt-j-clean", L.policy("strict", clean), catalog=rows)
    sha = write_engagement(cfg, engagement(modes, subjects))
    s, st = ctx.open("hunt-j-clean", cfg)
    try:
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {"mode": "ioc_pivot", "subject_id": "subj-ioc-miss"})
        probs = hc.hunt_outcome_problems(r, "nothing_found", True, 2, 2)
        fetch, hl = done_line_of(s, since)
        L.expect(n, "ioc_pivot_nothing_found_when_every_link_was_read", not probs and r["pages"]["incomplete"] == 0
                 and len(fetch) == 2 and hl.get("outcome") == "nothing_found" and hl.get("engagement_sha256") == sha
                 and (w.syns is None or (w.dials == 2 and w.syn_ok)),
                 problems=probs, coverage=cov(r), pages=r.get("pages"), audit_dialed_sources=w.dials,
                 syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms,
                 note="two pages with relative links only: nothing was left unread")
        for mode, subject in (("actor_profile", "subj-handle-miss"), ("access_broker_watch", "subj-brand")):
            r, ms = hunt(s, {"mode": mode, "subject_id": subject})
            probs = hc.hunt_outcome_problems(r, "nothing_found", True, 2, 2)
            L.expect(n, f"{mode}_nothing_found_on_two_listings", not probs, problems=probs, coverage=cov(r),
                     wall_ms=ms)
    finally:
        s.close()

    # The strict redaction level: the same findings, and an excerpt that is clean.
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Second service", second)
    cfg = ctx.config("hunt-j-strict", L.policy("strict", [L.CANARY, second]), catalog=rows)
    write_engagement(cfg, engagement(modes, subjects, extra='redaction = "strict"\n'))
    s, st = ctx.open("hunt-j-strict", cfg)
    try:
        for mode, subject, reason in (("actor_profile", "subj-handle-hit", None),
                                      ("ioc_pivot", "subj-ioc-domain", "ioc_domain")):
            r, ms = hunt(s, {"mode": mode, "subject_id": subject})
            fl = r.get("findings", [])
            bodies = [(hc.unframe(f["excerpt"]["text"]) or ("", ""))[1] for f in fl]
            eprobs = [hc.excerpt_problems(b, strict_onion=False) for b in bodies]
            hp = hc.handle_finding_problems(fl, HONEY_ON_PAGE) if reason is None \
                else hc.pivot_finding_problems(fl, reason)
            L.expect(n, f"{mode}_strict_level_excerpt_is_clean", r.get("outcome") == "results" and fl
                     and not any(eprobs) and not hp and not hc.excerpt_frame_problems(fl)
                     and all(f["excerpt"]["redacted"] is True and f["excerpt"]["withheld"] is False for f in fl),
                     outcome=r.get("outcome"), findings=len(fl), excerpt_problems=eprobs, finding_problems=hp,
                     excerpt_chars=[len(b) for b in bodies], coverage=cov(r), wall_ms=ms,
                     note="no email address stands on the pages, so the masked form of an email pivot is not "
                          "shown live")
    finally:
        s.close()

    # One source cannot be read: none of the three modes may say nothing_found.
    generated = L.gen_v3()
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Generated listing", generated)
    cfg = ctx.config("hunt-j-partial", L.policy("strict", [L.CANARY]), catalog=rows)
    sha = write_engagement(cfg, engagement(modes, subjects))
    s, st = ctx.open("hunt-j-partial", cfg)
    try:
        for mode, subject in (("access_broker_watch", "subj-absent"), ("actor_profile", "subj-handle-miss"),
                              ("ioc_pivot", "subj-ioc-miss")):
            since = n_lines(s)
            with Window(h, s) as w:
                r, ms = hunt(s, {"mode": mode, "subject_id": subject})
            c = cov(r)
            fetch, hl = done_line_of(s, since)
            L.expect(n, f"{mode}_partly_read_when_a_source_is_refused",
                     r.get("outcome") == "partly_read" and r["complete"] is False and not r["is_error"]
                     and c["verdict"] == "partly_read" and c["remote"] != "all_read"
                     and (c["tried"], c["answered"], c["failed"], c["not_tried"]) == (2, 1, 1, 0)
                     and c["reasons"] == ["refused_policy"] and r["findings_total"] == 0
                     and len(fetch) == 2 and w.dials == 1 and w.syn_ok
                     and hl.get("outcome") == "partly_read" and hl.get("engagement_sha256") == sha,
                     outcome=r.get("outcome"), complete=r.get("complete"), coverage=c, audit_dialed_sources=w.dials,
                     syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms, note="two sources listed, one read: never nothing_found")
    finally:
        s.close()


def done_line_of(s, since):
    """(fetch lines, hunt object of the result line) of a session after index `since`."""
    lines, fetch, done = hunt_trail(s, since)
    return fetch, (done[0]["hunt"] if done else {})


# ------------------------------------------------------------------ K

def search_lines(s, since=0):
    """The `onion_search` audit lines of the session after index `since`."""
    return [l for l in hc.audit_lines(read(s.stderr_path))[since:] if l.get("tool") == "onion_search"]


def scn_k(h):
    """The query privacy ladder of `onion_search` (P5-8). The engine is switched on in policy, so the
    ladder is reached, but no query that could reach it is sent: a held query never asks an engine,
    and the one case that would ask (an unprotected query with `remote: true`) is not run. Every
    call is judged by the result, the audit line and a capture window (no new connection to the
    proxy). A catalog of generated hosts answers the queries."""
    L, ctx = h.L, h.ctx
    n = "hunt_k"
    tag = secrets.token_hex(3)
    honey = "zqhoney" + tag               # a planted value of a honeytoken subject: one word
    first, last = "Quincy", "Zv" + tag    # a person
    plain = "quincunx" + tag              # in no subject of the engagement
    L.EXTRA_TERMS.extend([honey, last, plain, f"{first} {last}"])
    hosts = [L.gen_v3() for _ in range(3)]
    rows = (f"Samples,,Example {plain} Listing,http://{hosts[0]}/,,,synthetic\n"
            f"Samples,,Example {honey} Listing,http://{hosts[1]}/,,,synthetic\n"
            f"Samples,,Example {first} {last} Listing,http://{hosts[2]}/,,,synthetic\n")
    subjects = [{"id": "subj-org", "kind": "organization", "names": [h.org]},
                {"id": "subj-honey", "kind": "honeytoken", "values": [honey]},
                {"id": "subj-person", "kind": "person", "names": [f"{first} {last}"], "person_basis": "consent"}]
    text = engagement(["secret_leak", "person_exposure"], subjects)
    cfg = ctx.config("hunt-k", L.policy("discover", [L.CANARY], search=True), catalog=rows, engagement=text)
    s, st = ctx.open("hunt-k", cfg, L.FORM, L.decline)
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded_and_engine_on", e["state"] == "loaded" and subjects_match(e, subjects)
                 and st["search"]["available"] and len(st["search"]["engines"]) == 2
                 and st["catalogs"]["entries"] == 3,
                 state=e["state"], subjects=subject_ids(e), engines=len(st["search"]["engines"]),
                 catalog_entries=st["catalogs"]["entries"])

        def ask(label, args, code, want_hosts):
            since = n_lines(s)
            b0 = s.call("onion_status")["budget"]
            with Window(h, s) as w:
                r, ms = s.timed("onion_search", args, timeout=60)
            b1 = s.call("onion_status")["budget"]
            probs = hc.search_held_problems(r, code, want_hosts)
            ok, facts = w.zero()
            lines = search_lines(s, since)
            audit_probs = hc.search_audit_problems(lines, code, len(want_hosts))
            L.expect(n, f"{label}_result", not probs and ok and not audit_probs
                     and b0["searches_left"] == b1["searches_left"] and b0["requests_left"] == b1["requests_left"],
                     problems=probs, audit_problems=audit_probs, outcome=r.get("outcome"),
                     remote_skipped=r.get("coverage", {}).get("remote_skipped"),
                     engines_asked=r.get("coverage", {}).get("engines_asked"), results=len(r.get("results", [])),
                     budget_unchanged=b0 == b1, wall_ms=ms, **facts)
            return r

        # The control: an unprotected query is unchanged (the catalog answers, no engine is asked).
        ask("unprotected_query_catalog_answers", {"query": plain}, "catalog_answered", [hosts[0]])
        # Held: a planted value, a person name, in other letter case and with marks around them.
        ask("secret_term_is_held", {"query": f"{honey} listing", "remote": True}, "protected_term",
            [hosts[1]])
        ask("secret_term_in_capitals_is_held", {"query": f"{honey.upper()} LISTING", "remote": True},
            "protected_term", [hosts[1]])
        ask("secret_term_between_marks_is_held", {"query": f"({honey}), listing!", "remote": True},
            "protected_term", [hosts[1]])
        ask("person_name_is_held", {"query": f"{first} {last}", "remote": True}, "protected_term",
            [hosts[2]])
        ask("person_name_swapped_is_held", {"query": f"{last} {first} listing", "remote": True},
            "protected_term", [hosts[2]])
        # No catalog entry matches: the answer is empty, and the engine is still not asked.
        miss = ask("held_query_with_no_catalog_hit", {"query": f"{honey} nothingfound{tag}"},
                   "protected_term", [])
        L.rec(n, "held_query_with_no_catalog_hit_outcome", "info", outcome=miss.get("outcome"),
              looked=miss.get("looked"), is_error=bool(miss.get("isError")),
              note="no catalog entry holds both words, and the held query asks no engine")
        # local_only keeps its own reason, and is checked before the ladder.
        ask("local_only_keeps_its_reason", {"query": plain, "local_only": True}, "local_only", [hosts[0]])
        text_all = read(s.stderr_path)
        L.expect(n, "no_term_or_query_in_the_log", not hc.leak_hits(text_all, [honey, last, plain, first + " " + last],
                                                                      tor_word=False),
                 leak_classes=hc.leak_hits(text_all, [honey, last, plain, first + " " + last], tor_word=False))
        L.expect(n, "no_engine_was_asked_in_the_session",
                 not any(l.get("search", {}).get("engines") for l in search_lines(s)),
                 search_lines=len(search_lines(s)))
    finally:
        s.close()

    # A broken engagement file holds every remote query, because the protected terms are unknown.
    cfg = ctx.config("hunt-k-bad", L.policy("discover", [L.CANARY], search=True), catalog=rows,
                     engagement='id = "broken"\nmodes = [\n')
    s, st = ctx.open("hunt-k-bad", cfg, L.FORM, L.decline)
    try:
        L.expect(n, "status_engagement_invalid", st["engagement"]["state"] == "invalid",
                 state=st["engagement"]["state"])
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = s.timed("onion_search", {"query": plain, "remote": True}, timeout=60)
        probs = hc.search_held_problems(r, "engagement_invalid", [hosts[0]])
        ok, facts = w.zero()
        audit_probs = hc.search_audit_problems(search_lines(s, since), "engagement_invalid", 1)
        L.expect(n, "invalid_engagement_holds_the_query", not probs and ok and not audit_probs,
                 problems=probs, audit_problems=audit_probs, wall_ms=ms, **facts)
    finally:
        s.close()


# ------------------------------------------------------------------ L

def fetch_lines(s, since=0):
    """The `onion_fetch` audit lines of the session after index `since`."""
    return [l for l in hc.audit_lines(read(s.stderr_path))[since:] if l.get("tool") == "onion_fetch"]


def scn_l(h):
    """The query privacy ladder of `onion_fetch` (P5-8). The only site is the canary, a Tor Project
    service. The person and the honeytoken are made up. A held URL must dial nothing (no new
    connection to the proxy in a capture window, no audit line of a dialed source), cost no budget and
    leave a result and an audit line with the fixed code and no term, path or query. The same URL
    without the term, and a benign URL with hyphens and dots, are fetched: the audit line and the
    capture window show the dial, so the zero-dial result is not a window that sees nothing.
    Terms go only in the query string or in a path of the canary: the path of a held URL is never
    sent. The flag lets the person through (a real request with a made-up name) and not the
    honeytoken."""
    L, ctx = h.L, h.ctx
    n = "hunt_l"
    tag = secrets.token_hex(3)
    honey = "zqhoney" + tag               # a planted value of a honeytoken subject: one word
    first, last = "Quincy", "Zv" + tag    # a person
    plain = "quincunx" + tag              # in no subject of the engagement
    terms = [honey, last, f"{first} {last}", plain]
    L.EXTRA_TERMS.extend(terms)
    base = f"http://{L.CANARY}"
    subjects = [{"id": "subj-honey", "kind": "honeytoken", "values": [honey]},
                {"id": "subj-person", "kind": "person", "names": [f"{first} {last}"], "person_basis": "consent"}]
    modes = ["secret_leak", "person_exposure"]
    pol = L.policy("strict", [L.CANARY])

    def budget(s):
        b = s.call("onion_status")["budget"]
        return {k: b.get(k) for k in ("requests_left", "new_hosts_left")}

    def held(s, label, args, code):
        since = n_lines(s)
        b0 = budget(s)
        with Window(h, s) as w:
            r, ms = s.timed("onion_fetch", args, timeout=60)
        b1 = budget(s)
        probs = hc.fetch_held_problems(r, code, terms)
        ok, facts = w.zero()
        audit_probs = hc.fetch_audit_problems(fetch_lines(s, since), code, terms)
        L.expect(n, f"{label}_is_held", not probs and ok and not audit_probs and b0 == b1,
                 problems=probs, audit_problems=audit_probs, budget_unchanged=b0 == b1, wall_ms=ms, **facts)

    def passed(s, label, args, statuses=("fetched",)):
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = s.timed("onion_fetch", args, timeout=150)
        probs = hc.fetch_open_problems(r, statuses)
        lines = fetch_lines(s, since)
        dial = hc.dial_problems(w.syns, w.dials)
        e = (r.get("results") or [{}])[0]
        L.expect(n, f"{label}_is_fetched", not probs and not dial and len(lines) == 1,
                 problems=probs, dial_problems=dial, status=e.get("status"), http_status=e.get("http_status"),
                 reason=e.get("reason"), audit_lines=len(lines), syn_to_proxy=w.syns, dial_attempts=w.dial_attempts, wall_ms=ms)

    # The flag is off: a person and a honeytoken are both held.
    cfg = ctx.config("hunt-l", pol, engagement=engagement(modes, subjects))
    s, st = ctx.open("hunt-l", cfg, L.FORM, L.decline)
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded", e["state"] == "loaded" and subjects_match(e, subjects),
                 state=e["state"], subjects=subject_ids(e))
        # Positive controls first: they show that the capture and the audit line see a dial.
        passed(s, "benign_hyphen_and_dot_query", {"url": f"{base}/?a=1.2-3&b=x-y.z"})
        passed(s, "same_url_without_the_term", {"url": f"{base}/?name={plain}"})
        passed(s, "path_without_the_term", {"url": f"{base}/people/{plain}"}, ("fetched", "http_error"))
        held(s, "person_in_a_path", {"url": f"{base}/people/{first.lower()}-{last}"}, "protected_term")
        held(s, "person_in_a_query", {"url": f"{base}/?name={first}+{last}"}, "protected_term")
        held(s, "person_percent_encoded", {"url": f"{base}/?name={first.lower()}%20{last.lower()}"},
             "protected_term")
        held(s, "person_surname_first", {"url": f"{base}/people/{last}-{first}"}, "protected_term")
        # D3: the `query` argument is read from the page and sent nowhere, so it is not held.
        passed(s, "person_in_the_query_argument_is_not_held", {"url": f"{base}/", "query": f"{first} {last}"})
        held(s, "honeytoken_in_a_path", {"url": f"{base}/x/{honey}"}, "protected_term")
        held(s, "honeytoken_in_capitals", {"url": f"{base}/?k={honey.upper()}"}, "protected_term")
        held(s, "honeytoken_percent_encoded", {"url": f"{base}/?k=%7A{honey[1:]}"}, "protected_term")
        held(s, "held_path_with_a_token_in_the_query_argument",
             {"url": f"{base}/people/{first.lower()}-{last}", "query": honey}, "protected_term")
        text = read(s.stderr_path)
        L.expect(n, "no_term_or_url_in_the_log", not hc.leak_hits(text, terms, tor_word=False),
                 leak_classes=hc.leak_hits(text, terms, tor_word=False))
    finally:
        s.close()

    # The flag is on: the person passes, the honeytoken never does.
    cfg = ctx.config("hunt-l-flag", pol, engagement=engagement(
        modes, subjects, extra="allow_remote_sensitive_terms = true\n"))
    s, st = ctx.open("hunt-l-flag", cfg, L.FORM, L.decline)
    try:
        L.expect(n, "status_engagement_loaded_flag_on", st["engagement"]["state"] == "loaded",
                 state=st["engagement"]["state"])
        passed(s, "person_with_the_flag_on", {"url": f"{base}/?name={first}+{last}"})
        held(s, "honeytoken_with_the_flag_on", {"url": f"{base}/?k={honey}"}, "protected_term")
        held(s, "honeytoken_in_a_path_with_the_flag_on", {"url": f"{base}/x/{honey}"}, "protected_term")
    finally:
        s.close()

    # A broken engagement file holds every fetch, because the protected terms are unknown.
    cfg = ctx.config("hunt-l-bad", pol, engagement='id = "broken"\nmodes = [\n')
    s, st = ctx.open("hunt-l-bad", cfg, L.FORM, L.decline)
    try:
        L.expect(n, "status_engagement_invalid", st["engagement"]["state"] == "invalid",
                 state=st["engagement"]["state"])
        held(s, "any_url_with_a_broken_engagement", {"url": f"{base}/"}, "engagement_invalid")
    finally:
        s.close()


# ------------------------------------------------------------------ declare (P8-7)

DECLARE_SOURCES = 2  # the catalog of every `hunt_declare` session: the canary and one more pinned service
SCOPE_ON = "[agent_scope]\nenabled = true\n"
SCOPE_OFF = "[agent_scope]\nenabled = false\n"
DECLARE_TAG_LABEL = "agent_declared"


def write_state_key(cfg):
    """A stable state key for the session: 64 hex characters, `state.key` in the config folder. It
    makes the subject ids stable and lets the server write a sealed copy of declared values."""
    path = os.path.join(cfg, "state.key")
    with open(path, "w") as f:
        f.write(secrets.token_hex(32) + "\n")
    os.chmod(path, 0o644)


def report_of(s, fmt, source="session"):
    """(result, structured content, text, report object) of `onion_report`. The report object is
    the `view_json` key of the JSON form, and {} for the other two."""
    resp = s.request("tools/call", {"name": "onion_report", "arguments": {"format": fmt, "source": source}}, 120)
    res = resp.get("result", {})
    sc = res.get("structuredContent") or {}
    text = (res.get("content") or [{}])[0].get("text", "")
    if fmt == "json":
        text = json.dumps(sc)
    return res, sc, text, sc.get("view_json") or {}


def scn_declare(h):
    """`onion_hunt` with `declare`, over Tor, against the pages of the canary and one more pinned
    service. The declared value is a word that the canary page holds (the positive control of
    `hunt_i`), so the match is real. Four sessions: stable key, no key, `enabled = false`, and a
    session that reads the saved trail of the first one."""
    L, ctx = h.L, h.ctx
    n = "hunt_declare"
    oc = hc._o10()
    second = h.pins[h.second_name]
    value = HONEY_ON_PAGE
    L.EXTRA_TERMS.append(value)
    why = "related_entity"
    declare = {"kind": "organization", "values": [value], "why": why}
    subjects = [{"id": "subj-brand", "kind": "brand", "names": [BRAND]}]
    rows = catalog_row("forum", "Canary", L.CANARY) + catalog_row("forum", "Second service", second)
    pol = L.policy("strict", [L.CANARY, second])
    brand = {"mode": "brand_exposure", "subject_id": "subj-brand"}

    def lines_of(s):
        return hc.audit_lines(read(s.stderr_path))

    def one_hunt(s, args, tag):
        """One hunt in a capture window. Returns (result, window, dialed audit lines, budget spent,
        budget agreement). The audit lines are the ones after the call began."""
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, _ = hunt(s, args)
        b1 = s.call("onion_status")["budget"]
        dialed = hc.dialed(lines_of(s), since)
        syn = None if w.syns is None else w.syns - (1 if w.canary else 0)
        spent = b0["requests_left"] - b1["requests_left"]
        agree, facts = oc.budget_agreement(spent, dialed, DECLARE_SOURCES, syn, False)
        L.expect(n, f"{tag}_dials_only_the_catalog_sources_and_the_budget_agrees",
                 agree and w.dials == DECLARE_SOURCES and len(dialed) == DECLARE_SOURCES,
                 budget_spent=spent, dialed_sources=len(dialed), new_connections=syn,
                 sources_in_catalog=DECLARE_SOURCES, **facts)
        return r, w, dialed, spent

    def finding_problems(r, new_id):
        """Codes: the findings of a declared hunt name its subject and mode, and their excerpts
        are clean framed text."""
        fl = r.get("findings", [])
        bodies = [(hc.unframe(f["excerpt"]["text"]) or ("", ""))[1] for f in fl]
        bad = [] if fl else ["no_findings"]
        if not all(f["subject_id"] == new_id and f["mode"] == "brand_exposure" for f in fl):
            bad.append("subject_or_mode")
        if any(hc.excerpt_problems(b) for b in bodies):
            bad.append("excerpt")
        if hc.excerpt_frame_problems(fl):
            bad.append("frame")
        return bad

    def report_checks(s, tag, new_id, parent, runs, sealed, source="session"):
        """The three forms of `onion_report`: tags and fields, and no value or sealed copy."""
        res_j, sc_j, text_j, rep = report_of(s, "json", source)
        res_m, sc_m, text_m, _ = report_of(s, "markdown", source)
        res_x, sc_x, text_x, _ = report_of(s, "stix", source)
        try:
            bundle = json.loads(text_x)
        except ValueError:
            bundle = {}
        ok = not (res_j.get("isError") or res_m.get("isError") or res_x.get("isError"))
        pj = hc.declared_report_problems(rep, new_id, parent, "organization", 1, runs, why)
        pm = hc.declared_markdown_problems(text_m, new_id)
        px = hc.declared_stix_problems(bundle, new_id, parent, "organization", 1, runs, why)
        L.expect(n, f"{tag}_report_json_markdown_and_stix_carry_the_tags",
                 ok and not pj and not pm and not px and sc_x.get("bundle_bytes") == len(text_x)
                 and sc_j.get("source") == sc_m.get("source") == sc_x.get("source") == source,
                 is_error=[res_j.get("isError"), res_m.get("isError"), res_x.get("isError")],
                 json_problems=pj, markdown_problems=pm, stix_problems=px,
                 trust=sc_j.get("trust"), anchor=sc_j.get("anchor"), lines_used=sc_j.get("lines_used"),
                 report_hunts=sc_j.get("hunts"), declared_hunts=runs, stix_objects=len(bundle.get("objects", [])))
        texts = {"report_json": text_j, "report_markdown": text_m, "report_stix": text_x}
        leaks = hc.declared_leak_problems(texts, [value], [sealed] if sealed else [])
        L.expect(n, f"{tag}_report_holds_no_value_and_no_sealed_copy",
                 not leaks and not L.HOST_RE.search(text_j + text_m + text_x),
                 outputs_with_a_leak=leaks, sealed_checked=bool(sealed))
        return texts

    # ---- session 1: a stable key
    cfg = ctx.config("hunt-declare", pol, catalog=rows)
    write_state_key(cfg)
    sha = write_engagement(cfg, engagement(["brand_exposure"], subjects, extra=SCOPE_ON))
    s, st = ctx.open("hunt-declare", cfg)
    sealed = None
    first_new = None
    try:
        e = st["engagement"]
        L.expect(n, "status_engagement_loaded_with_room_to_declare", e["state"] == "loaded"
                 and e["validity"] == "active" and e["sha256"] == sha and subjects_match(e, subjects)
                 and e.get("declared_left") == 25 and "subject_ids_change_on_restart" not in (e.get("warnings") or []),
                 state=e["state"], validity=e["validity"], declared_left=e.get("declared_left"),
                 warnings=e.get("warnings"), sha_matches_file=e["sha256"] == sha)
        status, page = page_text(s, L.CANARY)
        L.expect(n, "page_holds_the_brand_and_the_declared_value", status == "fetched" and BRAND in page
                 and value in page, status=status, page_chars=len(page),
                 brand_on_page=BRAND in page, value_on_page=value in page)
        parent = sid(s, "subj-brand")

        # The operator's own subject first: the positive control of the counters and the host set.
        r0, w0, base_dialed, _ = one_hunt(s, brand, "base")
        L.expect(n, "base_hunt_is_a_result_tagged_engagement", r0.get("outcome") == "results"
                 and r0.get("subject_origin") == "engagement" and r0.get("subject_id") == parent
                 and not r0["is_error"] and r0["findings_total"] >= 1,
                 outcome=r0.get("outcome"), subject_origin=r0.get("subject_origin"),
                 findings_total=r0.get("findings_total"), coverage=cov(r0))

        # The declare: it runs at once, on the same sources, and the value is found on a page.
        since_decl = n_lines(s)
        r1, w1, dec_dialed, _ = one_hunt(s, {**brand, "declare": declare}, "declared")
        new_id = r1.get("subject_id")
        first_new = new_id
        problems = hc.declare_result_problems(r1, parent, base=r0)
        c1 = cov(r1)
        fp = finding_problems(r1, new_id)
        L.expect(n, "declared_hunt_finds_the_value_and_is_tagged_agent_declared", not problems and not fp
                 and r1.get("outcome") == "results" and r1["findings_total"] >= 1
                 and c1["tried"] == DECLARE_SOURCES and c1["engines"] == 0,
                 problems=problems, finding_problems=fp, outcome=r1.get("outcome"),
                 findings_total=r1.get("findings_total"), injection=hc.injection_view(r1),
                 injection_same_as_base="injection_differs" not in problems,
                 coverage=c1, subject_origin=r1.get("subject_origin"), declared_id_is_new=new_id != parent)
        host_problems = hc.declare_dial_problems(base_dialed, dec_dialed)
        L.expect(n, "declared_hunt_dials_the_same_sources_as_the_operators_own_hunt", not host_problems,
                 problems=host_problems, base_sources=len(base_dialed), declared_sources=len(dec_dialed),
                 note="the keyed host hashes are equal as sets: no value chose a host")
        st1 = s.call("onion_status")
        e1 = st1["engagement"]
        sp = hc.declared_status_problems(e1, new_id, "organization", 24)
        L.expect(n, "status_lists_the_declared_subject_tagged_and_counts_the_slot", not sp
                 and subjects_match({**e1, "subjects": [x for x in e1["subjects"] if x["id"] != new_id]}, subjects),
                 problems=sp, declared_left=e1.get("declared_left"), listed=len(e1["subjects"]))

        # The same declare again: the same id, no new slot, no new subject_declared line.
        n_decl = sum(1 for l in lines_of(s) if l.get("kind") == "subject_declared")
        r2, w2, dec2_dialed, _ = one_hunt(s, {**brand, "declare": declare}, "repeat")
        n_decl2 = sum(1 for l in lines_of(s) if l.get("kind") == "subject_declared")
        e2 = s.call("onion_status")["engagement"]
        rp2 = hc.declare_result_problems(r2, parent, base=r0)
        L.expect(n, "same_declare_again_returns_the_same_subject_and_takes_no_slot", r2.get("subject_id") == new_id
                 and not rp2 and n_decl == n_decl2 == 1
                 and e2.get("declared_left") == 24 and len(e2["subjects"]) == len(e1["subjects"]),
                 same_id=r2.get("subject_id") == new_id, problems=rp2, declared_lines_before=n_decl,
                 declared_lines_after=n_decl2, declared_left=e2.get("declared_left"))

        # Refusals: a fixed code, no dial, no value in the answer or the trail, no new subject.
        onion = L.gen_v3()
        calls = [
            ("kind that is never declarable", {**brand, "declare": {"kind": "own_onion", "values": [onion], "why": why}},
             "kind_not_declarable"),
            ("a value too short", {**brand, "declare": {"kind": "organization", "values": ["a"], "why": why}},
             "declared_bad_value"),
            ("a parent that is not a subject", {"mode": "brand_exposure", "subject_id": h.org_unknown,
                                               "declare": {"kind": "organization", "values": [h.org], "why": why}},
             "unknown_subject"),
        ]
        since = n_lines(s)
        with Window(h, s) as w:
            out = [(label, hunt(s, a, timeout=60), code) for label, a, code in calls]
        for i, (label, (r, ms), code) in enumerate(out, 1):
            L.expect(n, f"declare_refused_{i}_{code}", refused((r, ms), code), case=label,
                     status=r.get("status"), reason=r.get("reason"), is_error=r.get("is_error"), wall_ms=ms)
        ok, facts = w.zero()
        L.expect(n, "zero_dials_for_refused_declares", hc.zero_dial_proved(ok, facts), calls=len(calls), **facts)
        tail = lines_of(s)
        rp = hc.declare_refusal_problems(tail, [c for _, _, c in calls], since)
        shown = json.dumps([r for _, (r, _), _ in out]) + "\n" + "\n".join(
            json.dumps(l) for l in tail[since:])
        e3 = s.call("onion_status")["engagement"]
        sealed_now = next(((l.get("declared") or {}).get("sealed") for l in tail
                           if l.get("kind") == "subject_declared"), None)
        refused_texts = {f"refused_{i}": json.dumps(r) for i, (_, (r, _), _) in enumerate(out, 1)}
        copy_in_refusals = hc.declared_leak_problems(refused_texts, [], [sealed_now] if sealed_now else [])
        L.expect(n, "refused_declares_add_no_line_no_subject_and_echo_no_value", not rp
                 and sealed_now and not copy_in_refusals
                 and not hc.leak_hits(shown, [onion, h.org, h.org_unknown], tor_word=False)
                 and e3.get("declared_left") == 24 and len(e3["subjects"]) == len(e1["subjects"]),
                 problems=rp, results_with_the_copy=copy_in_refusals, copy_known=bool(sealed_now),
                 leak_classes=hc.leak_hits(shown, [onion, h.org, h.org_unknown], tor_word=False),
                 declared_left=e3.get("declared_left"))

        # The trail, the sealed copy and the three outputs.
        tail = lines_of(s)
        tp = hc.declared_trail_problems(tail, new_id, parent, "organization", 1, why, 2, True)
        decl_line = next((l for l in tail if l.get("kind") == "subject_declared"), {})
        sealed = (decl_line.get("declared") or {}).get("sealed")
        text = read(s.stderr_path)
        L.expect(n, "trail_has_the_subject_declared_line_and_tagged_hunt_lines", not tp
                 and not hc.leak_hits(text, [value, h.org, h.org_unknown], tor_word=False)
                 and isinstance(sealed, str) and text.count(sealed) == 1,
                 problems=tp, sealed_hex_chars=len(sealed) if isinstance(sealed, str) else None,
                 sealed_copies_in_stderr=text.count(sealed) if isinstance(sealed, str) else 0,
                 declared_lines=sum(1 for l in tail if l.get("kind") == "subject_declared"),
                 tagged_hunt_lines=sum(1 for l in tail if (l.get("hunt") or {}).get("origin") == "agent_declared"),
                 value_in_stderr=value.lower() in text.lower())
        texts = report_checks(s, "session", new_id, parent, 2, sealed)
        outputs = {"status": json.dumps(st1), "status_after": json.dumps(e2), **texts}
        leaks = hc.declared_leak_problems(outputs, [value], [sealed] if sealed else [])
        results = {"declared_result": json.dumps(r1), "repeat_result": json.dumps(r2), "base_result": json.dumps(r0)}
        sealed_in_results = hc.declared_leak_problems(results, [], [sealed] if sealed else [])
        L.expect(n, "sealed_copy_is_on_the_trail_line_only", bool(sealed) and not leaks and not sealed_in_results,
                 outputs_with_a_leak=leaks, results_with_the_copy=sealed_in_results,
                 note="status, three report forms and the hunt results hold neither the value nor the copy; "
                      "a hunt result may hold the value inside an excerpt, so only the copy is looked for there")
        stix_text = texts["report_stix"]
        if stix_text and os.environ.get("ONION_LIVE_STIX_OUT"):
            with open(os.environ["ONION_LIVE_STIX_OUT"], "w") as f:
                f.write(stix_text)
    finally:
        s.close()

    # ---- the saved trail of session 1, read by the report tool as a file
    if first_new:
        with open(os.path.join(cfg, "audit-trail.log"), "w") as f:
            f.write(read(s.stderr_path))
        s3, _ = ctx.open("hunt-declare-file", cfg, ready=False)
        try:
            for _ in range(2):
                s3.call("onion_status")
            report_checks(s3, "file", first_new, parent, 2, sealed, source="file")
        finally:
            s3.close()

    # ---- session 2: no state key, so no sealed copy
    cfg2 = ctx.config("hunt-declare-nokey", pol, catalog=rows)
    write_engagement(cfg2, engagement(["brand_exposure"], subjects, extra=SCOPE_ON))
    s, st = ctx.open("hunt-declare-nokey", cfg2)
    try:
        e = st["engagement"]
        L.expect(n, "nokey_status_says_ids_change_on_restart", e["state"] == "loaded"
                 and "subject_ids_change_on_restart" in (e.get("warnings") or []) and e.get("declared_left") == 25,
                 state=e["state"], warnings=e.get("warnings"), declared_left=e.get("declared_left"))
        parent = sid(s, "subj-brand")
        r, w, dialed, _ = one_hunt(s, {**brand, "declare": declare}, "nokey_declared")
        new_id = r.get("subject_id")
        problems = hc.declare_result_problems(r, parent)
        tail = lines_of(s)
        tp = hc.declared_trail_problems(tail, new_id, parent, "organization", 1, why, 1, False)
        text = read(s.stderr_path)
        L.expect(n, "nokey_declare_runs_and_the_trail_says_sealed_none", not problems and not tp
                 and r.get("outcome") == "results" and r["findings_total"] >= 1
                 and not hc.leak_hits(text, [value], tor_word=False) and text.count("sealed_none") == 1,
                 result_problems=problems, trail_problems=tp, outcome=r.get("outcome"),
                 findings_total=r.get("findings_total"), sealed_none_lines=text.count("sealed_none"))
        report_checks(s, "nokey", new_id, parent, 1, None)
    finally:
        s.close()

    # ---- session 3: the operator turned the feature off (the known-false run)
    cfg3 = ctx.config("hunt-declare-off", pol, catalog=rows)
    write_state_key(cfg3)
    write_engagement(cfg3, engagement(["brand_exposure"], subjects, extra=SCOPE_OFF))
    s, st = ctx.open("hunt-declare-off", cfg3)
    try:
        e = st["engagement"]
        L.expect(n, "off_status_has_no_room_to_declare", e["state"] == "loaded" and e.get("declared_left") == 0
                 and subjects_match(e, subjects), state=e["state"], declared_left=e.get("declared_left"))
        b0 = s.call("onion_status")["budget"]
        since = n_lines(s)
        with Window(h, s) as w:
            r, ms = hunt(s, {**brand, "declare": declare}, timeout=60)
        L.expect(n, "off_declare_is_refused_agent_scope_off", refused((r, ms), "agent_scope_off"),
                 status=r.get("status"), reason=r.get("reason"), is_error=r.get("is_error"), wall_ms=ms)
        ok, facts = w.zero()
        L.expect(n, "off_declare_dials_nothing", hc.zero_dial_proved(ok, facts), **facts,
                 note="known-false run: the same call as the first session, with enabled = false")
        tail = lines_of(s)
        rp = hc.declare_refusal_problems(tail, ["agent_scope_off"], since)
        e_off = s.call("onion_status")
        text = read(s.stderr_path)
        L.expect(n, "off_declare_adds_no_line_no_subject_and_spends_nothing", not rp
                 and e_off["budget"] == b0 and e_off["engagement"]["declared_left"] == 0
                 and subjects_match(e_off["engagement"], subjects)
                 and not hc.leak_hits(text, [value], tor_word=False),
                 problems=rp, budget_unchanged=e_off["budget"] == b0,
                 declared_left=e_off["engagement"]["declared_left"])
        # The control: the same session still hunts its own subject, and that is counted as a dial.
        r3, w3, dialed3, _ = one_hunt(s, brand, "off_base")
        tail = lines_of(s)
        _, sc, text_j, rep = report_of(s, "json")
        _, _, text_x, _ = report_of(s, "stix")
        L.expect(n, "off_session_has_no_tags_anywhere", r3.get("outcome") == "results"
                 and r3.get("subject_origin") == "engagement"
                 and not any(l.get("kind") == "subject_declared" for l in tail)
                 and not any("origin" in (l.get("hunt") or {}) for l in tail)
                 and rep.get("tag_banners") == [] and (rep.get("agent_declared") or {}).get("total") == 0
                 and DECLARE_TAG_LABEL not in text_x,
                 outcome=r3.get("outcome"), subject_origin=r3.get("subject_origin"),
                 banners=len(rep.get("tag_banners") or []), declared_total=(rep.get("agent_declared") or {}).get("total"),
                 stix_has_label=DECLARE_TAG_LABEL in text_x)
    finally:
        s.close()



# ------------------------------------------------------------------ G

def audit(h):
    """Over every session of the hunt scenarios: the trail verifies, and no address, domain, URL,
    subject name or term is in it. Then the Arti log."""
    L, ctx = h.L, h.ctx
    n = "hunt_audit"
    sess = h.sessions()
    total_lines = total_fetch = 0
    for tag, path in sess:
        text = read(path)
        lines = hc.audit_lines(text)
        ok, facts = hc.scan_log(tag, text, L.EXTRA_TERMS)
        total_lines += len(lines)
        total_fetch += len([l for l in lines if l.get("tool") in ("onion_hunt", "onion_fetch") and l.get("status") == "fetched"])
        with open(path, "rb") as f:
            v = subprocess.run(ctx.run_cmd("audit-verify", "-"), stdin=f, capture_output=True, text=True,
                               env=ctx.env(ctx.tmp))
        head = re.search(r"head ([0-9a-f]{64})", v.stdout + v.stderr)
        bad = None
        if head:
            with open(path, "rb") as f:
                bad = subprocess.run(ctx.run_cmd("audit-verify", "--head", "0" * 64, "-"), stdin=f,
                                     capture_output=True, text=True, env=ctx.env(ctx.tmp)).returncode
        L.expect(n, f"trail_{tag}", ok and v.returncode == 0 and bad == 1 and len(lines) > 3,
                 audit_lines=len(lines), verify_exit=v.returncode, wrong_head_exit=bad,
                 leak_hits=facts["hits"], stderr_lines=facts["lines"])
    log = ctx.dc("logs", "--no-color", "arti", check=False)
    ok, facts = hc.scan_log("arti", log.stdout + log.stderr, L.EXTRA_TERMS, tor_word=False)
    L.expect(n, "arti_log_has_no_address_domain_or_term", ok, **facts)
    L.rec(n, "requests_to_tor_project_services", "info", hunt_sessions=len(sess), audit_lines=total_lines,
          fetched_sources_and_pages=total_fetch,
          note="source and page fetches that were answered, in the hunt sessions; each session also "
               "makes one canary check at start")


def run(h, only):
    """`only` is a set of names from SCENARIOS. The audit check runs when any ran."""
    steps = [("a", scn_a), ("c", scn_c), ("d", scn_d), ("e", scn_e), ("f", scn_f), ("i", scn_i), ("j", scn_j), ("k", scn_k), ("l", scn_l), ("declare", scn_declare)]
    for name, fn in steps:
        if name in only:
            try:
                fn(h)
            except Exception as e:  # a hang or a closed server is a failure, with the cause
                h.L.rec(f"hunt_{name}", "scenario_error", "fail", error=h.L.error_text(e))
