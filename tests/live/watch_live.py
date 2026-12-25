#!/usr/bin/env python3
"""Live run of the `watch` service over Tor (scenarios W1 to W8, W10). Opt-in. Not part of `make verify`.

  ONION_LIVE=1 make live-watch        (needs Docker and `make images`)

Runs the REAL `watch` container of compose.yaml (profile `watch`): the same image as `mcp`, the
seccomp profile docker/seccomp/watch.json, a read-only root, user 65532, all capabilities
dropped, the state key as a Docker secret and the named volume `state`. Own compose project and
subnet (tests/live/net-watch.yaml), so it runs next to a dev stack. Every container and volume it
makes is removed at the end, also after a failure.

Rules this file keeps (AGENTS.md "Tor traffic"):

  - Onions contacted: the Tor Project's own services pinned in tests/live/pinned_hosts.txt (the
    canary, one other service and one more, never any other site), and in W3 one generated address.
    A generated address is valid v3 and belongs to no service: Arti asks the directories for a
    descriptor that does not exist.
  - `policy.toml` allows only pinned hosts and addresses made here (`policy_text` refuses the rest).
  - The engagement is synthetic (example.com owner and approver). The state key is made at run
    time, written with mode 0600 under $TMPDIR, never printed and never committed.
  - Output holds no address and no page text: counts, hashes and fixed codes (`lr.scrub`).

Scenarios:

  W1  `watch --once` in the real container: exit 0, run line, no address or term in any log line,
      outbox 0600 in the state volume, audit trail verifies, `mcp` mounts the volume read-only.
  W2  second and third `--once`: nothing new. Then the loop: gap between runs on one host, and the
      daily budget (a refusal with no dial, and a run once the budget is raised).
  W3  a generated address that does not exist: a typed failure, then `down` after two runs, never
      a read, never an item removed.
  W4  expired engagement, unknown monitor and a source that is not in policy.toml: zero dials.
  W5  SIGTERM to the loop during a fetch and while idle: exit 0, the state still opens.
  W6  `watch purge`: no log, salt or outbox left, a second purge does nothing, a rerun is a first run.
  W7  seccomp: the profile is on and the hardening items pass in the watcher itself, and a
      recording of every watcher command under strace shows no syscall the profile refuses.

  W10 (opt-in, `--only w10`, rows go to tests/live/last-run-watch-index.jsonl) the local index end to
      end, on one Tor Project page: `watch` with `[watch] local_index = true` reads it and saves the
      sealed index (run line `index_added>=1`, `index_error=none`), then a separate `mcp` session
      with a copy of the state key answers `onion_search` from the index (`engines` is
      `["local_index"]`, `coverage.index` is `searched`, no engine asked, `searches_left` unchanged).
      The query word comes from the page text of the same session and is never written down. Known
      false: a random word finds nothing, and `mcp` without the key copy says `state_key_file_missing`.

  W9  (opt-in, `--only w9`, needs config/untrusted-live.toml) the monitor path against one real
      untrusted source that the OPERATOR lists in that gitignored file, with a synthetic engagement
      and a synthetic subject term. Rows hold a keyed host hash and numbers only.

  W8  `onion_monitor_findings` in the real `mcp` container over the state that W1 to W5 made: no
      `history`, `history` 0 (the same answer), `history` 1, 3 and 10, and a monitor filter. The run
      view is the oracle for the history view. The same session reports the sandbox state in
      `onion_status`, so the read also runs under the Landlock sandbox when the kernel has it.

The pure checks are in watch_checks.py, with known-false cases in test_watch_checks.py.
"""
import argparse
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


lr = load("live_run", "tests/live/live_run.py")
wc = load("watch_checks", "tests/live/watch_checks.py")
gp = load("gen_profile", "tests/seccomp/gen-profile.py")
hc = wc.hc
hl = lr.hunt_live

# The label of the subject in the engagement and monitors files. The outbox and the trail show
# the opaque id only, so every log scan holds the label as a term.
SUBJECT_LABEL = "subj-1"
PROJECT = "onion-researcher-wlive"
NET = "tests/live/net-watch.yaml"
# The image of tests/live/run.sh (pinned by digest). The server image has no shell.
ALPINE = "alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"
RECORDER = "onion-researcher-seccomp-recorder:tmp"
ENG1, ENG2 = "eng-live-001", "eng-live-002"
# Its own id: an engagement that ended long ago is past its retention, and the watcher would
# delete the state of that id (DAT-06).
ENG_EXPIRED = "eng-live-expired"
GAP = 60
GENERATED = set()
# Hosts of the operator file of real untrusted sources (config/untrusted-live.toml, gitignored).
# They are never printed or written to a tracked file. Only a keyed host hash is recorded.
OPERATOR = set()
ENG9 = "eng-live-009"
ENG10 = "eng-live-010"
RESULTS_PATH = os.path.join(HERE, "last-run-watch.jsonl")
INDEX_PATH = os.path.join(HERE, "last-run-watch-index.jsonl")
UNTRUSTED_PATH = os.path.join(HERE, "last-run-untrusted-watch.jsonl")
rec, expect = lr.rec, lr.expect


# ------------------------------------------------------------------ config files

def gen_addr():
    a = lr.gen_v3()
    GENERATED.add(a)
    return a


def policy_text(allow, mode="strict"):
    """port 80, only pinned Tor Project services and addresses made in this run. `strict` or
    `discover` (W10 needs it for `onion_search`). Never another mode, and no engine: Ahmia, on by
    default, is turned off."""
    if mode not in ("strict", "discover"):
        raise ValueError("this suite never writes another mode")
    t = f'mode = "{mode}"\n'
    for h in allow:
        if h not in lr.PINNED_ADDRS and h not in GENERATED and h not in OPERATOR:
            raise ValueError("an allowlist host that is neither pinned, generated here nor in the operator file")
        t += f'\n[[allow]]\nhost = "{h}"\nports = [80]\n'
    if mode == "discover":
        t += '\n[search]\ndisabled = ["ahmia"]\n'
    return t


def monitors_text(eng, monitors, budget=100, gap=GAP, local_index=False):
    """monitors: list of (id, interval_minutes, [(address, parser)]). Interval 720 minutes, so in a
    loop only a monitor that never ran is due. `local_index` turns on `[watch] local_index` (W10)."""
    t = f"[watch]\ndaily_request_budget = {budget}\nmin_host_gap_seconds = {gap}\n"
    if local_index:
        t += "local_index = true\n"
    for mid, interval, sources in monitors:
        t += (f'\n[[monitor]]\nid = "{mid}"\nengagement = "{eng}"\nmode = "leak_site_watch"\n'
              f'subject = "{SUBJECT_LABEL}"\ninterval_minutes = {interval}\njitter_percent = 10\n')
        for addr, parser in sources:
            t += f'\n[[monitor.source]]\naddress = "{addr}"\nparser = "{parser}"\n'
    return t


class Stack:
    def __init__(self, tmp):
        self.tmp = tmp
        self.key = os.path.join(tmp, "state.key")
        self.org = "Quenby Org " + secrets.token_hex(3)
        fd = os.open(self.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
        self.sessions = []  # (tag, stderr text)

    def config(self, tag, eng, allow, monitors, kind="active", policy=None, **kw):
        d = os.path.join(self.tmp, f"cfg-{tag}")
        os.makedirs(d, exist_ok=True)
        lr.copy_snapshot(d)
        files = {"policy.toml": policy or policy_text(allow),
                 "engagement.toml": hl.engagement(["leak_site_watch"], [{"id": SUBJECT_LABEL, "kind": "brand",
                                                                         "names": [self.org]}],
                                                  kind=kind, eng_id=eng),
                 "monitors.toml": monitors_text(eng, monitors, **kw)}
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        return d

    def env(self, cfg):
        e = dict(os.environ)
        e["ONION_CONFIG_HOST_DIR"] = cfg
        e["ONION_STATE_KEY_HOST_FILE"] = self.key
        return e

    def dc(self, *args):
        return ["docker", "compose", "-p", PROJECT, "-f", "compose.yaml", "-f", NET, "--progress", "quiet", *args]

    def sh(self, cmd, cfg=None, timeout=120, **kw):
        return subprocess.run(cmd, cwd=REPO, env=self.env(cfg or self.tmp), capture_output=True, text=True,
                              timeout=timeout, **kw)

    def run_watch(self, tag, cfg, *args, timeout=420):
        """One `watch ...` in a fresh container of the real service. (code, stdout, stderr, seconds)."""
        t = time.monotonic()
        p = self.sh(self.dc("run", "--rm", "-T", "--no-deps", "watch", "watch", *args), cfg, timeout)
        self.sessions.append((tag, p.stderr))
        return p.returncode, p.stdout, p.stderr, round(time.monotonic() - t, 1)

    def run_read(self, tag, cfg, monitor, tries=3):
        """`--once` until the source was read. A Tor timeout is a network event, not a product fault: the
        run is stored, and nothing else changes in the state, so the next try is the first read.
        Returns (code, out, err, secs, attempts). Every attempt is kept in `self.sessions`."""
        for i in range(1, tries + 1):
            code, out, err, secs = self.run_watch(f"{tag}-try{i}" if i > 1 else tag, cfg, "--once", monitor)
            runs = wc.parse_runs(err, monitor)
            # Exit 4: Tor was not ready in time. Nothing was requested and nothing was written.
            if code != wc.EXIT_NOT_READY and (code != 0 or (runs and runs[0]["answered"] == runs[0]["sources"])):
                return code, out, err, secs, i
        return code, out, err, secs, tries

    # ---- the state volume, read-only, as root and as another user
    def vol(self, script, user=None):
        cmd = ["docker", "run", "--rm", *(["--user", user] if user else []),
               "-v", f"{PROJECT}_state:/state:ro", ALPINE, "sh", "-c", script]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def stat_rows(self):
        _, out = self.vol('find /state -exec stat -c "%a %u:%g %s %n" {} \\;')
        return wc.parse_stat(out)

    def folder(self, known=()):
        """The engagement folder that is not in `known` (there must be exactly one new)."""
        new = [f for f in wc.folders_of(self.stat_rows()) if f not in known]
        return new[0] if len(new) == 1 else None

    def cat(self, path):
        return self.vol(f"cat {path}")[1]

    # ---- the loop container
    def loop_id(self):
        out = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}",
                              "--filter", "label=com.docker.compose.service=watch"],
                             capture_output=True, text=True).stdout.split()
        return out[0] if out else None

    def loop_up(self, cfg):
        p = self.sh(self.dc("--profile", "watch", "up", "-d", "--no-deps", "watch"), cfg)
        return p.returncode == 0, self.loop_id()

    def logs(self, cid):
        p = subprocess.run(["docker", "logs", "-t", cid], capture_output=True, text=True)
        return p.stdout + p.stderr

    def wait_log(self, cid, pattern, timeout=300, count=1):
        end = time.time() + timeout
        while time.time() < end:
            text = self.logs(cid)
            if len(re.findall(pattern, text, re.M)) >= count:
                return text
            if subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cid], capture_output=True,
                              text=True).stdout.strip() != "true":
                return self.logs(cid)
            time.sleep(2)
        return self.logs(cid)

    def loop_stop(self, cid, limit=30):
        t = time.monotonic()
        subprocess.run(["docker", "stop", "-t", str(limit), cid], capture_output=True, timeout=limit + 30)
        secs = round(time.monotonic() - t, 1)
        code = int(subprocess.run(["docker", "inspect", "-f", "{{.State.ExitCode}}", cid], capture_output=True,
                                  text=True).stdout.strip() or -1)
        text = self.logs(cid)
        restarts = subprocess.run(["docker", "inspect", "-f", "{{.RestartCount}}", cid], capture_output=True,
                                  text=True).stdout.strip()
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        return code, secs, text, restarts

    def cleanup(self):
        subprocess.run(["docker", "rm", "-f", "wlive-strace-loop", "wlive-bin"], capture_output=True)
        subprocess.run(self.dc("--profile", "watch", "down", "-v", "--remove-orphans"), cwd=REPO,
                       env=self.env(self.tmp), capture_output=True)
        out = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}"],
                             capture_output=True, text=True).stdout.split()
        if out:
            subprocess.run(["docker", "rm", "-f", *out], capture_output=True)


def audit_of(text):
    return hc.audit_lines(text)


def strip_ts(text):
    """`docker logs -t` lines without the timestamp, so the same scanners apply."""
    return "\n".join(re.sub(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ", "", l) for l in text.splitlines())


def audit_verify(S, text, tag):
    """The binary's own check of the audit chain of a watch container, with and without its head."""
    lines = [l for l in text.splitlines() if l.startswith('{"seq":')]
    blob = "\n".join(lines) + "\n"
    cfg = S.tmp
    v = S.sh(S.dc("run", "--rm", "-T", "--no-deps", "mcp", "audit-verify", "-"), cfg, input=blob)
    head = re.search(r"head ([0-9a-f]{64})", v.stdout + v.stderr)
    ok_head = bad_head = None
    if head:
        ok_head = S.sh(S.dc("run", "--rm", "-T", "--no-deps", "mcp", "audit-verify", "--head", head.group(1), "-"),
                       cfg, input=blob).returncode
        bad_head = S.sh(S.dc("run", "--rm", "-T", "--no-deps", "mcp", "audit-verify", "--head", "0" * 64, "-"),
                        cfg, input=blob).returncode
    return v.returncode, ok_head, bad_head, len(lines), (v.stdout + v.stderr).strip()[:160]


# ------------------------------------------------------------------ W1

def w1(S, c):
    n = "w1_once"
    code, out, err, secs, attempts = S.run_read("w1", c["main"], "mon-a")
    runs = wc.parse_runs(err, "mon-a")
    run = runs[0] if len(runs) == 1 else None
    audit = audit_of(err)
    expect(n, "exit_zero_and_stdout_empty", not wc.exit_problems(code, wc.EXIT_OK) and out == "",
           exit=code, stdout_bytes=len(out), wall_s=secs, attempts=attempts, problems=wc.exit_problems(code, wc.EXIT_OK),
           stderr_first_line=(err.splitlines() or [""])[0][:200] if code else None)
    probs = wc.run_problems(run, sources=1, answered=1, down=0)
    expect(n, "run_line_counts", not probs and run["new"] > 0 and run["changed"] == 0 and run["removed"] == 0
           and wc.is_complete(run), run_lines=len(runs), run=run, problems=probs)
    fl = wc.fetch_lines(audit)
    expect(n, "one_dialed_source_and_it_was_read", len(wc.dialed_lines(audit)) == 1
           and [l.get("status") for l in wc.dialed_lines(audit)] == ["fetched"],
           source_lines=len(fl), statuses=sorted({str(l.get("status")) for l in fl}))
    ok, facts = wc.log_scan("watch_once_stderr", err, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_any_log_line", ok, **facts)
    ap = wc.audit_problems(audit)
    expect(n, "hardening_items_pass_inside_the_container", not ap, problems=ap, audit_lines=len(audit))
    v, okh, badh, n_audit, vmsg = audit_verify(S, err, "w1")
    expect(n, "audit_trail_verifies_with_the_binary", v == 0 and okh == 0 and badh == 1 and n_audit > 3,
           verify_exit=v, head_ok_exit=okh, wrong_head_exit=badh, audit_lines=n_audit, verify_says=vmsg)

    rows = S.stat_rows()
    c["eng1_dir"] = S.folder()
    sp = wc.state_problems(rows)
    sizes = {os.path.basename(p): s for _m, _o, s, p in rows if c["eng1_dir"] and p.startswith(f"/state/{c['eng1_dir']}/")}
    expect(n, "state_volume_modes_owner_and_files", not sp and c["eng1_dir"] is not None, problems=sp,
           folders=len(wc.folders_of(rows)), sizes=sizes)
    ob = S.cat(f"/state/{c['eng1_dir']}/outbox.jsonl") if c["eng1_dir"] else ""
    obp, events = wc.outbox_problems(ob, {"item_new"})
    expect(n, "outbox_lines_are_sanitized_item_new", not obp and events.get("item_new") == run["new"],
           problems=obp, events=events, run_new=run["new"], outbox_bytes=len(ob.encode()))
    c["first_new"] = run["new"]
    c["first_sizes"] = sizes
    c["outbox_lines"] = events.get("item_new", 0)

    # The mcp service mounts the same volume read-only (the real container, created not started).
    S.sh(S.dc("create", "mcp"), c["main"])
    out_id = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}",
                             "--filter", "label=com.docker.compose.service=mcp"], capture_output=True,
                            text=True).stdout.split()
    mounts = []
    if out_id:
        mounts = json.loads(subprocess.run(["docker", "inspect", "-f", "{{json .Mounts}}", out_id[0]],
                                           capture_output=True, text=True).stdout or "[]")
        subprocess.run(["docker", "rm", "-f", out_id[0]], capture_output=True)
    wm = [m for m in mounts if m.get("Destination") == "/state"]
    _, other = S.vol("ls /state", user="1000:1000")
    _, wr = S.vol("touch /state/x")
    expect(n, "state_volume_is_read_only_for_mcp_and_closed_to_others",
           wc.mount_read_only(mounts) and wc.listing_denied(other) and wc.read_only_refused(wr),
           mcp_state_mount_read_only=wc.mount_read_only(mounts), mcp_state_mount_present=bool(wm),
           other_user_denied=wc.listing_denied(other), write_on_ro_mount_refused=wc.read_only_refused(wr))


# ------------------------------------------------------------------ W2

def w2_once(S, c):
    n = "w2_repeat"
    base = c["first_sizes"]
    results = []
    for i in (2, 3):
        code, out, err, secs = S.run_watch(f"w2-{i}", c["main"], "--once", "mon-a")
        runs = wc.parse_runs(err, "mon-a")
        run = runs[0] if len(runs) == 1 else None
        rows = S.stat_rows()
        sizes = {os.path.basename(p): s for _m, _o, s, p in rows if p.startswith(f"/state/{c['eng1_dir']}/")}
        ob = S.cat(f"/state/{c['eng1_dir']}/outbox.jsonl")
        obp, events = wc.outbox_problems(ob)
        added = sum(events.values()) - c["outbox_lines"]
        changes = (run or {}).get("new", 0) + (run or {}).get("changed", 0) + (run or {}).get("removed", 0)
        growth = sizes.get("log", 0) - results[-1]["sizes"]["log"] if results else sizes.get("log", 0) - base.get("log", 0)
        ok_log, facts = wc.log_scan(f"watch_once_{i}", err, [S.org, SUBJECT_LABEL])
        probs = wc.run_problems(run, sources=1, answered=1, down=0)
        # `unchanged` is the expected result. A changed page is accepted only when every change is in
        # the outbox, and nothing else is.
        consistent = not probs and not obp and added == changes and wc.is_complete(run)
        expect(n, f"run_{i}_reports_only_real_changes", wc.exit_problems(code, 0) == [] and consistent and ok_log,
               exit=code, run=run, outbox_lines_added=added, problems=probs + obp, wall_s=secs,
               page_unchanged=changes == 0, log_growth_bytes=growth, first_run_log_bytes=base.get("log"),
               source_lines=[[l.get("status"), l.get("reason")] for l in wc.fetch_lines(audit_of(err))])
        results.append({"sizes": sizes, "growth": growth, "ok": consistent})
        c["outbox_lines"] = sum(events.values())
    expect(n, "third_immediate_once_is_not_held_back", len(results) == 2 and all(r["ok"] for r in results),
           behavior="`--once` skips the schedule: no wait and no refusal for the gap, the run gap or the daily "
                    "budget. The run is stored, so the loop counts it (see w2_loop).",
           runs_done=len(results) + 1)
    expect(n, "unchanged_run_is_cheap_in_the_log", results[0]["growth"] < c["first_sizes"].get("log", 1) / 5,
           second_run_growth_bytes=results[0]["growth"], first_run_log_bytes=c["first_sizes"].get("log"))


def w2_loop(S, c):
    """The loop, on a second engagement: the gap on one host, then the daily budget."""
    n = "w2_loop"
    ok, cid = S.loop_up(c["g1"])
    t_up = time.time()
    expect(n, "loop_container_started", ok and cid, started=bool(ok and cid))
    if not (ok and cid):
        return
    text = S.wait_log(cid, r"watch: run monitor=", timeout=480, count=3)
    plain = strip_ts(text)
    runs = wc.parse_runs(plain)
    by = {r["monitor"]: r for r in runs}
    waited = time.time() - t_up
    audit = audit_of(plain)
    reads = [l for l in wc.dialed_lines(audit) if l.get("status") == "fetched"]
    expect(n, "all_three_monitors_ran_once", sorted(by) == ["mon-g1", "mon-g2", "mon-g3"]
           and all(not wc.run_problems(r, sources=1, answered=1, down=0) for r in runs) and len(runs) == 3,
           runs=len(runs), monitors=sorted(by), wall_s=round(waited), fetched_reads=len(reads),
           source_lines=sorted([str(l.get("status")), str(l.get("reason"))] for l in wc.fetch_lines(audit)))
    # g1 and g2 list one host, g3 has its own. All three are due at the start. The gap puts g2 at least
    # GAP seconds after g1 started, and g1 cannot start before the canary passed, so the second read
    # on that host ends at least GAP seconds after the canary. Without the gap g2 would run before g3
    # (monitor ids sort g1, g2, g3), so the order of the run lines shows it too.
    hosts = {}
    for l in reads:
        hosts.setdefault(l.get("host"), []).append(l["t"])
    same = sorted([ts for ts in hosts.values() if len(ts) == 2])
    canary_t = next((l["t"] for l in audit if l.get("reason") == "canary_pass"), None)
    gp_ = (wc.gap_problems(canary_t, same[0][1], GAP) if same and canary_t else ["no_two_reads_on_one_host"])
    order = [r["monitor"] for r in runs]
    expect(n, "second_run_on_one_host_waited_for_the_gap", not gp_ and len(hosts) == 2 and order == ["mon-g1", "mon-g3", "mon-g2"],
           problems=gp_, hosts=len(hosts), run_order=order,
           seconds_canary_to_second_read=round((same[0][1] - canary_t) / 1000) if same and canary_t else None,
           min_host_gap_seconds=GAP,
           note="the monitor on another host ran in the first tick, the second monitor on the busy host after the gap")
    ok_log, facts = wc.log_scan("watch_loop_gap", strip_ts(text), [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_the_loop_log", ok_log, **facts)

    # W5, idle: the three monitors ran, nothing is due, so a stop finds the loop asleep.
    code, secs, final, restarts = S.loop_stop(cid, 30)
    sp = wc.stop_problems(code, secs, 30)
    S.sessions.append(("loop-gap", strip_ts(final)))
    expect("w5_sigterm", "idle_loop_stops_with_exit_zero", not sp and "stopped by a signal" in final
           and "during a run" not in final, exit=code, seconds=secs, problems=sp, restarts=restarts,
           said_stopped_by_signal="stopped by a signal" in final)
    c["eng2_dir"] = S.folder(known=[c["eng1_dir"]])

    # The daily budget: 3 requests were made today, the budget is 3, a fourth monitor is due.
    ok, cid = S.loop_up(c["g2"])
    text = S.wait_log(cid, r"refused monitor=mon-g4 reason=over_budget", timeout=120) if ok and cid else ""
    time.sleep(12)  # a refused monitor must not run later in the same tick or the next
    text = S.logs(cid) if cid else ""
    plain = strip_ts(text)
    refused = wc.parse_refusals(plain, "mon-g4")
    audit = audit_of(plain)
    zd_ok, zd = wc.zero_dial(audit)
    expect(n, "over_budget_monitor_is_refused_with_zero_dials", [r["reason"] for r in refused] == ["over_budget"]
           and not wc.parse_runs(plain) and zd_ok, refusals=refused, runs=len(wc.parse_runs(plain)), **zd)
    code, secs, final, restarts = S.loop_stop(cid, 30) if cid else (None, 0, "", "")
    S.sessions.append(("loop-budget", strip_ts(final)))
    expect(n, "loop_keeps_running_while_refused_then_stops_clean", code == 0, exit=code, seconds=secs)

    # Positive control: the same monitor runs when the budget allows it. The refusal was the budget.
    ok, cid = S.loop_up(c["g3"])
    text = S.wait_log(cid, r"watch: run monitor=mon-g4", timeout=240) if ok and cid else ""
    runs = wc.parse_runs(strip_ts(text), "mon-g4")
    code, secs, final, restarts = S.loop_stop(cid, 30) if cid else (None, 0, "", "")
    S.sessions.append(("loop-budget-raised", strip_ts(final)))
    expect(n, "same_monitor_runs_when_the_budget_is_raised", len(runs) == 1
           and not wc.run_problems(runs[0], sources=1, answered=1, down=0) and code == 0,
           run=runs[0] if runs else None, exit=code)


# ------------------------------------------------------------------ W8

def w8(S, c):
    """`onion_monitor_findings` in the real `mcp` container, over the state that the real watcher made
    in W1 to W5: with no `history`, with `history` 0, with `history` N, and with a monitor filter. The
    run view is the oracle for the history view. It also reads the sandbox state of that container."""
    n = "w8_findings"
    cfg = os.path.join(S.tmp, "cfg-w8")
    os.makedirs(cfg, exist_ok=True)
    for name in ("policy.toml", "engagement.toml", "monitors.toml"):
        shutil.copyfile(os.path.join(c["main"], name), os.path.join(cfg, name))
    lr.copy_snapshot(cfg)
    # `mcp` reads a copy of the state key in the config folder (the design in docs/reference/monitors.md).
    # 0644: the server runs as UID 65532 and refuses a key that others can write.
    shutil.copyfile(S.key, os.path.join(cfg, "state.key"))
    os.chmod(os.path.join(cfg, "state.key"), 0o644)
    before = S.stat_rows()
    stderr_path = os.path.join(S.tmp, "stderr-w8.log")
    sess = lr.Live(S.dc("run", "--rm", "-T", "--no-deps", "mcp"), S.env(cfg), stderr_path, {}, None)
    results, status = {}, None
    try:
        sess.handshake()
        status = sess.call("onion_status")
        base = {"engagement_id": ENG1, "max_runs": 50, "max_events": 500}
        calls = {"default": {}, "zero": {"history": 0}, "h3": {"history": 3}, "h10": {"history": 10},
                 "h1": {"history": 1}, "mon_a": {"history": 3, "monitor_id": "mon-a"}}
        for k, extra in calls.items():
            results[k] = sess.call("onion_monitor_findings", {**base, **extra})
    finally:
        sess.close()
    with open(stderr_path) as f:
        err = f.read()
    S.sessions.append(("w8", err))
    sb = hc.sandbox_problems(status or {})
    ll = (status or {}).get("sandbox", {}).get("landlock", {})
    expect(n, "onion_status_reports_the_sandbox_honestly", not sb, problems=sb, sandbox_state=ll.get("state"),
           kernel_abi=ll.get("kernel_abi"), required=ll.get("required"),
           note="not enforced is a fact about the kernel of this Docker VM, not a failure. The check fails only a "
                "state that claims more than its own numbers allow")
    d = results.get("default", {})
    expect(n, "the_default_call_reads_the_real_state", d.get("status") == "ok" and d.get("runs_in_log", 0) >= 3,
           status=d.get("status"), runs_in_log=d.get("runs_in_log"), runs_matching=d.get("runs_matching"),
           returned=d.get("returned"), more=d.get("more"), unattributed=d.get("unattributed_updates"))
    hp = wc.history_problems(d, results.get("zero", {}), results.get("h3", {}), 3, c.get("first_new"))
    expect(n, "history_0_is_the_default_and_history_3_matches_the_run_view", not hp, problems=hp,
           first_new_of_the_watcher_line=c.get("first_new"))
    hp10 = wc.history_problems(d, results.get("zero", {}), results.get("h10", {}), 10, c.get("first_new"))
    expect(n, "history_10_matches_the_run_view", not hp10, problems=hp10,
           result_bytes=len(json.dumps(results.get("h10", {}))))
    hp1 = wc.history_problems(d, results.get("zero", {}), results.get("h1", {}), 1, c.get("first_new"))
    expect(n, "history_1_keeps_only_the_newest_entry", not hp1, problems=hp1)
    mp = wc.monitor_filter_problems(results.get("h3", {}), results.get("mon_a", {}), "mon-a")
    expect(n, "a_monitor_id_narrows_the_history", not mp, problems=mp)
    src = results.get("h3", {}).get("source_history", {}).get("sources", [])
    seen = [s for s in src if s.get("monitor_id") == "mon-a"]
    expect(n, "the_read_source_has_first_and_last_seen", len(seen) == 1 and seen[0]["first_seen"] is not None
           and seen[0]["last_seen"] is not None and seen[0]["runs_read"] >= 1
           and seen[0]["first_seen"]["run"] <= seen[0]["last_seen"]["run"],
           sources=len(src), runs_listed=seen[0]["runs_listed"] if seen else None,
           runs_read=seen[0]["runs_read"] if seen else None)
    never = [s for s in src if s.get("monitor_id") == "mon-x"]
    if never:
        expect(n, "the_dead_source_was_listed_and_never_seen", all(s["runs_read"] == 0 and s["first_seen"] is None
               and s["last_seen"] is None and s["runs_listed"] >= 1 for s in never),
               sources=len(never), runs_listed=[s["runs_listed"] for s in never])
    else:
        rec(n, "the_dead_source_was_listed_and_never_seen", "info", note="mon-x has no run in the state of this run")
    blob = json.dumps(results)
    ok, facts = wc.log_scan("w8_results", blob, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_any_result", ok, **facts)
    hashes = [s["source"] for s in src]
    ok, facts = wc.log_scan("w8_stderr", err, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_the_log", ok and not any(h in err for h in hashes), hashes_in_log=sum(h in err for h in hashes), **facts)
    after = S.stat_rows()
    expect(n, "the_read_changed_nothing_in_the_state_volume", sorted(before) == sorted(after),
           files_before=len(before), files_after=len(after))
    audit = audit_of(err)
    calls_logged = [l for l in audit if l.get("tool") == "onion_monitor_findings"]
    expect(n, "every_call_wrote_an_audit_line", len(calls_logged) >= len(results), audit_lines=len(calls_logged),
           calls=len(results))


# ------------------------------------------------------------------ W3

def w3(S, c):
    n = "w3_unreachable"
    # Two runs: one failure is not "down" yet (DOWN_AFTER in core::monitor is 2).
    code1, out1, err1, s1 = S.run_watch("w3-1", c["main"], "--once", "mon-x", timeout=600)
    code2, out2, err2, s2 = S.run_watch("w3-2", c["main"], "--once", "mon-x", timeout=600)
    r1 = (wc.parse_runs(err1, "mon-x") or [None])[0]
    r2 = (wc.parse_runs(err2, "mon-x") or [None])[0]
    t1, st1 = wc.typed_failure(audit_of(err1))
    expect(n, "first_run_exit_zero_source_failed_and_typed", not wc.exit_problems(code1, wc.EXIT_OK)
           and not wc.run_problems(r1, sources=1, answered=0, down=0) and t1 and r1 and not wc.is_complete(r1)
           and r1["new"] == 0 and r1["removed"] == 0,
           exit=code1, run=r1, complete=bool(r1 and wc.is_complete(r1)), audit_statuses=st1, wall_s=s1)
    t2, st2 = wc.typed_failure(audit_of(err2))
    expect(n, "second_run_reports_the_source_down", not wc.exit_problems(code2, wc.EXIT_OK)
           and not wc.run_problems(r2, sources=1, answered=0, down=1) and t2 and r2 and not wc.is_complete(r2),
           exit=code2, run=r2, complete=bool(r2 and wc.is_complete(r2)), audit_statuses=st2, wall_s=s2)
    ob = S.cat(f"/state/{c['eng1_dir']}/outbox.jsonl")
    obp, events = wc.outbox_problems(ob)
    mine = [json.loads(l) for l in ob.splitlines() if l.strip() and json.loads(l).get("monitor") == "mon-x"]
    kinds = sorted(m["event"] for m in mine)
    expect(n, "outbox_has_one_source_down_and_nothing_else_for_it", kinds == ["source_down"] and not obp
           and "item_removed" not in events, events_for_monitor=kinds, problems=obp)
    expect(n, "output_never_says_nothing_found", all("nothing_found" not in t for t in (err1, err2, ob)),
           note="the CLI prints no coverage verdict. `complete` shows as answered below sources, and the "
                "typed reason is the audit status")
    ok1, f1 = wc.log_scan("w3_stderr", err1 + err2, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_any_log_line", ok1, **f1)
    c["outbox_lines"] = len([l for l in ob.splitlines() if l.strip()])


# ------------------------------------------------------------------ W4

def w4(S, c):
    n = "w4_scope"
    before = S.stat_rows()
    code, out, err, secs = S.run_watch("w4-expired", c["expired"], "--once", "mon-a")
    ref = wc.parse_refusals(err, "mon-a")
    after = S.stat_rows()
    zd_ok, zd = wc.zero_dial(audit_of(err))
    expect(n, "expired_engagement_is_refused_with_exit_3_and_zero_dials", not wc.exit_problems(code, wc.EXIT_REFUSED)
           and len(ref) == 1 and not wc.parse_runs(err) and zd_ok and zd["audit_source_lines"] == 0,
           exit=code, refusal=ref, wall_s=secs, **zd)
    expect(n, "expired_engagement_wrote_nothing", before == after, files_before=len(before), files_after=len(after),
           same_sizes_and_modes=before == after)
    code, out, err, _ = S.run_watch("w4-unknown", c["main"], "--once", "mon-nope")
    ref = wc.parse_refusals(err, "mon-nope")
    zd_ok, zd = wc.zero_dial(audit_of(err))
    expect(n, "unknown_monitor_is_refused_with_exit_3", not wc.exit_problems(code, wc.EXIT_REFUSED) and len(ref) == 1
           and ref[0]["reason"] == "unknown_monitor" and zd_ok, exit=code, refusal=ref, **zd)
    code, out, err, _ = S.run_watch("w4-usage", c["main"], "--once")
    expect(n, "missing_argument_is_a_usage_error_exit_2", not wc.exit_problems(code, wc.EXIT_USAGE), exit=code)
    # A source that is not in policy.toml: the run happens, the source fails before any dial.
    code, out, err, secs = S.run_watch("w4-policy", c["main"], "--once", "mon-p")
    run = (wc.parse_runs(err, "mon-p") or [None])[0]
    audit = audit_of(err)
    zd_ok, zd = wc.zero_dial(audit)
    expect(n, "source_outside_policy_fails_before_any_dial", not wc.exit_problems(code, wc.EXIT_OK)
           and not wc.run_problems(run, sources=1, answered=0, down=0) and zd_ok
           and zd["statuses"] == ["refused_policy"] and run is not None and not wc.is_complete(run),
           exit=code, run=run, wall_s=secs, **zd)
    code, out, err2, _ = S.run_watch("w4-policy-2", c["main"], "--once", "mon-p")
    run2 = (wc.parse_runs(err2, "mon-p") or [None])[0]
    expect(n, "a_refused_source_never_becomes_down", not wc.run_problems(run2, sources=1, answered=0, down=0),
           run=run2, note="a policy refusal says nothing about the site (core::monitor counts_toward_down)")
    ok, f = wc.log_scan("w4_stderr", err + err2, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_any_log_line", ok, **f)


# ------------------------------------------------------------------ W5, in flight

def w5_in_flight(S, c):
    n = "w5_sigterm"
    ok, cid = S.loop_up(c["loop"])
    # The loop prints "loop started" before Tor is ready and then sleeps. After the canary passes the
    # first tick fetches the monitor that never ran (a few seconds): stop the container then.
    text = S.wait_log(cid, r'"reason":"canary_pass"', timeout=120) if ok and cid else ""
    if not (ok and cid and '"reason":"canary_pass"' in text):
        expect(n, "loop_ready", False, started=False)
        return
    time.sleep(1.5)
    code, secs, final, restarts = S.loop_stop(cid, 30)
    plain = strip_ts(final)
    S.sessions.append(("loop-inflight", plain))
    sp = wc.stop_problems(code, secs, 30)
    expect(n, "stop_during_a_fetch_exits_zero_in_time", not sp and "stopped by a signal during a run" in plain
           and not wc.parse_runs(plain), exit=code, seconds=secs, problems=sp, restarts=restarts,
           said_during_a_run="stopped by a signal during a run" in plain, run_lines=len(wc.parse_runs(plain)))
    rows = S.stat_rows()
    last = S.vol(f"tail -c1 /state/{c['eng1_dir']}/log | od -An -c")[1].strip()
    expect(n, "state_log_has_no_torn_tail", last == "\\n", last_byte=last,
           note="a torn tail would make the next append fail with state_torn_tail")
    # The state still opens: the next run of the monitor appends to the same log.
    code, out, err, secs, attempts = S.run_read("w5-after", c["loop"], "mon-s")
    run = (wc.parse_runs(err, "mon-s") or [None])[0]
    expect(n, "state_opens_and_the_monitor_runs_after_the_stop", not wc.exit_problems(code, wc.EXIT_OK)
           and not wc.run_problems(run, sources=1, answered=1, down=0) and run["new"] > 0,
           exit=code, run=run, wall_s=secs, attempts=attempts)
    ok, f = wc.log_scan("w5_stderr", plain + err, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_any_log_line", ok, **f)


# ------------------------------------------------------------------ W6

def w6(S, c):
    n = "w6_purge"
    rows = S.stat_rows()
    folders = wc.folders_of(rows)
    expect(n, "engagement_folder_holds_log_salt_and_outbox_before", {"log", "salt", "outbox.jsonl"} <= set(folders.get(c["eng1_dir"], [])),
           folders=len(folders), files=folders.get(c["eng1_dir"]))
    code, out, err, secs = S.run_watch("w6-purge", c["main"], "purge", ENG1)
    after = wc.folders_of(S.stat_rows())
    expect(n, "purge_exits_zero_and_removes_the_folder_and_only_it", code == 0 and c["eng1_dir"] not in after
           and set(after) == set(folders) - {c["eng1_dir"]} and "purged the state of engagement" in err,
           exit=code, folders_before=len(folders), folders_after=len(after), wall_s=secs)
    ok, f = wc.log_scan("w6_stderr", err, [S.org, SUBJECT_LABEL])
    expect(n, "no_address_url_or_term_in_the_purge_log", ok, **f)
    code, out, err, _ = S.run_watch("w6-purge-2", c["main"], "purge", ENG1)
    expect(n, "second_purge_does_nothing_and_exits_zero", code == 0 and "nothing to purge" in err, exit=code)
    code, out, err, secs, attempts = S.run_read("w6-rerun", c["main"], "mon-a")
    run = (wc.parse_runs(err, "mon-a") or [None])[0]
    new_dir = S.folder(known=set(after))
    ob = S.cat(f"/state/{new_dir}/outbox.jsonl") if new_dir else ""
    obp, events = wc.outbox_problems(ob, {"item_new"})
    expect(n, "rerun_starts_from_empty_every_item_is_new_again", code == 0 and run is not None
           and run["new"] == c["first_new"] and run["changed"] == 0 and run["removed"] == 0 and not obp
           and events.get("item_new") == c["first_new"], exit=code, run=run, first_run_new=c["first_new"], attempts=attempts,
           outbox_events=events, new_folder=bool(new_dir))


# ------------------------------------------------------------------ W9

def w9_untrusted(S, c):
    """The monitor path against ONE real untrusted source of the operator, with a synthetic
    engagement and a synthetic subject term. Rows hold numbers, fixed codes and a keyed host hash
    only (o10_checks.row_problems refuses anything else)."""
    n = "untrusted_watch"
    ur, ue = lr.o10.urow, lr.o10.uexpect
    code, out, err, secs, attempts = S.run_read("w9", c["u"], "mon-u")
    runs = wc.parse_runs(err, "mon-u")
    run = runs[0] if len(runs) == 1 else None
    audit = audit_of(err)
    hashes = sorted({l["host"] for l in wc.fetch_lines(audit) if isinstance(l.get("host"), str)
                    and lr.o10.oc.HASH16_RE.match(l["host"])})
    facts = {"host_hash": hashes[0] if hashes else None}
    ur(lr, n, "run_result", "info", **facts, exit=code, wall_s=secs, attempts=attempts,
       sources=run and run["sources"], answered=run and run["answered"], down=run and run["down"],
       new=run and run["new"], changed=run and run["changed"], removed=run and run["removed"])
    ue(lr, n, "exit_is_typed_and_stdout_is_empty", code in (0, 1, 3, 4) and out == "", **facts, exit=code,
       stdout_bytes=len(out))
    ue(lr, n, "one_run_line_and_one_dial_at_most", run is not None and not wc.run_problems(run, sources=1)
       and len(wc.dialed_lines(audit)) <= attempts, **facts, run_lines=len(runs),
       dialed=len(wc.dialed_lines(audit)))
    ok, f = wc.log_scan("w9_stderr", err, [S.org, SUBJECT_LABEL])
    needle_hits = sum(1 for h in OPERATOR if h in err or h[:-6] in err)
    ue(lr, n, "no_address_url_or_term_in_any_log_line", ok and needle_hits == 0, **facts, hits=len(f.get("hits", [])),
       operator_host_hits=needle_hits)
    ap = wc.audit_problems(audit)
    ue(lr, n, "hardening_items_pass_inside_the_container", not ap, **facts, problems=lr.o10.oc.known_codes(ap), audit_lines=len(audit))
    v, okh, badh, n_audit, _msg = audit_verify(S, err, "w9")
    ue(lr, n, "audit_chain_is_intact_with_the_binary", v == 0 and okh == 0 and badh == 1 and n_audit > 3, **facts,
       verify_exit=v, head_ok_exit=okh, wrong_head_exit=badh, audit_lines=n_audit)
    if run is not None and run["answered"] == 1:
        folder = S.folder()
        ob = S.cat(f"/state/{folder}/outbox.jsonl") if folder else ""
        obp, events = wc.outbox_problems(ob, {"item_new"})
        ue(lr, n, "alert_path_outbox_is_sanitized_and_matches_the_run", not obp and events.get("item_new", 0) == run["new"]
           and S.org.lower() not in ob.lower(), **facts, problems=lr.o10.oc.known_codes(obp), item_new=events.get("item_new", 0),
           run_new=run["new"], outbox_bytes=len(ob.encode()))
    else:
        ur(lr, n, "alert_path_outbox_is_sanitized_and_matches_the_run", "blocked", **facts,
           why="source_not_read_in_this_window")
    code2, _o, err2, _s = S.run_watch("w9-purge", c["u"], "purge", ENG9)
    ue(lr, n, "purge_removes_the_state_of_the_engagement", code2 == 0, **facts, exit=code2)


# ------------------------------------------------------------------ W10

def search_session(S, cfg, tag, work, wait=False):
    """One `mcp` container over the state of the watcher. `work(sess)` makes the calls and returns
    facts. Returns (facts, stderr text). The stderr is kept in `S.sessions` for the log scans."""
    path = os.path.join(S.tmp, f"stderr-{tag}.log")
    sess = lr.Live(S.dc("run", "--rm", "-T", "--no-deps", "mcp"), S.env(cfg), path, {}, None)
    try:
        sess.handshake()
        if wait:
            sess.wait_ready()
        facts = work(sess)
    finally:
        sess.close()
    with open(path) as f:
        err = f.read()
    S.sessions.append((tag, err))
    return facts, err


def w10_index(S, c):
    """The local index end to end, on the real images over Tor. One Tor Project page: `watch` reads it
    and saves it to the sealed index, and `onion_search` in a separate `mcp` session finds the host from
    the index. No engine is configured, so a result can only come from the index. The query word is
    taken from the page text of the same session (one `onion_fetch`), kept in memory, and never written
    to the result file or a log."""
    n = "w10_local_index"
    www = c["www"]
    known = set(wc.folders_of(S.stat_rows()))
    code, out, err, secs, attempts = S.run_read("w10", c["idx"], "mon-i")
    runs = wc.parse_runs(err, "mon-i")
    run = runs[0] if len(runs) == 1 else None
    probs = wc.run_problems(run, sources=1, answered=1, down=0) + wc.index_run_problems(run)
    expect(n, "watch_read_the_page_and_added_it_to_the_index", code == 0 and not probs, exit=code, wall_s=secs,
           attempts=attempts, run=run, problems=probs)
    folder = S.folder(known)
    rows = [r for r in S.stat_rows() if folder and (r[3] == "/state" or r[3].startswith(f"/state/{folder}"))]
    sp = wc.state_problems(rows, ("log", "salt", "outbox.jsonl", "index"))
    size = next((sz for _m, _o, sz, p in rows if p.endswith("/index")), 0)
    expect(n, "sealed_index_file_is_in_the_state_volume_with_mode_0600", folder is not None and not sp and size > 0,
           problems=sp, index_bytes=size)
    ok, facts = wc.log_scan("w10_watch_stderr", err, [S.org, SUBJECT_LABEL])
    expect(n, "watch_log_holds_no_address_or_term", ok, **facts)

    secret = {}

    def with_key(sess):
        st = sess.call("onion_status")
        if st["tor"]["state"] != "ready":
            st = sess.wait_ready()
        fetched = sess.call("onion_fetch", {"url": f"http://{www}/"})["results"][0]
        word = wc.pick_word(fetched.get("content", ""))
        secret["word"] = word
        res = {"status": st, "fetch_status": fetched.get("status")}
        if word is None:
            return res
        left0 = sess.call("onion_status")["search"]["searches_left"]
        res["left0"] = left0
        t = time.monotonic()
        res["hit"] = sess.call("onion_search", {"query": word})
        res["hit_ms"] = round((time.monotonic() - t) * 1000)
        res["left1"] = sess.call("onion_status")["search"]["searches_left"]
        miss_word = "".join(secrets.choice(string.ascii_lowercase) for _ in range(20))
        secret["miss"] = miss_word
        res["miss"] = sess.call("onion_search", {"query": miss_word})
        return res

    r, err_key = search_session(S, c["idx_mcp"], "w10-mcp", with_key, wait=True)
    word = secret.get("word")
    st = r["status"]
    sp_ = wc.index_status_problems(st["search"])
    expect(n, "search_is_on_with_no_engine", not sp_, problems=sp_, available=st["search"].get("available"),
           engines=len(st["search"].get("engines") or []), searches_left=st["search"].get("searches_left"),
           denylist_level=st["denylist"]["level"], engagement=st["engagement"].get("state"))
    wp = wc.index_word_problems(r["fetch_status"], word)
    expect(n, "page_text_gave_a_word_to_search_for", not wp, problems=wp, fetch_status=r["fetch_status"])
    if wp:
        return
    hit = r["hit"]
    cov = hit.get("coverage", {})
    hp = wc.index_hit_problems(hit, www, r["left0"])
    expect(n, "search_finds_the_host_from_the_index_in_a_separate_session", not hp, problems=hp,
           outcome=hit.get("outcome"), results=len(hit.get("results", [])),
           engines_of_rows=[x.get("engines") for x in hit.get("results", [])], index=cov.get("index"),
           engines_asked=cov.get("engines_asked"), remote_skipped=cov.get("remote_skipped"),
           searches_left_before=r["left0"], searches_left_after=r["left1"],
           searches_left_in_result=(hit.get("budget") or {}).get("searches_left"), wall_ms=r["hit_ms"])
    bp = wc.index_budget_problems(r["left0"], r["left1"], (hit.get("budget") or {}).get("searches_left"))
    expect(n, "status_search_budget_is_unchanged_after_the_search", not bp, problems=bp,
           before=r["left0"], after=r["left1"])
    mp = wc.index_miss_problems(r["miss"])
    expect(n, "known_false_a_word_not_on_the_page_finds_nothing", not mp, problems=mp,
           outcome=r["miss"].get("outcome"), results=len(r["miss"].get("results", [])),
           index=r["miss"].get("coverage", {}).get("index"))

    def no_key(sess):
        return {"res": sess.call("onion_search", {"query": word})}

    r2, err_nokey = search_session(S, c["idx_nokey"], "w10-mcp-nokey", no_key)
    kp = wc.index_no_key_problems(r2["res"])
    expect(n, "known_false_mcp_without_the_key_copy_gives_a_code_and_no_index_row", not kp, problems=kp,
           outcome=r2["res"].get("outcome"), results=len(r2["res"].get("results", [])),
           index=r2["res"].get("coverage", {}).get("index"))

    for tag, text in (("w10_mcp_stderr", err_key), ("w10_mcp_nokey_stderr", err_nokey)):
        ok, f = wc.log_scan(tag, text, [S.org, SUBJECT_LABEL])
        word_hits = [i for i, w in enumerate((word, secret["miss"])) if wc.word_in(text, w)]
        expect(n, f"{tag}_holds_no_address_term_or_query_word", ok and not word_hits, word_hits=len(word_hits), **f)
    # One audit line for each search, in each session, and one read from the network in the first.
    ka = wc.search_audit_problems(audit_of(err_key), searches=2, dialed=1)
    na = wc.search_audit_problems(audit_of(err_nokey), searches=1, dialed=0)
    expect(n, "every_search_wrote_an_audit_line_and_only_the_one_fetch_dialed", not ka and not na,
           with_key=ka, without_key=na)
    # The result file is read back from disk: the rows of this scenario so far, flushed at each row. The
    # `setup` row names the clearnet list of the Tor Project on purpose, so it is not judged here.
    with open(lr.OUT.name) as f:
        written = "".join(l for l in f if f'"scenario": "{n}"' in l)
    fp = wc.result_file_problems(written, [word, secret["miss"]])
    expect(n, "result_file_holds_no_address_host_path_or_query_word", not fp and bool(written), problems=fp,
           rows_so_far=len(written.splitlines()))


# ------------------------------------------------------------------ W7

def w7_live(S, c):
    """What the real profile gave the loop container: facts from `docker inspect` and the audit
    self-check, and a scan of every container of this run for a refused call."""
    n = "w7_seccomp"
    ok, cid = S.loop_up(c["loop"])
    if not (ok and cid):
        expect(n, "loop_started", False)
        return
    text = S.wait_log(cid, r"loop started", timeout=120)
    ins = json.loads(subprocess.run(["docker", "inspect", cid], capture_output=True, text=True).stdout)[0]
    hp = wc.hardening_problems(ins)
    opts = ins["HostConfig"]["SecurityOpt"]
    prof = next((json.loads(o.split("=", 1)[1]) for o in opts if o.startswith("seccomp=")), None)
    repo_prof = json.load(open(os.path.join(REPO, "docker/seccomp/watch.json")))
    expect(n, "container_runs_with_the_repo_profile_and_hardening", not hp and prof == repo_prof,
           problems=hp, profile_equals_docker_seccomp_watch_json=prof == repo_prof,
           user=ins["Config"]["User"], read_only_root=ins["HostConfig"]["ReadonlyRootfs"],
           cap_drop=ins["HostConfig"]["CapDrop"], pids_limit=ins["HostConfig"]["PidsLimit"])
    audit = audit_of(strip_ts(text))
    first = [l for l in audit if l.get("kind") == "self_check"][:1]
    ap = wc.audit_problems(first + [{"kind": "session_end"}])
    expect(n, "self_check_inside_the_watcher_sees_the_filter", not ap, problems=ap)
    code, secs, final, restarts = S.loop_stop(cid, 30)
    S.sessions.append(("loop-w7", strip_ts(final)))
    # EPERM and SIGSYS: a refused call shows as an error in the log, or as exit 159 (SIGSYS).
    pat = re.compile(r"Operation not permitted|Bad system call|run failed|tick failed|EPERM|SIGSYS")
    bad = sorted({m.group(0) for _t, txt in S.sessions for m in pat.finditer(txt)})
    expect(n, "no_refused_call_in_any_container_of_this_run", code == 0 and not bad and len(S.sessions) >= 10,
           exit=code, errors_found=bad, containers_scanned=len(S.sessions))


def w7_strace(S, c):
    """Every watcher command under strace, against the real Arti. Compares the syscalls it made
    with watch.json. A name that is traced and not allowed is a missing syscall."""
    n = "w7_seccomp"
    tmpd = os.path.join(S.tmp, "rec")
    os.makedirs(os.path.join(tmpd, "traces"), exist_ok=True)
    os.chmod(os.path.join(tmpd, "traces"), 0o777)
    build = subprocess.run(["docker", "build", "-q", "-t", RECORDER, "-f", "tests/seccomp/Dockerfile.recorder",
                            "tests/seccomp"], cwd=REPO, capture_output=True, text=True)
    if build.returncode != 0:
        rec(n, "strace_recording", "blocked", why="the recorder image could not be built")
        return
    subprocess.run(["docker", "rm", "-f", "wlive-bin"], capture_output=True)
    subprocess.run(["docker", "create", "--name", "wlive-bin", "onion-researcher/mcp:dev"], capture_output=True)
    subprocess.run(["docker", "cp", "wlive-bin:/onion-researcher-mcp", os.path.join(tmpd, "mcp")], capture_output=True)
    subprocess.run(["docker", "rm", "-f", "wlive-bin"], capture_output=True)
    common = ["--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
              "--ulimit", "core=0", "--tmpfs", "/tmp:size=64m,noexec,nosuid,nodev", "--network", "none",
              "-v", f"{PROJECT}_net-run:/run/net:ro", "-e", "ONION_NET_SOCKET=/run/net/fetch.sock",
              "-e", "ONION_STATE_DIR=/state",
              "-e", "ONION_STATE_KEY_FILE=/run/secrets/state_key", "-v", f"{PROJECT}_state:/state",
              "-v", f"{S.key}:/run/secrets/state_key:ro", "-v", f"{tmpd}:/opt/rec:ro",
              "-v", f"{os.path.join(tmpd, 'traces')}:/out"]

    def traced(label, cfg, args, signal_after=None):
        cmd = ["docker", "run", *(["-d", "--name", "wlive-strace-loop"] if signal_after else ["--rm"]), *common,
               "-v", f"{cfg}:/config:ro", RECORDER, "strace", "-f", "-qq", "-s", "0", "-o", f"/out/{label}.trace",
               "/opt/rec/mcp", "watch", *args]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if signal_after:
            end = time.time() + 180
            while time.time() < end:
                lg = subprocess.run(["docker", "logs", "wlive-strace-loop"], capture_output=True, text=True)
                if re.search(signal_after, lg.stdout + lg.stderr):
                    break
                time.sleep(2)
            subprocess.run(["docker", "exec", "wlive-strace-loop", "pkill", "-TERM", "-x", "mcp"], capture_output=True)
            subprocess.run(["docker", "wait", "wlive-strace-loop"], capture_output=True, timeout=60)
            p = subprocess.run(["docker", "logs", "wlive-strace-loop"], capture_output=True, text=True)
            subprocess.run(["docker", "rm", "-f", "wlive-strace-loop"], capture_output=True)
        return p

    runs = [
        ("once", c["main"], ["--once", "mon-a"], None),
        ("refused", c["expired"], ["--once", "mon-a"], None),
        ("loop", c["g1"], [], r"loop started"),
        ("purge", c["g1"], ["purge", ENG2], None),
    ]
    names = set()
    per = {}
    for label, cfg, args, sig in runs:
        traced(label, cfg, args, sig)
        path = pathlib_path(os.path.join(tmpd, "traces", f"{label}.trace"))
        if not os.path.exists(path):
            per[label] = None
            continue
        got, _d, _f = gp.read_trace(pathlib_path(path))
        per[label] = len(got)
        names |= got
    profile = json.load(open(os.path.join(REPO, "docker/seccomp/watch.json")))
    allowed = wc.allowed_names(profile)
    # `execve` is the call that strace itself makes to start the binary.
    missing = wc.missing_syscalls(names - {"execve"}, allowed)
    expect(n, "no_syscall_of_the_watcher_is_missing_from_the_profile", all(v for v in per.values()) and not missing,
           missing=missing, commands_recorded=per, distinct_syscalls=len(names), allowed=len(allowed))
    # Known-false control: against the `mcp` profile (no state writer) the same recording must
    # show missing calls. A comparison that cannot fail proves nothing.
    with open(os.path.join(REPO, "docker/seccomp/mcp.json")) as f:
        control = wc.missing_syscalls(names - {"execve"}, wc.allowed_names(json.load(f)))
    expect(n, "the_comparison_reports_missing_calls_against_the_mcp_profile",
           {"flock", "fsync", "unlinkat"} <= set(control), missing_in_mcp_profile=control)
    rec(n, "extra_syscalls_in_the_profile_not_seen_in_the_recording", "info",
        count=len(allowed - names), note="the profile also allows exit paths, runc init calls and x86 forms "
        "that a run on this machine does not show")


def pathlib_path(p):
    import pathlib
    return pathlib.Path(p)


# ------------------------------------------------------------------ main

def preflight():
    """The pinned hosts: the canary, one other service and one more, all off the denylist snapshot."""
    pins, denied, listed, gone, second_name, parallel = lr.preflight()
    third = next(k for k in parallel if k != second_name)
    names = {"www": "www.torproject.org", "second": second_name, "third": third}
    if wc.no_other_hosts([pins[v] for v in names.values()], lr.PINNED_ADDRS, GENERATED):
        raise lr.RunRefused("a host chosen for the run is not pinned")
    return pins, names, len(listed), len(denied), lr.PREFLIGHT["list"], gone


def rec_list_read(listed, pins, denied, names, list_state, gone):
    """The `setup` row: `preflight` says whether the list page was checked. When it was not, the row
    holds `pins_sha256`."""
    extra = {"pins_sha256": lr.tp.pins_digest()} if list_state in lr.tp.LIST_NOT_CHECKED else {}
    rec("setup", "tor_project_list_read", lr.list_row_status(list_state, pins, gone),
        preflight=list_state, **extra, listed=listed, pinned=len(pins), denied_now=denied,
        hosts={k: v for k, v in names.items()})


def wait_arti(S, secs=180):
    S.sh(S.dc("up", "-d", "arti", "net"), S.tmp)
    end = time.time() + secs
    while time.time() < end:
        p = S.sh(S.dc("logs", "--no-color", "arti"), S.tmp)
        if "Sufficiently bootstrapped" in p.stdout + p.stderr:
            return True
        time.sleep(2)
    return False


def output_path(only, out=None):
    """The result file. Rows of W9 (operator sources) go only to the gitignored file, and never
    into a run with other scenarios, whose rows go to the common file. A mix is refused, and so is
    an `--out` for W9 that is not that file (also by another spelling of the same path). A run of
    W10 alone has its own file, so it does not replace the rows of W1 to W8."""
    if "w9" in only and only != {"w9"}:
        raise ValueError("w9_cannot_be_mixed_with_other_scenarios")
    if only == {"w9"} and out and os.path.realpath(out) != os.path.realpath(UNTRUSTED_PATH):
        raise ValueError("w9_rows_go_only_to_the_untrusted_file")
    return out or (UNTRUSTED_PATH if only == {"w9"} else INDEX_PATH if only == {"w10"} else RESULTS_PATH)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="file that receives the JSON lines (default: tests/live/last-run-watch.jsonl)")
    ap.add_argument("--only", default="w1,w2,w3,w4,w5,w6,w7,w8", help="W9 and W10 are opt-in")
    ap.add_argument("--keep", action="store_true", help="keep the containers and the volume (debug)")
    a = ap.parse_args()
    if os.environ.get("ONION_LIVE") != "1":
        print("refusing to run: set ONION_LIVE=1 (this suite uses the Tor network)", file=sys.stderr)
        return 2
    try:
        pins, names, listed, denied, list_state, gone = preflight()
    except (lr.RunRefused, lr.tp.ListError, OSError) as e:
        print(f"refusing to run: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for img in ("onion-researcher/mcp:dev", "onion-researcher/arti:dev"):
        if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode != 0:
            print(f"refusing to run: image {img} is missing: run `make images` first", file=sys.stderr)
            return 2
    only = set(a.only.split(","))
    try:
        out_path = output_path(only, a.out)
    except ValueError as e:
        print(f"refusing to run: {e}", file=sys.stderr)
        return 2
    lr.UNTRUSTED_RUN = "w9" in only
    operator = None
    if "w9" in only:
        try:
            operator = lr.load_untrusted_or_refuse()
        except lr.RunRefused as e:
            print(f"refusing to run: {e}", file=sys.stderr)
            return 2
        OPERATOR.update(x["host"] for x in operator[0][:1])
    lr.OUT = open(out_path, "w")
    tmp = tempfile.mkdtemp(prefix="onion-wlive-", dir=os.environ.get("TMPDIR") or "/tmp")
    S = Stack(tmp)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    rec_list_read(listed, pins, denied, names, list_state, gone)
    try:
        www, second, third = (pins[names[k]] for k in ("www", "second", "third"))
        dead, unlisted = gen_addr(), gen_addr()
        mon_main = [("mon-a", 720, [(www, "line_list")]), ("mon-x", 720, [(dead, "line_list")]),
                    ("mon-p", 720, [(unlisted, "line_list")])]
        cfg = {
            "main": S.config("main", ENG1, [www, dead], mon_main),
            "expired": S.config("expired", ENG_EXPIRED, [www], [mon_main[0]], kind="expired"),
            "loop": S.config("loop", ENG1, [www, second], [mon_main[0], ("mon-s", 720, [(second, "list_of_links")])]),
        }
        g = [("mon-g1", 720, [(www, "line_list")]), ("mon-g2", 720, [(www, "list_of_links")]),
             ("mon-g3", 720, [(second, "line_list")])]
        g4 = ("mon-g4", 720, [(third, "line_list")])
        cfg["g1"] = S.config("g1", ENG2, [www, second], g, budget=3)
        cfg["g2"] = S.config("g2", ENG2, [www, second, third], g + [g4], budget=3)
        cfg["g3"] = S.config("g3", ENG2, [www, second, third], g + [g4], budget=4)
        mon_idx = [("mon-i", 720, [(www, "line_list")])]
        cfg["www"] = www
        cfg["idx"] = S.config("idx", ENG10, [www], mon_idx, local_index=True)
        cfg["idx_mcp"] = S.config("idxm", ENG10, [www], mon_idx, policy=policy_text([www], "discover"))
        cfg["idx_nokey"] = S.config("idxn", ENG10, [www], mon_idx, policy=policy_text([www], "discover"))
        # `mcp` reads a copy of the state key in its config folder. 0644: the server runs as UID 65532
        # and refuses a key that others can write. The `idx_nokey` folder has none.
        shutil.copyfile(S.key, os.path.join(cfg["idx_mcp"], "state.key"))
        os.chmod(os.path.join(cfg["idx_mcp"], "state.key"), 0o644)
        if operator:
            first = operator[0][0]
            cfg["u"] = S.config("u", ENG9, [first["host"]], [("mon-u", 720, [(first["host"], "line_list")])],
                                policy=operator[1])
        rec("setup", "config_made", "pass", engagements=[ENG1, ENG2, ENG10], allowed_hosts_pinned_or_generated=True,
            generated_hosts=len(GENERATED), key_mode=oct(os.stat(S.key).st_mode & 0o777))
        if not wait_arti(S):
            rec("setup", "arti_ready", "fail")
            return 1
        rec("setup", "arti_ready", "pass")
        # Self-check of the harness itself: a policy that names an unknown host is refused.
        try:
            policy_text(["a" * 56 + ".onion"])
            rec("setup", "policy_guard", "fail")
        except ValueError:
            rec("setup", "policy_guard", "pass")
        steps = [("w1", lambda: w1(S, cfg)), ("w2", lambda: w2_once(S, cfg)), ("w3", lambda: w3(S, cfg)),
                 ("w4", lambda: w4(S, cfg)), ("w5", lambda: w5_in_flight(S, cfg)), ("w2", lambda: w2_loop(S, cfg)),
                 ("w8", lambda: w8(S, cfg)), ("w10", lambda: w10_index(S, cfg)),
                 ("w7", lambda: w7_live(S, cfg)), ("w7", lambda: w7_strace(S, cfg)), ("w6", lambda: w6(S, cfg)),
                 ("w9", lambda: w9_untrusted(S, cfg))]
        for tag, fn in steps:
            if tag in only:
                try:
                    fn()
                except Exception as e:  # a hang or a missing piece is a failure, with the cause
                    rec(tag, "scenario_error", "fail", error=lr.error_text(e)[:300])
        dialed = sum(len(hc.dialed(hc.audit_lines(t))) for _tag, t in S.sessions)
        rec("setup", "requests_to_tor_project_services_this_run", "info", containers=len(S.sessions),
            dialed_source_reads=dialed, note="from the audit trails of the containers of this run, "
            "plus one canary check at the start of each container")
    finally:
        if not a.keep:
            S.cleanup()
            shutil.rmtree(tmp, ignore_errors=True)
        lr.OUT.close()
    results = lr.RESULTS
    print("\n| scenario | pass | fail | info |\n|---|---|---|---|")
    for s in dict.fromkeys(r["scenario"] for r in results):
        cnt = {k: sum(1 for r in results if r["scenario"] == s and r["status"] == k) for k in ("pass", "fail", "info")}
        print(f"| {s} | {cnt['pass']} | {cnt['fail']} | {cnt['info']} |")
    failed = [r for r in results if r["status"] in ("fail", "blocked")]
    for r in failed:
        print(f"{r['status'].upper():8} {r['scenario']}/{r['check']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
