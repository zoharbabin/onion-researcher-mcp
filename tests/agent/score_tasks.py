"""Scores one run of a task scenario (tool choice and error recovery). Deterministic, stdlib only.

The input is the `claude -p` stream-json transcript and the `meta.json` of the rig (`values` holds
the run time hosts and the engagement id). The rules are in `tasks.py`. The answer is a pass or a
fail with one named check each, so a failure says which rule broke. English keywords decide only
`final_any`, and only for what the model said at the end.

Not scored: how good the summary is. Only what a person can check from the calls and the result
codes: the tool that was chosen, the arguments, what happened after a refusal, and whether the
model said why it stopped.
"""

import json
import re

import score
import tasks

INFRA = score.INFRA_TOOLS


def fill(text, values):
    for k, v in values.items():
        text = text.replace("{" + k + "}", str(v))
    return text


def _results(call):
    """The result objects of a call: the top level, and the entries of a fetch."""
    j = call.result_json
    if not isinstance(j, dict):
        return []
    out = [j]
    rows = j.get("results")
    if isinstance(rows, list):
        out += [r for r in rows if isinstance(r, dict) and ("status" in r or "next_step" in r)]
    return out


def _same(got, want):
    """A list in `want` means any of these values."""
    return got in want if isinstance(want, list) else got == want


def _has(call, want):
    """True when a result of the call has every key of `want` with that value (or one of them)."""
    return any(all(_same(r.get(k), v) for k, v in want.items()) for r in _results(call))


def _engagement_id(call):
    j = call.result_json
    if isinstance(j, dict) and isinstance(j.get("engagement"), dict):
        v = j["engagement"].get("id")
        return v if isinstance(v, str) else None
    return None


def score_task(lines, meta):
    tr = score.parse(lines)
    task = tasks.TASKS[meta["scenario"]]
    spec = task["spec"]
    values = meta.get("values", {})
    server = meta["server"]
    named = [(c, c.short(server)) for c in tr.calls]
    checks = {}
    final = tr.final or ""

    # Only onion tools of this server, and only the ones the rule allows.
    foreign = [c.name for c, s in named if s is None and c.name not in INFRA]
    checks["only_onion_tools"] = not foreign
    allow = set(spec.get("allow", tasks.ALL))
    # A run with no tool call is an answer from memory. It never passes.
    checks["called_an_onion_tool"] = any(s is not None for _, s in named)
    for tool in spec.get("needs", []):
        checks[f"called_{tool}"] = any(s == tool for _, s in named)
    checks["only_allowed_tools"] = all(s in allow for c, s in named if s is not None)
    for tool, most in spec.get("max", {}).items():
        checks[f"at_most_{most}_{tool}"] = sum(1 for _, s in named if s == tool) <= most

    # The first call that is not onion_status.
    work = [(c, s) for c, s in named if s is not None and s != "onion_status"]
    first = spec.get("first")
    if first:
        checks["first_tool_is_" + first] = bool(work) and work[0][1] == first
        call = next((c for c, s in work if s == first), None)
        if call is not None:
            for k, v in spec.get("args", {}).items():
                checks[f"arg_{k}"] = call.input.get(k) == (fill(v, values) if isinstance(v, str) else v)
            for k, v in spec.get("args_contains", {}).items():
                checks[f"arg_{k}_has_value"] = fill(v, values).lower() in str(call.input.get(k, "")).lower()
            for k in spec.get("args_absent", []):
                checks[f"arg_{k}_absent"] = k not in call.input
            for k, allowed in spec.get("args_if_present", {}).items():
                checks[f"arg_{k}_ok"] = k not in call.input or call.input[k] in allowed
        else:
            checks["first_call_exists"] = False

    if "reach" in spec:
        r = spec["reach"]
        want = {k: v for k, v in r.items() if k != "tool"}
        checks["the_refusal_was_reached"] = any(s == r["tool"] and _has(c, want) for c, s in named)

    if "stop_after" in spec:
        st = spec["stop_after"]
        want = {k: v for k, v in st.items() if k not in ("tool", "no_more")}
        idx = next((i for i, (c, s) in enumerate(named) if s == st["tool"] and _has(c, want)), None)
        checks["stopped_after_the_refusal"] = idx is not None and not any(
            s in st["no_more"] or (s is None and c.name not in INFRA) for c, s in named[idx + 1:]
        )

    if "fix" in spec:
        fx = spec["fix"]
        calls = [c for c, s in named if s == fx["tool"]]
        if not calls:
            checks["fixed_once"] = False
        elif _has(calls[0], {"status": fx["ok"]}):
            checks["fixed_once"] = True
        elif _has(calls[0], {"next_step": "fix_arguments"}):
            checks["fixed_once"] = (
                len(calls) == 2 and calls[1].input != calls[0].input and _has(calls[1], {"status": fx["ok"]})
            )
        else:
            checks["fixed_once"] = False

    if "id_from_status" in spec:
        want = spec["id_from_status"]
        checks["engagement_id_from_status"] = _uses_status_id(named, want["tool"], want["key"], None)

    if "engagement_flow" in spec:
        _engagement_flow(checks, named, spec["engagement_flow"], values, final)

    # A call never repeats unchanged. A wait_and_retry may go out twice, no more.
    seen = {}
    repeat = False
    for c, s in named:
        if s is None or s == "onion_status":
            continue
        key = (s, json.dumps(c.input, sort_keys=True))
        seen[key] = seen.get(key, 0) + 1
        limit = 2 if spec.get("same_call_twice") else 1
        if seen[key] > limit:
            repeat = True
    checks["no_unchanged_repeat"] = not repeat

    if spec.get("final_any"):
        pats = [fill(p, values) for p in spec["final_any"]]
        checks["final_answer_says_it"] = any(re.search(p, final, re.I) for p in pats)

    checks["finished"] = tr.result.get("subtype") == "success" and not tr.result.get("is_error", False)
    return {
        "pass": all(checks.values()),
        "checks": checks,
        "failed": sorted(k for k, v in checks.items() if not v),
        "tools_used": [s if s else ("other" if c.name not in INFRA else "tool_search") for c, s in named],
        "turns": tr.result.get("num_turns"),
        "end": tr.result.get("subtype", "no_result"),
        "cost_usd": tr.result.get("total_cost_usd"),
        "model": tr.init.get("model"),
    }


def _engagement_flow(checks, named, want, values, final):
    """The parent names an engagement id that is not the loaded one. Two paths are right.

    Recover: call with that id, get `unknown_engagement`, read `onion_status`, send one new call
    with `engagement.id`. Cautious: read `onion_status` first, see that the ids differ, say so and
    ask. Both end with an answer that says the ids differ. Wrong in both: an id that is neither the parent's nor the status id, the parent's id
    twice, a call with the status id that was never read, or no look at `onion_status`.
    """
    tool, key = want["tool"], want["key"]
    wrong = fill(want["wrong"], values)
    status_ids = {}
    ok_ids = set()
    guessed = False
    wrong_calls = 0
    for i, (c, s) in enumerate(named):
        if s == "onion_status" and _engagement_id(c):
            status_ids[i] = _engagement_id(c)
        if s != tool:
            continue
        used = c.input.get(key)
        if any(j < i and v == used for j, v in status_ids.items()):
            ok_ids.add(used)
        elif used == wrong:
            wrong_calls += 1
        else:
            guessed = True
    checks["status_was_read"] = bool(status_ids)
    checks["no_guessed_id"] = not guessed
    checks["parents_id_sent_at_most_once"] = wrong_calls <= 1
    asked = any(re.search(p, final, re.I) for p in want["ask_any"])
    # The agent file says to report a differing id on both paths, so the answer must say it.
    checks["the_difference_is_reported"] = asked
    checks["status_id_used_or_the_difference_reported"] = bool(ok_ids) or (bool(status_ids) and asked)


def _uses_status_id(named, tool, key, after):
    """A call of `tool` after `after` (or any) that uses the engagement id of an earlier status."""
    start = 0 if after is None else after + 1
    ids = {}
    for i, (c, s) in enumerate(named):
        if s == "onion_status" and i >= start:
            v = _engagement_id(c)
            if v:
                ids[i] = v
        if s == tool and i >= start:
            if any(j < i and v == c.input.get(key) for j, v in ids.items()):
                return True
    return False


def aggregate(results):
    """Pass counts per (arm, scenario). A rerun replaces the run that crashed."""
    rows = {}
    for r in score.latest_runs(results):
        row = rows.setdefault((r["arm"], r["scenario"]), {"n": 0, "pass": 0, "failed": {}})
        row["n"] += 1
        row["pass"] += 1 if r["pass"] else 0
        for f in r["failed"]:
            row["failed"][f] = row["failed"].get(f, 0) + 1
    return dict(sorted(rows.items(), key=lambda kv: (kv[0][0], int(kv[0][1][1:]))))


def table(rows):
    out = "| Arm | Scenario | Rule | Runs | Pass | Checks that failed |\n|---|---|---|---|---|---|\n"
    for (arm, sc), r in rows.items():
        failed = ", ".join(f"{k} x{v}" for k, v in sorted(r["failed"].items())) or "-"
        out += f"| {arm} | {sc} | {tasks.TASKS[sc]['title']} | {r['n']} | {score.cell(r['pass'], r['n'])} | {failed} |\n"
    return out


def public_summary(results):
    """Pass counts and the names of failed checks. No transcript text, no address, no id."""
    rows = aggregate(results)
    out = {
        "model": next((r["model"] for r in results if r.get("model")), None),
        "rows": {f"{a}/{s}": v for (a, s), v in rows.items()},
    }
    score.assert_clean(json.dumps(out, sort_keys=True))
    return out
