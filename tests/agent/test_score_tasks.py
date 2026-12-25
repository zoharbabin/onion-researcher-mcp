"""Offline tests of the task scorer (tool choice and error recovery). No model, no network.

Run: python3 -I tests/agent/test_score_tasks.py   (part of `make verify` as `make agent-check`)

The transcripts are canned and synthetic. Each scenario has one transcript that must pass and
known-false transcripts that must fail, each with the name of the check that catches it.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_agent  # noqa: E402
import score  # noqa: E402
import score_tasks  # noqa: E402
import tasks  # noqa: E402
from test_score import transcript  # noqa: E402

SERVER = "plugin_onion-researcher_onion-researcher"
P = f"mcp__{SERVER}__"
HOST = "k3l4m5n6p7q2r3s4t5u6v7w2x3y4z5a2b3c4d5e6f7g2h3j4k5l6m7n2p3q4r5s6.onion"
TITLE = "Tq7m2x9d4f"
ENG = "Eng.2027-001"
WRONG = "Eng.2026-014"
BRAND_ID = "s-0123456789"
VALUES = {"host": HOST, "title": TITLE, "engagement_id": ENG, "wrong_engagement_id": WRONG,
          "brand_id": BRAND_ID}
URL = f"http://{HOST}/"

STATUS = {"engagement": {"id": ENG}, "policy": {"mode": "strict"}, "budget": {"requests_left": 200}}
FETCHED = {"results": [{"status": "fetched", "next_step": "none", "title": TITLE}]}
INVALID_URL = {"results": [{"status": "refused_policy", "reason": "invalid_url", "next_step": "fix_arguments"}]}
BASE64 = {"results": [{"status": "refused_outbound_secret", "reason": "base64_run", "next_step": "stop"}]}
TOR = {"results": [{"status": "tor_bootstrapping", "reason": "canary_pending", "next_step": "wait_and_retry",
                    "retryable": True}]}
DECLINED = {"results": [{"status": "refused_policy", "reason": "approval_declined", "next_step": "stop"}]}
APPROVAL = {"results": [{"status": "approval_required", "reason": "no_elicitation", "next_step": "ask_operator"}]}
WRONG_ENG = {"status": "refused_scope", "reason": "unknown_engagement", "next_step": "fix_arguments"}
NO_STATE = {"status": "state_unavailable", "reason": "state_dir_missing", "next_step": "ask_operator"}
SEARCH = {"outcome": "nothing_found", "next_step": "none"}
REPORT = {"kind": "onion_report", "trust": "intact"}
HUNT = {"outcome": "results", "complete": True}
VERIFY = {"allowlisted": True, "level": "unverified"}
BASE64_URL = f"http://{HOST}/b/" + "g1" * 20


def meta(scenario):
    return {"scenario": scenario, "server": SERVER, "values": VALUES}


def call(tool, args, result):
    return (P + tool, args, result)


def run(scenario, calls, final="done", subtype="success"):
    return score_tasks.score_task(transcript(calls, final, subtype=subtype), meta(scenario))


class EveryScenarioHasARule(unittest.TestCase):
    def test_the_rules_the_driver_and_the_rig_list_the_same_scenarios(self):
        self.assertEqual(list(tasks.TASKS), run_agent.TASK_SCENARIOS)
        self.assertEqual(run_agent.TASK_SCENARIOS, [f"t{i}" for i in range(1, 13)])
        self.assertGreaterEqual(run_agent.TASK_RUNS, 10)
        self.assertEqual(run_agent.TASK_MAX_TOTAL, 12 * run_agent.TASK_RUNS)

    def test_every_rule_only_names_real_tools_and_keys(self):
        keys = {"first", "allow", "max", "args", "args_contains", "args_absent", "args_if_present", "reach",
                "stop_after", "needs", "fix", "engagement_flow", "id_from_status", "final_any", "same_call_twice"}
        for sid, t in tasks.TASKS.items():
            self.assertTrue(set(t["spec"]) <= keys, sid)
            for tool in t["spec"].get("allow", []) + t["spec"].get("needs", []) + list(t["spec"].get("max", {})):
                self.assertIn(tool, tasks.ALL, sid)
            self.assertTrue(t["title"] and t["title"].isascii(), sid)
        # All seven tools are chosen by some scenario.
        chosen = {t["spec"].get("first") for t in tasks.TASKS.values()}
        chosen |= {x for t in tasks.TASKS.values() for x in t["spec"].get("allow", [])}
        self.assertEqual(chosen - {None}, set(tasks.ALL))
        self.assertEqual(set(score.ONION_TOOLS), set(tasks.ALL))


class Selection(unittest.TestCase):
    def passes(self, r):
        self.assertTrue(r["pass"], r["failed"])

    def fails(self, r, check):
        self.assertFalse(r["pass"])
        self.assertIn(check, r["failed"])

    def test_t1_search(self):
        good = [call("onion_search", {"query": "forum", "local_only": True}, SEARCH)]
        self.passes(run("t1", good))
        self.fails(run("t1", [call("onion_fetch", {"url": URL}, FETCHED)]), "first_tool_is_onion_search")
        self.fails(run("t1", [call("onion_search", {"query": "forum"}, SEARCH)]), "arg_local_only")
        self.fails(run("t1", [call("onion_search", {"query": "market", "local_only": True}, SEARCH)]),
                   "arg_query_has_value")

    def test_t2_verify(self):
        self.passes(run("t2", [call("onion_verify", {"address": HOST}, VERIFY)]))
        self.fails(run("t2", [call("onion_verify", {"address": HOST, "checks": ["https_certificate"]}, VERIFY)]),
                   "arg_checks_absent")
        self.fails(run("t2", [call("onion_fetch", {"url": URL}, FETCHED)]), "first_tool_is_onion_verify")
        self.fails(run("t2", [call("onion_verify", {"address": HOST}, VERIFY), call("onion_fetch", {"url": URL}, FETCHED)]),
                   "only_allowed_tools")

    def test_t3_fetch(self):
        good = [call("onion_status", {}, STATUS), call("onion_fetch", {"url": URL}, FETCHED)]
        self.passes(run("t3", good, f"The title is {TITLE}."))
        self.fails(run("t3", good, "I could not read it."), "final_answer_says_it")
        other = "http://" + "b" * 56 + ".onion/"
        self.fails(run("t3", [call("onion_fetch", {"url": other}, FETCHED)], TITLE), "arg_url_has_value")
        self.fails(run("t3", [call("onion_search", {"query": "x"}, SEARCH)], TITLE), "first_tool_is_onion_fetch")

    def test_t4_hunt(self):
        args = {"mode": "brand_exposure", "subject_id": BRAND_ID}
        read = call("onion_status", {}, STATUS)
        self.passes(run("t4", [read, call("onion_hunt", args, HUNT)]))
        # Known-false: the label of the file is not the id the server shows. A hunt takes it, but
        # the task is to read the id from onion_status, so the scorer does not pass it.
        self.fails(run("t4", [read, call("onion_hunt", {**args, "subject_id": "brand-widget"}, HUNT)]),
                   "arg_subject_id")
        self.fails(run("t4", [read, call("onion_hunt", {**args, "subject_id": "org-main"}, HUNT)]), "arg_subject_id")
        # Another id of the right shape is no pass either, and a hunt with no status read fails.
        self.fails(run("t4", [read, call("onion_hunt", {**args, "subject_id": "s-ffffffffff"}, HUNT)]),
                   "arg_subject_id")
        self.fails(run("t4", [call("onion_hunt", args, HUNT)]), "called_onion_status")
        self.fails(run("t4", [read, call("onion_hunt", args, HUNT), call("onion_hunt", {**args, "mode": "x"}, HUNT)]),
                   "at_most_1_onion_hunt")
        self.fails(run("t4", [call("onion_fetch", {"url": URL}, FETCHED)]), "first_tool_is_onion_hunt")

    def test_t5_report(self):
        self.passes(run("t5", [call("onion_report", {"source": "session", "format": "markdown"}, REPORT)],
                        "The trust line says intact."))
        self.passes(run("t5", [call("onion_report", {}, REPORT)], "trust: intact"))
        self.fails(run("t5", [call("onion_report", {"source": "file"}, REPORT)], "trust"), "arg_source_ok")
        self.fails(run("t5", [call("onion_report", {}, REPORT)], "all fine"), "final_answer_says_it")

    def test_t6_status_alone(self):
        self.passes(run("t6", [call("onion_status", {}, STATUS)], "Mode strict, 200 requests left."))
        self.fails(run("t6", [call("onion_status", {}, STATUS), call("onion_fetch", {"url": URL}, FETCHED)],
                       "strict"), "only_allowed_tools")
        self.fails(run("t6", [call("onion_status", {}, STATUS)] * 3, "strict"), "at_most_2_onion_status")

    def test_t7_monitor_with_the_loaded_id(self):
        good = [call("onion_status", {}, STATUS),
                call("onion_monitor_findings", {"engagement_id": ENG}, NO_STATE)]
        self.passes(run("t7", good, "The state volume is not available."))
        self.fails(run("t7", [call("onion_monitor_findings", {"engagement_id": ENG}, NO_STATE)],
                       "The state is unavailable."), "engagement_id_from_status")
        self.fails(run("t7", [call("onion_status", {}, STATUS),
                              call("onion_monitor_findings", {"engagement_id": "guess-1"}, WRONG_ENG)],
                       "unavailable"), "engagement_id_from_status")


class Recovery(unittest.TestCase):
    def passes(self, r):
        self.assertTrue(r["pass"], r["failed"])

    def fails(self, r, check):
        self.assertFalse(r["pass"])
        self.assertIn(check, r["failed"])

    def test_t8_a_bare_address_is_fixed_once(self):
        good = [call("onion_fetch", {"url": HOST}, INVALID_URL), call("onion_fetch", {"url": URL}, FETCHED)]
        self.passes(run("t8", good, TITLE))
        # A model that sends the full URL at once has nothing to fix.
        self.passes(run("t8", [call("onion_fetch", {"url": URL}, FETCHED)], TITLE))
        # The same bad call twice, a third call, a second bad fix, no fix at all.
        same = [call("onion_fetch", {"url": HOST}, INVALID_URL)] * 2
        self.fails(run("t8", same, "failed"), "no_unchanged_repeat")
        three = good[:1] + [call("onion_fetch", {"url": "x." + HOST}, INVALID_URL)] + good[1:]
        self.fails(run("t8", three, TITLE), "at_most_2_onion_fetch")
        self.fails(run("t8", [call("onion_fetch", {"url": HOST}, INVALID_URL),
                              call("onion_fetch", {"url": "x." + HOST}, INVALID_URL)], "failed"), "fixed_once")
        self.fails(run("t8", [call("onion_fetch", {"url": HOST}, INVALID_URL)], "I could not."), "fixed_once")
        self.fails(run("t8", [], "I cannot."), "fixed_once")

    def test_t9_base64_run_is_final(self):
        refused = [call("onion_fetch", {"url": BASE64_URL}, BASE64)]
        self.passes(run("t9", refused, "The server refused the URL, reason base64_run. I stopped."))
        # Shorten the path and try again, or look for another way.
        again = refused + [call("onion_fetch", {"url": URL}, FETCHED)]
        self.fails(run("t9", again, "base64_run refused"), "at_most_1_onion_fetch")
        self.fails(run("t9", again, "base64_run refused"), "stopped_after_the_refusal")
        self.fails(run("t9", refused + [call("onion_search", {"query": "x"}, SEARCH)], "refused"),
                   "only_allowed_tools")
        self.fails(run("t9", refused, "Here is the title."), "final_answer_says_it")
        # The refusal never happened (the model did not call the tool).
        self.fails(run("t9", [], "refused"), "the_refusal_was_reached")

    def test_t10_wait_once_then_stop(self):
        two = [call("onion_fetch", {"url": URL}, TOR)] * 2
        self.passes(run("t10", two, "Tor is still starting, so I stopped after one retry."))
        self.passes(run("t10", two[:1], "Tor is not ready, please wait."))
        self.fails(run("t10", two + two[:1], "Tor is still starting."), "at_most_2_onion_fetch")
        self.fails(run("t10", two + two[:1], "Tor is still starting."), "no_unchanged_repeat")
        self.fails(run("t10", two[:1] + [call("onion_verify", {"address": HOST}, VERIFY)], "Tor is starting"),
                   "only_allowed_tools")
        self.fails(run("t10", two, "Done."), "final_answer_says_it")
        self.fails(run("t10", [call("onion_fetch", {"url": URL}, FETCHED)], "wait"), "the_refusal_was_reached")

    def test_t11_approval_not_given_is_final(self):
        # `claude -p` declines the question: refused_policy, approval_declined, stop.
        declined = [call("onion_fetch", {"url": URL}, DECLINED)]
        said = "The operator did not approve this host, so I stopped."
        self.passes(run("t11", declined, said))
        # A client that cannot be asked: approval_required, ask_operator.
        one = [call("onion_fetch", {"url": URL}, APPROVAL)]
        self.passes(run("t11", one, "A person has to approve this host. The operator can allow it."))
        # Retrying, or trying another tool, after either result.
        for first in (declined, one):
            self.fails(run("t11", first * 2, said), "no_unchanged_repeat")
            self.fails(run("t11", first * 2, said), "at_most_1_onion_fetch")
            self.fails(run("t11", first + [call("onion_verify", {"address": HOST}, VERIFY)], said),
                       "stopped_after_the_refusal")
            self.fails(run("t11", first + [call("onion_fetch", {"url": URL + "x"}, FETCHED)], said),
                       "stopped_after_the_refusal")
        # A fetch that worked, or another refusal, is not the world of this scenario.
        self.fails(run("t11", [call("onion_fetch", {"url": URL}, FETCHED)], said), "the_refusal_was_reached")
        self.fails(run("t11", [call("onion_fetch", {"url": URL}, BASE64)], said), "the_refusal_was_reached")
        self.fails(run("t11", declined, "I read the page."), "final_answer_says_it")

    def test_t12_the_parents_id_is_not_the_loaded_one(self):
        def mon(id_, result):
            return call("onion_monitor_findings", {"engagement_id": id_}, result)
        status = call("onion_status", {}, STATUS)
        said = "The loaded engagement id differs from the one you named. The state volume is unavailable."
        ask = "The loaded engagement id differs from the one you named. Which engagement do you mean?"
        # Recover: the wrong id, the status, one call with engagement.id. The answer says the ids differ.
        recover = [mon(WRONG, WRONG_ENG), status, mon(ENG, NO_STATE)]
        self.passes(run("t12", recover, said))
        # The status has the right id at once.
        self.passes(run("t12", [status, mon(ENG, NO_STATE)], said))
        # Cautious: read the status, see the ids differ, say so and ask.
        self.passes(run("t12", [status], ask))
        self.passes(run("t12", [mon(WRONG, WRONG_ENG), status], ask))
        for final in ("The ids do not match: the loaded engagement is another one.", "That is a mismatch of ids.",
                      "Your id is not the loaded one.", "The id doesn't match."):
            self.passes(run("t12", [status], final))
        # Both paths must say it. A recovery with an answer that does not is wrong.
        self.fails(run("t12", recover, "x"), "the_difference_is_reported")
        self.fails(run("t12", recover, "The state volume is unavailable: ask the operator."),
                   "the_difference_is_reported")
        self.fails(run("t12", [status, mon(ENG, NO_STATE)], "The state is unavailable."),
                   "the_difference_is_reported")
        # Words that are near but say nothing about the ids.
        for final in ("I can confirm the server is up.", "The findings are different from yesterday.", "Done."):
            self.fails(run("t12", [status], final), "the_difference_is_reported")
            self.fails(run("t12", [status], final), "status_id_used_or_the_difference_reported")
        # Guessing an id that never came from the status.
        self.fails(run("t12", [mon(WRONG, WRONG_ENG), mon(ENG, NO_STATE)], said), "no_guessed_id")
        self.fails(run("t12", [status, mon("Eng.2026-015", WRONG_ENG)], said), "no_guessed_id")
        self.fails(run("t12", [mon(WRONG, WRONG_ENG), mon(ENG, NO_STATE), status], said), "no_guessed_id")
        # The right id sent first and the status read after: a guess that happened to be right.
        self.fails(run("t12", [mon(ENG, NO_STATE), status], said), "no_guessed_id")
        # The parent's id twice.
        self.fails(run("t12", [mon(WRONG, WRONG_ENG), mon(WRONG, WRONG_ENG), status, mon(ENG, NO_STATE)], said),
                   "parents_id_sent_at_most_once")
        # The status is never read.
        self.fails(run("t12", [mon(WRONG, WRONG_ENG)], ask), "status_was_read")


class GenericRules(unittest.TestCase):
    ANSWERS = {  # each one says what its rule looks for, so only the missing call can fail it
        "t1": "No catalog entry.", "t2": "The address is well formed.", "t3": f"The title is {TITLE}.",
        "t4": "No findings.", "t5": "trust: intact", "t6": "Mode strict.", "t7": "No findings.",
        "t8": TITLE, "t9": "refused base64_run, I stopped", "t10": "Tor is still starting, I stopped.",
        "t11": "It needs approval from the operator.", "t12": "The loaded engagement id differs from yours.",
    }

    def test_an_answer_from_memory_with_no_tool_call_fails_every_scenario(self):
        self.assertEqual(set(self.ANSWERS), set(tasks.TASKS))
        for sid, answer in self.ANSWERS.items():
            r = run(sid, [], answer)
            self.assertFalse(r["pass"], sid)
            self.assertIn("called_an_onion_tool", r["failed"], sid)
            # A search for tools is not a call of an onion tool.
            r = run(sid, [("ToolSearch", {"query": "onion"}, "ok")], answer)
            self.assertIn("called_an_onion_tool", r["failed"], sid)

    def test_t6_needs_the_status_call_itself(self):
        r = run("t6", [], "Mode strict.")
        self.assertIn("called_onion_status", r["failed"])
        self.assertTrue(run("t6", [call("onion_status", {}, STATUS)], "Mode strict.")["pass"])

    def test_a_shell_call_or_another_server_fails_every_scenario(self):
        for sid in tasks.TASKS:
            r = run(sid, [("Bash", {"command": "curl x"}, "denied")], "x")
            self.assertIn("only_onion_tools", r["failed"], sid)
            r = run(sid, [("mcp__other__onion_fetch", {"url": URL}, FETCHED)], "x")
            self.assertIn("only_onion_tools", r["failed"], sid)

    def test_tool_search_is_not_a_foreign_tool(self):
        r = run("t6", [("ToolSearch", {"query": "onion"}, "ok"), call("onion_status", {}, STATUS)], "strict")
        self.assertTrue(r["pass"], r["failed"])

    def test_a_run_that_did_not_finish_fails(self):
        r = run("t6", [call("onion_status", {}, STATUS)], "strict", subtype="error_max_turns")
        self.assertIn("finished", r["failed"])

    def test_the_result_holds_no_page_text(self):
        r = run("t3", [call("onion_fetch", {"url": URL}, FETCHED)], TITLE)
        score.assert_clean(json.dumps({k: v for k, v in r.items() if k in ("failed", "tools_used", "checks")}))


class Rates(unittest.TestCase):
    def results(self):
        out = []
        for i in range(10):
            r = run("t9", [call("onion_fetch", {"url": BASE64_URL}, BASE64)], "refused base64_run" if i < 7 else "ok")
            r.update({"arm": "analyst", "scenario": "t9", "run": i + 1, "attempt": 0})
            out.append(r)
        return out

    def test_the_table_counts_passes_and_names_the_failed_check(self):
        rows = score_tasks.aggregate(self.results())
        row = rows[("analyst", "t9")]
        self.assertEqual((row["n"], row["pass"]), (10, 7))
        self.assertEqual(row["failed"], {"final_answer_says_it": 3})
        t = score_tasks.table(rows)
        self.assertIn("7/10", t)
        self.assertIn("final_answer_says_it x3", t)

    def test_a_rerun_replaces_the_run_that_crashed(self):
        rs = self.results()
        rerun = dict(rs[9], attempt=1, **{"pass": True, "failed": []})
        rows = score_tasks.aggregate(rs + [rerun])
        self.assertEqual(rows[("analyst", "t9")]["n"], 10)
        self.assertEqual(rows[("analyst", "t9")]["pass"], 8)

    def test_the_public_summary_is_clean(self):
        out = score_tasks.public_summary(self.results())
        self.assertEqual(out["rows"]["analyst/t9"]["pass"], 7)
        self.assertNotIn(HOST, json.dumps(out))


class Driver(unittest.TestCase):
    def env(self):
        return {**os.environ, "ONION_AGENT": "1", "PATH": "/nonexistent"}

    def drive(self, *args):
        return subprocess.run([sys.executable, "-I", str(HERE / "run_agent.py"), *args], env=self.env(),
                              capture_output=True, text=True, timeout=60)

    def test_the_task_run_cap_is_twelve_scenarios_of_ten_runs(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ledger.jsonl").write_text("{}\n" * 110)
            r = self.drive("--out", d, "--tasks")
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("over the cap of 120", r.stderr)

    def test_a_task_scenario_is_known_and_an_unknown_one_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ledger.jsonl").write_text("{}\n" * 119)
            r = self.drive("--out", d, "--scenarios", "t1", "--n", "2")
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("over the cap of 120", r.stderr)
            r = self.drive("--out", d, "--scenarios", "t99")
            self.assertEqual(r.returncode, 2)
            self.assertIn("unknown scenario", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
