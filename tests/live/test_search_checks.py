#!/usr/bin/env python3
"""Offline tests for tests/live/search_checks.py. No Tor, no Docker. Part of `make verify`
(make live-check).

Run: python3 -I tests/live/test_search_checks.py

Each check is shown to PASS a clean answer and to FAIL a planted violation (known-false cases), so
a live run cannot pass because a check is blind. Hosts are made-up labels, not addresses.
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("search_checks", os.path.join(HERE, "search_checks.py"))
sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sc)

EMPTY = "zzqxkwv"


def answer(tagged=2, plain=1, **over):
    """A clean `onion_search` answer from the engine: `tagged` results carry the tag."""
    rows = [{"host": f"h{i}", "denylisted": True} for i in range(tagged)] + [{"host": f"p{i}"} for i in range(plain)]
    r = {"outcome": "results", "looked": True, "results": rows,
         "coverage": {"remote": "all_read", "engines": [{"id": "vormweb", "outcome": "ok", "read": True, "hits": 9, "denylisted": True}],
                      "dropped_denylist": 0, "tagged_denylist": tagged}}
    r.update(over)
    return r


def empty_answer(**over):
    r = {"outcome": "nothing_found", "looked": True, "results": [],
         "coverage": {"remote": "all_read", "engines": [{"id": "vormweb", "outcome": "empty", "read": True, "hits": 0, "denylisted": True}],
                      "dropped_denylist": 0, "tagged_denylist": 0}}
    r.update(over)
    return r


def with_cov(base, **over):
    base["coverage"].update(over)
    return base


def with_engine(base, **over):
    base["coverage"]["engines"][0].update(over)
    return base


class JudgeQuery(unittest.TestCase):
    def test_known_false_the_entry_of_another_engine_is_not_read(self):
        j = sc.judge_query("tor", answer(), EMPTY, "ahmia")
        self.assertFalse(j["good"])
        self.assertFalse(j["tagged"])

    def test_clean_answers_pass(self):
        j = sc.judge_query("tor", answer(), EMPTY, "vormweb")
        self.assertTrue(j["good"] and j["tagged"] and not j["parser_degraded"])
        self.assertEqual(j["facts"]["results_tagged"], 2)
        j = sc.judge_query(EMPTY, empty_answer(), EMPTY, "vormweb")
        self.assertTrue(j["good"] and j["tagged"])

    def test_known_false_engine_not_denylisted(self):
        for v in (False, None, "true", 1):
            j = sc.judge_query("tor", with_engine(answer(), denylisted=v), EMPTY, "vormweb")
            self.assertTrue(j["good"])
            self.assertFalse(j["tagged"], repr(v))
        e = answer()
        del e["coverage"]["engines"][0]["denylisted"]
        self.assertFalse(sc.judge_query("tor", e, EMPTY, "vormweb")["tagged"])

    def test_known_false_something_was_dropped(self):
        self.assertFalse(sc.judge_query("tor", with_cov(answer(), dropped_denylist=1), EMPTY, "vormweb")["tagged"])
        for v in (None, False, "0"):
            self.assertFalse(sc.judge_query("tor", with_cov(answer(), dropped_denylist=v), EMPTY, "vormweb")["tagged"], repr(v))

    def test_known_false_tagged_count_differs_from_the_tagged_rows(self):
        self.assertFalse(sc.judge_query("tor", with_cov(answer(tagged=2), tagged_denylist=3), EMPTY, "vormweb")["tagged"])
        self.assertFalse(sc.judge_query("tor", with_cov(answer(tagged=2), tagged_denylist=1), EMPTY, "vormweb")["tagged"])
        self.assertFalse(sc.judge_query("tor", with_cov(answer(tagged=0), tagged_denylist=1), EMPTY, "vormweb")["tagged"])
        a = answer()
        del a["coverage"]["tagged_denylist"]
        self.assertFalse(sc.judge_query("tor", a, EMPTY, "vormweb")["tagged"])
        # No tagged row and no count at all is not a clean zero.
        e = empty_answer()
        del e["coverage"]["tagged_denylist"]
        self.assertFalse(sc.judge_query(EMPTY, e, EMPTY, "vormweb")["tagged"])

    def test_known_false_missing_or_broken_coverage(self):
        for a in ({"outcome": "results", "results": [{"host": "x"}]},
                  {**answer(), "coverage": None}, {**answer(), "coverage": []}, {**answer(), "coverage": {}},
                  with_cov(answer(), engines=[]), with_cov(answer(), engines=None), with_cov(answer(), engines=["x"]),
                  {}, None, "text"):
            j = sc.judge_query("tor", a, EMPTY, "vormweb")
            self.assertFalse(j["good"], repr(a))
            self.assertFalse(j["tagged"], repr(a))

    def test_known_false_parser_degraded_and_other_engine_outcomes(self):
        j = sc.judge_query("tor", with_engine(answer(), outcome="parser_degraded"), EMPTY, "vormweb")
        self.assertTrue(j["parser_degraded"])
        self.assertFalse(j["good"])
        for o in ("error", "timeout", "empty", None):
            j = sc.judge_query("tor", with_engine(answer(), outcome=o), EMPTY, "vormweb")
            self.assertFalse(j["good"], o)
            self.assertFalse(j["parser_degraded"], o)

    def test_known_false_a_term_with_no_results_and_a_nonsense_term_with_results(self):
        self.assertFalse(sc.judge_query("tor", answer(tagged=0, plain=0), EMPTY, "vormweb")["good"])
        self.assertFalse(sc.judge_query(EMPTY, answer(), EMPTY, "vormweb")["good"])
        self.assertFalse(sc.judge_query(EMPTY, empty_answer(outcome="results"), EMPTY, "vormweb")["good"])
        self.assertFalse(sc.judge_query("tor", empty_answer(), EMPTY, "vormweb")["good"])


class Verdicts(unittest.TestCase):
    def clean(self):
        return [sc.judge_query("tor", answer(), EMPTY, "vormweb"), sc.judge_query(EMPTY, empty_answer(), EMPTY, "vormweb")]

    def test_clean_run_passes_both(self):
        j = self.clean()
        self.assertTrue(sc.markup_checked(j))
        self.assertTrue(sc.all_tagged(j))

    def test_known_false_an_empty_list_is_not_a_pass(self):
        self.assertFalse(sc.markup_checked([]))
        self.assertFalse(sc.all_tagged([]))

    def test_known_false_one_bad_query_fails_the_run(self):
        bad_read = sc.judge_query("tor", with_engine(answer(), outcome="parser_degraded"), EMPTY, "vormweb")
        self.assertFalse(sc.markup_checked(self.clean() + [bad_read]))
        self.assertTrue(sc.all_tagged(self.clean() + [bad_read]))
        bad_tag = sc.judge_query("tor", with_engine(answer(), denylisted=False), EMPTY, "vormweb")
        self.assertFalse(sc.all_tagged(self.clean() + [bad_tag]))
        self.assertTrue(sc.markup_checked(self.clean() + [bad_tag]))


if __name__ == "__main__":
    unittest.main()
