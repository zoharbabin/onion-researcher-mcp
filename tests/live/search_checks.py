"""Pure checks for the live `search` scenario (tests/live/live_run.py, `s3_search`). No I/O, no
network, no Docker.

The VormWeb engine is on the abuse denylist and the policy follows the product default (`tag`), so
the server asks it and tags it. Ahmia is not on the list. A check returns facts and flags, never a host. Each one has
known-false cases in tests/live/test_search_checks.py (in `make live-check`): a planted violation
must make it fail.
"""


def _dict(v):
    return v if isinstance(v, dict) else {}


def _int(v):
    # `False == 0` in Python: a bool is not a count.
    return type(v) is int


def judge_query(query, response, empty_term, engine_id):
    """The entry of engine `engine_id` in one `onion_search` answer. Returns `good` (the engine page was read and the answer fits the
    query), `tagged` (the engine says it is on the denylist, nothing was dropped, and the count of
    tagged hosts equals the results that carry the tag), `parser_degraded` and the facts to print."""
    r = _dict(response)
    cov = _dict(r.get("coverage"))
    engines = cov.get("engines")
    entries = [_dict(x) for x in engines] if isinstance(engines, list) else []
    e = next((x for x in entries if x.get("id") == engine_id), {})
    results = r.get("results") if isinstance(r.get("results"), list) else []
    rows_tagged = sum(1 for x in results if _dict(x).get("denylisted") is True)
    outcome = e.get("outcome")
    if query == empty_term:
        good = outcome == "empty" and r.get("outcome") == "nothing_found"
    else:
        good = outcome == "ok" and len(results) > 0
    tagged = (e.get("denylisted") is True and _int(cov.get("dropped_denylist"))
              and cov.get("dropped_denylist") == 0 and _int(cov.get("tagged_denylist"))
              and cov.get("tagged_denylist") == rows_tagged)
    facts = dict(outcome=r.get("outcome"), looked=r.get("looked"), remote=cov.get("remote"),
                 engine_outcome=outcome, engine_reason=e.get("reason"), engine_read=e.get("read"),
                 hits=e.get("hits"), dropped=e.get("dropped"), results=len(results),
                 warnings=r.get("warnings", []), engine_ms=e.get("elapsed_ms"),
                 engine_denylisted=e.get("denylisted"), dropped_denylist=cov.get("dropped_denylist"),
                 tagged_denylist=cov.get("tagged_denylist"), results_tagged=rows_tagged)
    return {"good": bool(good), "tagged": bool(tagged), "parser_degraded": outcome == "parser_degraded",
            "facts": facts}


def markup_checked(judged):
    """The markup was seen on the onion service: at least one query, and every one was read."""
    return bool(judged) and all(j["good"] for j in judged)


def all_tagged(judged):
    """At least one query, and every one came back tagged as denylisted."""
    return bool(judged) and all(j["tagged"] for j in judged)
