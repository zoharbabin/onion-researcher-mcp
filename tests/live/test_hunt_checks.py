#!/usr/bin/env python3
"""Offline tests for tests/live/hunt_checks.py and the guards of the hunt scenarios. No Tor, no
Docker. Part of `make verify` (make live-check).

Run: python3 -I tests/live/test_hunt_checks.py

Each checker is shown to PASS clean input and to FAIL a planted violation (known-false cases), so
a live run cannot pass because a checker is blind. Addresses are generated (valid shape, no
service). Names and terms are made up.
"""
import base64
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


hc = load("hunt_checks", "hunt_checks.py")
hl = load("hunt_live", "hunt_live.py")
lr = load("live_run", "live_run.py")


def v3():
    pub = secrets.token_bytes(32)
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion"


TERMS = ["Quenby Brand " + secrets.token_hex(2), "Jane Zq" + secrets.token_hex(3)]
CLEAN_AUDIT = ('{"seq":3,"prev":"' + "0" * 64 + '","t":1,"session":"ab","kind":"tool_call","tool":"onion_hunt",'
               '"mode":"strict","host":"45ed6f8de8e1e240","status":"fetched","bytes":10,'
               '"hunt":{"mode":"brand_exposure","engagement":"eng-live-001","subject":"subj-brand"}}\n'
               "onion-researcher-mcp: starting (policy mode strict, allowlist size 1)\n")


class LeakScan(unittest.TestCase):
    def test_clean_trail_passes(self):
        ok, facts = hc.scan_log("t", CLEAN_AUDIT, TERMS)
        self.assertTrue(ok, facts)
        self.assertEqual(facts["hits"], [])

    def test_known_false_each_planted_violation_fails_and_the_report_holds_no_text(self):
        addr = v3()
        planted = {
            "address": f"{CLEAN_AUDIT}x host {addr[:-6]} y\n",
            "onion_name": f"{CLEAN_AUDIT}saw abc.onion here\n",
            "domain": f"{CLEAN_AUDIT}see www.torproject.org\n",
            "url": f"{CLEAN_AUDIT}GET http://example.test/\n",
            "word_tor": f"{CLEAN_AUDIT}the Tor network\n",
            "term:0": f"{CLEAN_AUDIT}looking for {TERMS[0].upper()}\n",
            "term:1": f"{CLEAN_AUDIT}person {TERMS[1].replace(' ', '')} found\n",
        }
        for want, text in planted.items():
            ok, facts = hc.scan_log("t", text, TERMS)
            self.assertFalse(ok, want)
            self.assertIn(want, facts["hits"])
            blob = json.dumps(facts)
            self.assertNotIn(addr[:20], blob)
            for t in TERMS:
                self.assertNotIn(t, blob)

    def test_known_false_an_empty_log_proves_nothing(self):
        for text in ("", "\n\n  \n"):
            ok, facts = hc.scan_log("t", text, TERMS)
            self.assertFalse(ok)
            self.assertEqual(facts["hits"], ["empty_log"])

    def test_arti_log_may_say_tor_but_not_an_address(self):
        ok, _ = hc.scan_log("arti", "Bootstrapped 100%: Tor is ready\n", TERMS, tor_word=False)
        self.assertTrue(ok)
        ok, facts = hc.scan_log("arti", f"connect {v3()}\n", TERMS, tor_word=False)
        self.assertFalse(ok)
        self.assertIn("address", facts["hits"])


class ZeroDial(unittest.TestCase):
    SRC, DST = "10.199.78.3", "10.199.78.2"
    SYN = "12:00:00.000001 IP 10.199.78.3.40000 > 10.199.78.2.9150: tcp 0\n"
    OTHER = ("12:00:00.1 IP 10.199.78.2.9150 > 10.199.78.3.40000: tcp 0\n"      # the reply
             "12:00:00.2 IP 10.199.78.3.40001 > 10.199.78.2.9999: tcp 0\n"       # another port
             "12:00:00.3 IP 10.199.78.9.40001 > 10.199.78.2.9150: tcp 0\n")      # another sender

    def test_counts_only_dials_from_net_to_the_proxy_port(self):
        self.assertEqual(hc.count_dials("tcpdump: listening on br-x\n" + self.OTHER, self.SRC, self.DST, 9150), 0)
        self.assertEqual(hc.count_dials(self.SYN * 3 + self.OTHER, self.SRC, self.DST, 9150), 3)

    def test_no_traffic_and_no_dialed_source_passes(self):
        self.assertTrue(hc.zero_dial(0, 0)[0])

    def test_known_false_one_connection_fails(self):
        syns = hc.count_dials(self.SYN, self.SRC, self.DST, 9150)
        ok, facts = hc.zero_dial(syns, 0)
        self.assertFalse(ok)
        self.assertEqual(facts["syn_to_proxy"], 1)

    def test_known_false_a_dialed_source_in_the_audit_trail_fails_even_with_no_capture(self):
        lines = hc.audit_lines(CLEAN_AUDIT)
        self.assertEqual(len(hc.dialed(lines)), 1)
        ok, facts = hc.zero_dial(0, len(hc.dialed(lines)))
        self.assertFalse(ok)
        self.assertEqual(facts["audit_dialed_sources"], 1)

    def test_a_refused_source_line_is_not_a_dial(self):
        for status in ("refused_denylist", "refused_policy", "approval_required"):
            line = CLEAN_AUDIT.replace('"status":"fetched"', f'"status":"{status}"')
            lines = hc.audit_lines(line)
            self.assertEqual(len(hc.source_fetch_lines(lines)), 1)
            self.assertEqual(hc.dialed(lines), [])

    def test_the_detail_lines_of_a_hunt_are_not_more_sources(self):
        detail = "".join(
            '{"seq":%d,"prev":"%s","t":1,"session":"ab","kind":"%s","tool":"onion_hunt","mode":"strict",'
            '"host":"45ed6f8de8e1e240","hunt":{"mode":"brand_exposure","engagement":"eng-live-001",'
            '"subject":"subj-brand"}}\n' % (n, "0" * 64, kind)
            for n, kind in ((4, "hunt_source"), (5, "hunt_finding"), (6, "hunt_finding")))
        lines = hc.audit_lines(CLEAN_AUDIT + detail)
        self.assertEqual(len(lines), 4)
        self.assertEqual(len(hc.source_fetch_lines(lines)), 1)
        self.assertEqual(len(hc.dialed(lines)), 1)

    def test_the_servers_own_canary_check_is_allowed_one_connection_and_no_more(self):
        self.assertTrue(hc.zero_dial(1, 0, canary_ran=True)[0])
        self.assertFalse(hc.zero_dial(2, 0, canary_ran=True)[0])
        self.assertFalse(hc.zero_dial(1, 0, canary_ran=False)[0])

    def test_canary_ran_only_when_its_age_reset(self):
        self.assertFalse(hc.canary_ran(10, 16, 6))   # it aged by the time that passed
        self.assertTrue(hc.canary_ran(10, 2, 6))     # it was checked again inside the window

    def test_since_skips_earlier_lines(self):
        lines = hc.audit_lines(CLEAN_AUDIT)
        self.assertEqual(hc.source_fetch_lines(lines, since=1), [])

    def test_capture_ready_needs_the_listening_line(self):
        self.assertFalse(hc.capture_ready(""))
        self.assertTrue(hc.capture_ready("tcpdump: listening on br-1, link-type EN10MB"))


def frame(src, dst, sport, dport, payload=b"", flags=0x18, tcp_options=b"", pad=b"\x00", ip_options=b""):
    """One Ethernet, IPv4 and TCP frame (checksums are not set). A frame under 60 bytes is padded
    with `pad`, as the NIC does. `pad` can be made to look like payload."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, (5 + len(tcp_options) // 4) << 4, flags, 4096, 0, 0)
    tcp += tcp_options + payload
    ihl = 5 + len(ip_options) // 4
    ip = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(tcp), 1, 0, 64, 6, 0,
                     bytes(int(x) for x in src.split(".")), bytes(int(x) for x in dst.split(".")))
    raw = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + ip_options + tcp
    return raw + pad * max(0, 60 - len(raw))


def pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(f), len(f)) + f
    return out


def connect_request(host=b"abc.onion", port=80):
    return bytes([5, 1, 0, 3, len(host)]) + host + struct.pack("!H", port)


class DialFilter(unittest.TestCase):
    """The real BPF filter of a capture window, run by `tcpdump -r` on a hand-made capture. It
    counts the SOCKS5 CONNECT requests of `net` to the proxy and nothing else. The health check of
    `net` opens its own connection to the proxy from the same address: that one must not count."""
    NET, ARTI, OTHER = "10.199.78.3", "10.199.78.2", "10.199.78.9"
    P = 9150

    def setUp(self):
        # A run on a laptop without tcpdump skips these tests, loudly. In CI (the `CI` variable is
        # set) a missing tcpdump is a failure: a skipped gate is not a pass.
        if shutil.which("tcpdump"):
            return
        if os.environ.get("CI"):
            self.fail("tcpdump is missing and CI is set: the capture filter would go untested")
        sys.stderr.write("\nWARNING: tcpdump is not installed, so the capture filter test is SKIPPED (not a pass)\n")
        self.skipTest("tcpdump is not installed")

    def count(self, frames):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "w.pcap")
            with open(path, "wb") as f:
                f.write(pcap(frames))
            r = subprocess.run(["tcpdump", "-nn", "-q", "-r", path, hc.dial_filter(self.NET)],
                               capture_output=True, text=True, check=True)
        return hc.count_dials(r.stdout, self.NET, self.ARTI, self.P)

    def health_check(self, sport=41000):
        """What `net-check` makes `net` send: SYN, a greeting that offers no authentication, FIN.
        The frame is padded with 0x03, so a filter that did not look at the payload length would
        read the padding as the fourth byte of a CONNECT."""
        f = frame
        return [f(self.NET, self.ARTI, sport, self.P, flags=0x02),
                f(self.NET, self.ARTI, sport, self.P, b"\x05\x01\x00", pad=b"\x03"),
                f(self.NET, self.ARTI, sport, self.P, flags=0x11)]

    def dial(self, sport=42000, host=b"abc.onion", tcp_options=b""):
        """What a real dial sends: SYN, a greeting that offers user and password, the credentials
        and the CONNECT request."""
        f = frame
        return [f(self.NET, self.ARTI, sport, self.P, flags=0x02),
                f(self.NET, self.ARTI, sport, self.P, b"\x05\x01\x02", pad=b"\x03"),
                f(self.NET, self.ARTI, sport, self.P, b"\x01\x04user\x04pass", pad=b"\x03"),
                f(self.NET, self.ARTI, sport, self.P, connect_request(host), tcp_options=tcp_options)]

    def test_a_window_with_only_the_health_check_is_zero_dials(self):
        n = self.count(self.health_check())
        self.assertEqual(n, 0)
        ok, facts = hc.zero_dial(n, 0)
        self.assertTrue(ok, facts)

    def test_known_false_one_real_dial_is_counted_and_fails_zero_dial(self):
        n = self.count(self.dial())
        self.assertEqual(n, 1)
        ok, facts = hc.zero_dial(n, 0)
        self.assertFalse(ok)
        self.assertEqual(facts["syn_to_proxy"], 1)

    def test_known_false_a_real_dial_next_to_a_health_check_is_still_one(self):
        both = self.health_check(41001) + self.dial() + self.health_check(41002)
        self.assertEqual(self.count(both), 1)
        # The dial count of a read is exact: two dials are two, a health check adds nothing.
        self.assertEqual(self.count(self.dial(42001) + self.health_check() + self.dial(42002)), 2)

    def test_a_dial_is_counted_with_tcp_and_ip_options_and_a_long_name(self):
        self.assertEqual(self.count(self.dial(tcp_options=b"\x01\x01\x08\x0a" + b"\x00" * 8)), 1)
        self.assertEqual(self.count([frame(self.NET, self.ARTI, 43000, self.P, connect_request(b"a" * 62 + b".onion"),
                                           ip_options=b"\x01\x01\x01\x00")]), 1)

    def test_ip_options_with_a_short_padded_payload_are_not_a_dial(self):
        # The IP header is 24 bytes here. A filter that assumed 20 would read the padding as payload.
        # A greeting, padded with the first bytes of a CONNECT, must not match; a real CONNECT must.
        greeting = frame(self.NET, self.ARTI, 45000, self.P, b"\x05\x01\x00", pad=b"\x03", ip_options=b"\x01\x01\x01\x00")
        self.assertEqual(self.count([greeting]), 0)
        pad_like_connect = frame(self.NET, self.ARTI, 45001, self.P, b"\x05\x01\x00", pad=b"\x05\x01\x00\x03",
                                 ip_options=b"\x01\x01\x01\x00")
        self.assertEqual(self.count([pad_like_connect]), 0)
        # A 5 byte payload that starts like a CONNECT is too short to be one. With the IP options
        # counted as payload it would reach 8 bytes and match.
        short = frame(self.NET, self.ARTI, 45003, self.P, b"\x05\x01\x00\x03\x07", ip_options=b"\x01\x01\x01\x00")
        self.assertEqual(self.count([short]), 0)
        real = frame(self.NET, self.ARTI, 45002, self.P, connect_request(b"a.onion"), ip_options=b"\x01\x01\x01\x00")
        self.assertEqual(self.count([real]), 1)

    def test_known_false_other_senders_ports_and_replies_do_not_count(self):
        c = connect_request()
        self.assertEqual(self.count([frame(self.OTHER, self.ARTI, 44000, self.P, c)]), 0)
        self.assertEqual(self.count([frame(self.NET, self.ARTI, 44000, 9999, c)]), 0)
        self.assertEqual(self.count([frame(self.ARTI, self.NET, self.P, 44000, c)]), 0)
        self.assertEqual(self.count([frame(self.NET, self.ARTI, 44000, self.P, c[:7])]), 0)  # too short to be one
        self.assertEqual(self.count([frame(self.NET, self.ARTI, 44000, self.P, b"\x05\x01\x00\x01" + b"\x00" * 6)]), 0)


class ResourceList(unittest.TestCase):
    """`resources/list` is the constant list of three static documents (crates/server/src/resources.rs)."""

    @staticmethod
    def static():
        return [{"uri": u, "name": n, "title": t, "description": "A fixed document.", "mimeType": "text/markdown",
                 "size": 1200 + i, "annotations": {"audience": ["assistant"], "priority": 0.5}}
                for i, (u, n, t) in enumerate([("onion://workflow", "workflow", "Workflow and tool choice"),
                                               ("onion://reasons", "result_codes", "Result codes and what to do"),
                                               ("onion://limits", "limits", "Budgets, deadlines and size limits")])]

    def test_the_constant_list_passes_also_against_the_list_read_before(self):
        self.assertEqual(hc.resource_list_problems(self.static()), [])
        self.assertEqual(hc.resource_list_problems(self.static(), self.static()), [])

    def test_known_false_each_wrong_list_fails(self):
        base = self.static()
        evidence = {**base[0], "uri": "onion-evidence://" + "0" * 32}
        cases = {
            "one entry (the old count)": (base[:1], "not_the_static_list"),
            "two entries": (base[:2], "not_the_static_list"),
            "a fourth entry": (base + [evidence], "not_the_static_list"),
            "a replaced uri": ([evidence] + base[1:], "not_the_static_list"),
            "another order": (base[::-1], "not_the_static_list"),
            "empty": ([], "not_the_static_list"),
            "an extra key": ([{**base[0], "icons": []}] + base[1:], "unexpected_entry_shape"),
            "another mime type": ([{**base[0], "mimeType": "text/html"}] + base[1:], "unexpected_entry_shape"),
            "an address in a description": ([{**base[0], "description": "see " + v3()}] + base[1:], "host_or_evidence_uri"),
            "a bare address in a description": ([{**base[0], "description": "see " + v3()[:-6]}] + base[1:],
                                                "host_or_evidence_uri"),
            "a non-list": ({"resources": base}, "not_a_list"),
            "an entry that is not an object": (base[:2] + ["onion://limits"], "not_the_static_list"),
        }
        for label, (listed, code) in cases.items():
            self.assertIn(code, hc.resource_list_problems(listed), label)

    def test_known_false_a_list_that_changed_after_a_fetch_fails(self):
        after = self.static()
        after[1] = {**after[1], "size": after[1]["size"] + 1}
        self.assertEqual(hc.resource_list_problems(after, self.static()), ["list_changed"])


class InvalidArguments(unittest.TestCase):
    """The documented answer to bad arguments (docs/tool-reference.md): an error result with text only."""

    @staticmethod
    def answer(**over):
        body = {"status": "invalid_arguments", "reason": "invalid_arguments",
                "detail": "unknown argument", "retryable": False, "next_step": "fix_arguments"}
        body.update(over)
        return {"jsonrpc": "2.0", "id": 3,
                "result": {"isError": True, "content": [{"type": "text", "text": json.dumps(body)}]}}

    def parts(self, resp):
        fields, problems = hc.invalid_arguments_parts(resp)
        return fields, problems

    def test_the_documented_shape_passes_and_is_returned_as_fields(self):
        fields, problems = self.parts(self.answer())
        self.assertEqual(problems, [])
        self.assertEqual(fields["detail"], "unknown argument")
        result = {"is_error": True, "shape_problems": problems, **fields}
        self.assertTrue(hc.invalid_arguments_ok(result, "unknown argument", ("Quenby",)))

    def test_known_false_each_deviation_is_a_problem(self):
        cases = {}
        no_error = self.answer(); no_error["result"]["isError"] = False
        cases["not an error result"] = (no_error, "not_an_error_result")
        structured = self.answer(); structured["result"]["structuredContent"] = {"status": "invalid_arguments"}
        cases["structured content"] = (structured, "has_structured_content")
        two = self.answer(); two["result"]["content"].append({"type": "text", "text": "{}"})
        cases["two blocks"] = (two, "not_one_text_block")
        image = self.answer(); image["result"]["content"][0]["type"] = "image"
        cases["not a text block"] = (image, "not_one_text_block")
        notjson = self.answer(); notjson["result"]["content"][0]["text"] = "bad arguments"
        cases["text is not json"] = (notjson, "text_is_not_json")
        cases["a list"] = ({"result": {"isError": True, "content": [{"type": "text", "text": "[1]"}]}},
                           "text_is_not_an_object")
        cases["an extra key"] = (self.answer(extra=1), "keys")
        cases["another status"] = (self.answer(status="refused_scope"), "status_or_reason")
        cases["another reason"] = (self.answer(reason="host_not_allowed"), "status_or_reason")
        cases["retryable"] = (self.answer(retryable=True), "retryable")
        cases["next step"] = (self.answer(next_step="stop"), "next_step")
        cases["empty detail"] = (self.answer(detail=""), "detail")
        for label, (resp, code) in cases.items():
            self.assertIn(code, self.parts(resp)[1], label)
        # A JSON-RPC error is not this answer: the old -32602 shape fails.
        rpc = {"jsonrpc": "2.0", "id": 3, "error": {"code": -32602, "message": "x"}}
        self.assertEqual(self.parts(rpc), (None, ["protocol_error"]))
        self.assertEqual(self.parts({"jsonrpc": "2.0", "id": 3}), (None, ["no_result"]))

    def test_known_false_the_detail_must_start_as_expected_and_repeat_nothing(self):
        def verdict(detail, start="unknown argument"):
            fields, problems = self.parts(self.answer(detail=detail))
            return hc.invalid_arguments_ok({"is_error": True, "shape_problems": problems, **fields}, start, ("Quenby Brand",))
        self.assertTrue(verdict("unknown argument"))
        self.assertFalse(verdict("mode must be one of the hunt modes named in the tool description"))
        # The expected text inside the detail, but not at its start, is not the fixed detail.
        self.assertFalse(verdict("note: unknown argument"))
        self.assertFalse(verdict(" unknown argument"))
        self.assertFalse(verdict("unknown argument: Quenby Brand"))
        self.assertFalse(verdict("unknown argument " + v3()))
        self.assertFalse(verdict("unknown argument http://example.test/"))
        self.assertFalse(verdict("unknown argument torproject"))
        # A typed refusal (with a result, no problems list) and a rpc error are not this answer.
        self.assertFalse(hc.invalid_arguments_ok({"is_error": True, "status": "refused_scope"}, "unknown argument"))
        self.assertFalse(hc.invalid_arguments_ok({"rpc_error": {"code": -32602}}, "unknown argument"))
        self.assertFalse(hc.invalid_arguments_ok({"is_error": True, "shape_problems": ["keys"], "detail": "unknown argument"},
                                                 "unknown argument"))

    def test_the_hunt_helper_turns_a_text_only_answer_into_its_fields(self):
        class Session:
            def __init__(self, resp):
                self.resp = resp

            def request(self, method, params, timeout=0):
                return self.resp

        r, _ = hl.hunt(Session(self.answer()), {"mode": "x"})
        self.assertEqual((r["is_error"], r["status"], r["shape_problems"]), (True, "invalid_arguments", []))
        r, _ = hl.hunt(Session({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "m"}}), {})
        self.assertEqual(r["rpc_error"]["code"], -32602)
        # A typed result still comes back as before.
        typed = {"result": {"isError": True, "content": [], "structuredContent": {"status": "refused_scope",
                                                                                  "reason": "mode_not_allowed"}}}
        r, _ = hl.hunt(Session(typed), {})
        self.assertEqual((r["is_error"], r["status"], r["reason"]), (True, "refused_scope", "mode_not_allowed"))
        # A typed refusal that lost its structured part is a shape problem, not a crash.
        r, _ = hl.hunt(Session({"result": {"isError": True, "content": []}}), {})
        self.assertIn("not_one_text_block", r["shape_problems"])


class SealedAndExcerpt(unittest.TestCase):
    PAGE = ("We believe everyone should be able to explore the internet with privacy and we defend "
            "your rights online through free software and open networks")

    def finding(self, text="", tags="", extra=None):
        f = {"id": "x", "mode": "m", "engagement_id": "e", "subject_id": "s", "source": {"host": "h", "tags": tags},
             "match": {}, "excerpt": {"text": text}, "occurrences": 1, "first_seen": 1, "content_hash": "c",
             "checks": {}, "claim_assessment": None, "tlp": "amber", "suggested_severity": "info",
             "next_check": "n"}
        f.update(extra or {})
        return f

    def test_sealed_result_without_text_passes(self):
        r = {"output": "sealed", "findings": [self.finding()]}
        self.assertEqual(hc.sealed_problems(r), [])
        self.assertEqual(hc.network_text_in(json.dumps(r), self.PAGE, 3), 0)

    def test_known_false_sealed_result_with_network_text_fails(self):
        for r, want in (
            ({"output": "sealed", "findings": [self.finding("explore the internet with privacy")]}, "excerpt_text"),
            ({"output": "sealed", "findings": [self.finding(tags="leak-site")]}, "tags"),
            ({"output": "sealed", "findings": [self.finding(extra={"source": {"host": "h", "tags": "", "final_host": v3()}})]}, "final_host"),
            ({"output": "sealed", "findings": [self.finding(extra={"title": "x"})]}, "unknown_key"),
            ({"output": "text", "findings": [self.finding()]}, "not_sealed"),
        ):
            self.assertIn(want, hc.sealed_problems(r))

    def test_known_false_page_words_anywhere_in_the_result_are_counted(self):
        r = {"output": "sealed", "findings": [], "note": "we defend your rights online through free software"}
        self.assertGreater(hc.network_text_in(json.dumps(r), self.PAGE, 3), 0)

    def test_clean_excerpt_passes(self):
        self.assertEqual(hc.excerpt_problems("We are the Tor Project, a nonprofit.\n\n## About"), [])

    def test_known_false_each_unclean_excerpt_fails(self):
        for text, want in (
            ("x" * 281, "too_long"),
            ("<script>x</script>", "markup"),
            ("see https://example.test/", "link"),
            ("[click](http://example.test)", "link"),
            (f"go to {v3()}", "address"),
            ("a\u200bb", "control_char"),
            ("a\x1bb", "control_char"),
            ("<<<UNTRUSTED_CONTENT nonce=1 source=excerpt>>>", "frame_marker"),
        ):
            self.assertIn(want, hc.excerpt_problems(text), text)


class Frame(unittest.TestCase):
    NONCE = "5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a"
    OTHER = "00000000000000000000000000000000"

    def framed(self, body, nonce=None):
        n = nonce or self.NONCE
        return f"<<<UNTRUSTED_CONTENT nonce={n} source=excerpt>>>\n{body}\n<<<END_UNTRUSTED_CONTENT nonce={n}>>>"

    def finding(self, text, withheld=False):
        return {"excerpt": {"text": text, "withheld": withheld, "redacted": True}}

    def test_one_block_is_unframed(self):
        self.assertEqual(hc.unframe(self.framed("Hello there")), (self.NONCE, "Hello there"))
        self.assertEqual(hc.unframe(self.framed("two\nlines")), (self.NONCE, "two\nlines"))

    def test_known_false_text_that_is_not_one_block_is_refused(self):
        for text in (
            "plain text",
            "",
            self.framed("x") + " after",
            "before " + self.framed("x"),
            self.framed("x").replace("nonce=" + self.NONCE + ">>>", "nonce=" + self.OTHER + ">>>", 1),
            self.framed("a <<<END_UNTRUSTED_CONTENT nonce=" + self.NONCE + ">>> b"),
            self.framed("a >>> b"),
            self.framed("x", "ABCDEF0123456789ABCDEF0123456789"),
            self.framed("x", self.NONCE[:31]),
            # The code must be `excerpt`: another code, one outside the set and none are no excerpt block.
            self.framed("x").replace("source=excerpt", "source=catalog_tags"),
            self.framed("x").replace("source=excerpt", "source=system"),
            self.framed("x").replace(" source=excerpt", ""),
        ):
            self.assertIsNone(hc.unframe(text), text)

    def test_every_page_text_excerpt_must_be_framed_with_one_nonce(self):
        ok = [self.finding(self.framed("a")), self.finding(self.framed("b")),
              self.finding("[withheld: injection signal]", True), self.finding("")]
        self.assertEqual(hc.excerpt_frame_problems(ok), [])
        self.assertIn("not_framed", hc.excerpt_frame_problems(ok + [self.finding("plain page text")]))
        self.assertIn("several_nonces", hc.excerpt_frame_problems(
            ok + [self.finding(self.framed("c", self.OTHER))]))


class Guards(unittest.TestCase):
    def test_policy_refuses_an_address_that_is_neither_pinned_nor_the_denylisted_service(self):
        with self.assertRaises(ValueError):
            lr.policy("strict", [v3()])
        lr.DENIED_TP_ADDRS.clear()
        addr = v3()
        with self.assertRaises(ValueError):
            lr.policy("strict", [addr])
        lr.DENIED_TP_ADDRS.add(addr)
        try:
            self.assertIn(addr, lr.policy("strict", [addr]))
        finally:
            lr.DENIED_TP_ADDRS.clear()

    def test_denied_tor_project_picks_only_unpinned_listed_services_that_are_on_the_snapshot(self):
        pinned_name, pinned_addr = next(iter(lr.PINS.items()))
        fake = v3()
        real = lr.denylist_md5s
        lr.denylist_md5s = lambda: {hashlib.md5(fake.encode()).hexdigest(), hashlib.md5(pinned_addr.encode()).hexdigest()}
        try:
            listed = {pinned_name: pinned_addr, "gone.torproject.org": fake, "other.torproject.org": v3()}
            self.assertEqual(lr.denied_tor_project(listed, lr.PINS), {"gone.torproject.org": fake})
        finally:
            lr.denylist_md5s = real

    def test_engagement_files_are_valid_toml_shaped(self):
        for kind in ("active", "expired", "future"):
            t = hl.engagement(["brand_exposure"], [{"id": "subj-a", "kind": "brand", "names": ["Quenby"]}], kind)
            self.assertIn('modes = ["brand_exposure"]', t)
            self.assertRegex(t, r"starts = \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n")
        self.assertIn("2020-01-01T00:00:00Z", hl.engagement(["x"], [], "expired"))

    def test_memory_numbers_parse(self):
        self.assertEqual(hl.mib("3.051MiB"), 3.051)
        self.assertEqual(hl.mib("512KiB"), 0.5)
        self.assertIsNone(hl.mib("n/a"))

    def test_percentile_is_nearest_rank(self):
        self.assertEqual(hc.pctl([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50), 5)
        self.assertEqual(hc.pctl([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95), 10)


class Sandbox(unittest.TestCase):
    def status(self, state="enforced", abi=3, required=False, **extra):
        return {"sandbox": {"landlock": {"state": state, "kernel_abi": abi, "required": required, **extra}}}

    def test_honest_states_pass(self):
        self.assertEqual(hc.sandbox_problems(self.status()), [])
        self.assertEqual(hc.sandbox_problems(self.status("enforced", 7)), [])
        self.assertEqual(hc.sandbox_problems(self.status("unavailable", None)), [])
        self.assertEqual(hc.sandbox_problems(self.status("partial", 1)), [])
        self.assertEqual(hc.sandbox_problems(self.status("failed", None)), [])
        self.assertEqual(hc.sandbox_problems(self.status("not_applied", None)), [])
        self.assertEqual(hc.sandbox_problems(self.status(required=True), required=True), [])

    def test_known_false(self):
        self.assertEqual(hc.sandbox_problems({}), ["no_sandbox_object"])
        self.assertEqual(hc.sandbox_problems({"sandbox": {}}), ["no_sandbox_object"])
        self.assertEqual(hc.sandbox_problems({"sandbox": {"landlock": "enforced"}}), ["no_sandbox_object"])
        self.assertIn("unknown_state", hc.sandbox_problems(self.status("on")))
        self.assertIn("enforced_below_abi_3", hc.sandbox_problems(self.status("enforced", 2)))
        self.assertIn("enforced_below_abi_3", hc.sandbox_problems(self.status("enforced", None)))
        self.assertIn("failed_with_an_abi", hc.sandbox_problems(self.status("failed", 3)))
        self.assertIn("partial_without_abi", hc.sandbox_problems(self.status("partial", None)))
        self.assertIn("required_flag_wrong", hc.sandbox_problems(self.status(required=True)))
        self.assertIn("required_flag_wrong", hc.sandbox_problems(self.status(required=False), required=True))
        self.assertIn("bad_kernel_abi", hc.sandbox_problems(self.status("unavailable", "3")))
        self.assertIn("bad_kernel_abi", hc.sandbox_problems(self.status("partial", True)))
        self.assertIn("unexpected_keys", hc.sandbox_problems(self.status(path="/config")))


NONCE = "a" * 32


def framed(body):
    return f"<<<UNTRUSTED_CONTENT nonce={NONCE} source=excerpt>>>\n{body}\n<<<END_UNTRUSTED_CONTENT nonce={NONCE}>>>"


def finding(mode, body, term="t1", reasons=("exact_case", "word_boundary"), **extra):
    f = {"mode": mode, "match": {"term": term, "reasons": list(reasons)},
         "excerpt": {"text": framed(body), "withheld": False, "redacted": True}, "claim_assessment": None}
    f.update(extra)
    return f


def hunt_result(outcome="nothing_found", complete=True, tried=2, answered=2, failed=0, remote=None, findings=()):
    return {"outcome": outcome, "complete": complete, "is_error": False,
            "coverage": {"verdict": outcome, "remote": remote or ("all_read" if complete else "partly_read"),
                         "engines": [], "sources": {"tried": tried, "answered": answered, "failed": failed}},
            "findings": list(findings), "findings_total": len(findings)}


class NewModes(unittest.TestCase):
    """The checks of the live scenarios J and K (P5-9 batch 3 and the query ladder). Each is shown to
    pass a good input and to fail a planted violation."""

    def test_outcome_problems_known_false(self):
        ok = hunt_result()
        self.assertEqual(hc.hunt_outcome_problems(ok, "nothing_found", True, 2, 2), [])
        cases = {
            "outcome": (hunt_result("partly_read", False), ("nothing_found", True, 2, 2)),
            "complete": (hunt_result("nothing_found", False, remote="partly_read"), ("nothing_found", True, 2, 2)),
            "source_counts": (hunt_result(answered=1, failed=1), ("nothing_found", True, 2, 2)),
            "complete_without_all_read": (hunt_result(remote="partly_read"), ("nothing_found", True, 2, 2)),
            "all_read_but_not_complete": (hunt_result("partly_read", False, remote="all_read"),
                                          ("partly_read", False, 2, 2)),
            "findings_in_nothing_found": ({**ok, "findings_total": 1}, ("nothing_found", True, 2, 2)),
            "results_without_findings": (hunt_result("results", True), ("results", True, 2, 2)),
            "is_error": ({**ok, "is_error": True}, ("nothing_found", True, 2, 2)),
            "engine_in_a_hunt": ({**ok, "coverage": {**ok["coverage"], "engines": [{"id": "x"}]}},
                                 ("nothing_found", True, 2, 2)),
        }
        for want, (r, args) in cases.items():
            self.assertIn(want, hc.hunt_outcome_problems(r, *args), want)
        # An unread link: results that are not complete are a good answer when the scenario says so.
        partial = hunt_result("results", False, findings=[finding("ioc_pivot", "x")])
        self.assertEqual(hc.hunt_outcome_problems(partial, "results", False, 2, 2), [])
        self.assertIn("complete", hc.hunt_outcome_problems(partial, "results", True, 2, 2))
        # A read of nothing is not nothing_found.
        self.assertIn("source_counts", hc.hunt_outcome_problems(hunt_result("nothing_found", True, 2, 0, 2),
                                                                 "nothing_found", True, 2, 2))

    def test_handle_findings_known_false(self):
        good = [finding("actor_profile", "darkfox_77")]
        self.assertEqual(hc.handle_finding_problems(good, "darkfox_77"), [])
        bad = {
            "no_findings": ([], "darkfox_77"),
            "mode": ([finding("ioc_pivot", "darkfox_77")], "darkfox_77"),
            "term_label": ([finding("actor_profile", "darkfox_77", term="darkfox_77")], "darkfox_77"),
            "reason_shape": ([finding("actor_profile", "darkfox_77", reasons=("exact_case", "A b"))], "darkfox_77"),
            "not_exact_case": ([finding("actor_profile", "darkfox_77", reasons=("word_boundary",))], "darkfox_77"),
            "excerpt_is_not_the_handle": ([finding("actor_profile", "sold by darkfox_77 today")], "darkfox_77"),
            "claim_assessment": ([finding("actor_profile", "darkfox_77", claim_assessment={"verdict": "x"})],
                                 "darkfox_77"),
        }
        for want, (fl, handle) in bad.items():
            self.assertIn(want, hc.handle_finding_problems(fl, handle), want)
        # Text that is not framed shows no handle either.
        unframed = finding("actor_profile", "darkfox_77")
        unframed["excerpt"]["text"] = "darkfox_77"
        self.assertIn("excerpt_is_not_the_handle", hc.handle_finding_problems([unframed], "darkfox_77"))
        # The same handle in another letter case is a different handle.
        self.assertIn("excerpt_is_not_the_handle", hc.handle_finding_problems(
            [finding("actor_profile", "DarkFox_77")], "darkfox_77"))

    def test_pivot_findings_known_false(self):
        dom = [finding("ioc_pivot", "see the page about example.org here", reasons=("ioc_domain",))]
        link = [finding("ioc_pivot", "[link target]", reasons=("ioc_link_target", "ioc_onion"))]
        self.assertEqual(hc.pivot_finding_problems(dom, "ioc_domain"), [])
        self.assertEqual(hc.pivot_finding_problems(link, "ioc_onion", link_target=True), [])
        bad = {
            "no_findings": ([], "ioc_domain", False),
            "mode": ([finding("actor_profile", "x", reasons=("ioc_domain",))], "ioc_domain", False),
            "term_label": ([finding("ioc_pivot", "x", term="example.org", reasons=("ioc_domain",))],
                           "ioc_domain", False),
            "reason_missing": (dom, "ioc_email", False),
            "reason_shape": ([finding("ioc_pivot", "x", reasons=("ioc_domain", "Bad Reason"))], "ioc_domain", False),
            "link_target_reason": (link, "ioc_onion", False),
            "link_target_shown": ([finding("ioc_pivot", "http-like target", reasons=("ioc_link_target",
                                                                                  "ioc_onion"))],
                                  "ioc_onion", True),
            "excerpt": ([finding("ioc_pivot", "a link <a href> here", reasons=("ioc_domain",))], "ioc_domain",
                        False),
            "claim_assessment": ([finding("ioc_pivot", "x", reasons=("ioc_domain",),
                                          claim_assessment={"verdict": "x"})], "ioc_domain", False),
        }
        for want, (fl, reason, lt) in bad.items():
            self.assertIn(want, hc.pivot_finding_problems(fl, reason, lt), want)
        # A link target shown in the text of a finding that says it is not a link finding.
        self.assertIn("excerpt", hc.pivot_finding_problems(
            [finding("ioc_pivot", "[link target]", reasons=("ioc_domain",))], "ioc_domain"))

    def test_a_clearnet_name_with_onion_in_it_is_no_address_but_a_real_one_is(self):
        text = "a list: www.onion-router.net and tpa.example.org"
        self.assertIn("address", hc.excerpt_problems(text))
        self.assertEqual(hc.excerpt_problems(text, strict_onion=False), [])
        for planted in ("abc.onion", "see abc.ONION.", "abc.onion/", v3()):
            self.assertIn("address", hc.excerpt_problems(planted, strict_onion=False), planted[:8])
        loose = [finding("ioc_pivot", text, reasons=("ioc_domain",))]
        self.assertEqual(hc.pivot_finding_problems(loose, "ioc_domain"), [])
        shown = [finding("ioc_pivot", "see abc.onion/ here", reasons=("ioc_domain",))]
        self.assertIn("excerpt", hc.pivot_finding_problems(shown, "ioc_domain"))

    def held(self, code="protected_term", hosts=("h1",)):
        return {"outcome": "results", "results": [{"host": h} for h in hosts],
                "coverage": {"remote_skipped": code, "engines_asked": 0, "engines_read": 0, "engines": [],
                             "catalogs": {"searched": 1, "hits": len(hosts)}}}

    def test_search_held_known_false(self):
        self.assertEqual(hc.search_held_problems(self.held(), "protected_term", ["h1"]), [])
        self.assertEqual(hc.search_held_problems(self.held(hosts=()), "protected_term", []), [])
        for want, mutate in {
            "remote_skipped": lambda r: r["coverage"].update(remote_skipped="catalog_answered"),
            "engine_asked": lambda r: r["coverage"].update(engines_asked=1),
            "engine_listed": lambda r: r["coverage"].update(engines=[{"id": "x"}]),
            "engine_read": lambda r: r["coverage"].update(engines_read=1),
            "catalog_answer": lambda r: r.update(results=[]),
            "catalog_not_searched": lambda r: r["coverage"].update(catalogs={"searched": 0}),
        }.items():
            r = self.held()
            mutate(r)
            self.assertIn(want, hc.search_held_problems(r, "protected_term", ["h1"]), want)
        self.assertIn("catalog_answer", hc.search_held_problems(self.held(hosts=("h1", "h2")),
                                                                 "protected_term", ["h1"]))

    def test_search_audit_known_false(self):
        line = {"tool": "onion_search", "reason": "protected_term",
                "search": {"outcome": "results", "results": 1, "catalog_hits": 1, "dropped_denylist": 0,
                           "engines": {}}}
        self.assertEqual(hc.search_audit_problems([line], "protected_term", 1), [])
        plain = {**line, "reason": None}
        self.assertEqual(hc.search_audit_problems([plain], "catalog_answered", 1), [])
        self.assertEqual(hc.search_audit_problems([], "protected_term", 1), ["lines_not_one"])
        self.assertEqual(hc.search_audit_problems([line, line], "protected_term", 1), ["lines_not_one"])
        for want, l, code in [
            ("reason", {**line, "reason": None}, "protected_term"),
            ("reason", {**line, "reason": "catalog_answered"}, "protected_term"),
            ("reason_set", line, "catalog_answered"),
            ("engine_in_audit", {**line, "search": {**line["search"], "engines": {"vormweb": "ok"}}},
             "protected_term"),
            ("results", {**line, "search": {**line["search"], "results": 2}}, "protected_term"),
            ("host_or_query_key", {**line, "query": "zz"}, "protected_term"),
            ("host_or_query_key", {**line, "host": "ab"}, "protected_term"),
        ]:
            self.assertIn(want, hc.search_audit_problems([l], code, 1), want)


class OmgAuditLines(unittest.TestCase):
    """`one_request_per_file`: the call line of an incomplete check is not a second fetch."""

    def fetch(self, status="http_error", reason="http_status"):
        return {"tool": "onion_verify", "status": status, "reason": reason}

    def test_trails_that_pass(self):
        f = self.fetch
        for name, lines, requested in [
            ("complete, three files", [f(), f(), f(), f("fetched", "omg_files")], 3),
            # An incomplete check: the call line copies the first problem, whatever its reason is.
            ("a timeout on the first file", [f("timeout", "connect_deadline"), f("timeout", "connect_deadline")], 1),
            ("a 404 on the first file, the rest not tried", [f(), f()], 1),
            ("the call line has the reason time_budget", [f(), f("http_error", "time_budget")], 1),
            ("the call line has the reason of a file", [f("fetched", "x"), f("fetched", "omg_files")], 1),
        ]:
            self.assertEqual(hc.omg_fetch_line_problems(lines, requested), [], name)

    def test_trails_that_fail(self):
        f = self.fetch
        for name, lines, requested, want in [
            ("a real second fetch line for one file", [f(), f(), f()], 1, "fetch_lines_not_requested"),
            ("a second fetch whose reason looks like a call line", [f(), f("fetched", "omg_files"), f()], 1,
             "fetch_lines_not_requested"),
            ("a file was asked and no fetch line", [f()], 1, "fetch_lines_not_requested"),
            ("fewer lines than files", [f(), f("fetched", "omg_files")], 2, "fetch_lines_not_requested"),
            ("a fetch line with no status", [f(None, None), f()], 1, "fetch_line_without_status"),
            ("no lines at all", [], 1, "no_lines"),
        ]:
            self.assertIn(want, hc.omg_fetch_line_problems(lines, requested), name)


class EvidenceSecondDetail(unittest.TestCase):
    """The result file names the code of a skipped second fetch, and nothing else of it."""

    def test_the_code_of_a_skip_is_kept(self):
        for code in ("call_deadline", "connect_deadline", "http_status", "not_a_page", "time_budget"):
            d = hc.evidence_second_detail({"skipped": code})
            self.assertEqual(d, {"second": ["skipped"], "second_skipped": code})

    def test_a_done_second_fetch_has_no_code(self):
        d = hc.evidence_second_detail({"body_sha256": "ab", "status": 200})
        self.assertEqual(d, {"second": ["body_sha256", "status"], "second_skipped": None})

    def test_known_false_values_are_not_kept(self):
        for bad in ("a" * 41, "has space", "Upper", "x" * 56 + ".onion", "http://host/", "", None, 7, ["a"]):
            self.assertIsNone(hc.evidence_second_detail({"skipped": bad})["second_skipped"], repr(bad))
        for not_a_record in (None, [], "skipped"):
            self.assertEqual(hc.evidence_second_detail(not_a_record), {"second": [], "second_skipped": None})


class DialAttempts(unittest.TestCase):
    """The capture counts one CONNECT for each dial, and the budget charges each dial. A source that
    `net` retried is one audit line with `attempts` above 1."""

    @staticmethod
    def src(attempts, status="fetched", reason=None, tool="onion_hunt"):
        line = {"tool": tool, "host": "h" * 8, "status": status}
        if attempts is not None:
            line["attempts"] = attempts
        if reason:
            line["reason"] = reason
        return line

    def lines(self, *attempts):
        return [self.src(a) for a in attempts]

    def test_syns_are_the_sum_of_attempts(self):
        lines = self.lines(2, 1)
        self.assertEqual(hc.dial_attempts(lines), (3, "attempts"))
        self.assertEqual(len(hc.dialed(lines)), 2)  # source lines stay a separate fact
        self.assertTrue(hc.syn_agrees(3, lines))

    def test_known_false_syns_that_do_not_match_the_attempts(self):
        lines = self.lines(1, 1)
        for syns in (3, 1, 0):
            self.assertFalse(hc.syn_agrees(syns, lines), syns)
        self.assertTrue(hc.syn_agrees(2, lines))
        # a line count is no longer enough once the lines carry `attempts`
        self.assertFalse(hc.syn_agrees(2, self.lines(3, 1)))

    def test_no_capture_agrees(self):
        self.assertTrue(hc.syn_agrees(None, self.lines(2)))

    def test_a_refused_source_adds_no_dial(self):
        lines = [self.src(2), self.src(0, "refused_policy", "not_allowed")]
        self.assertEqual(hc.dial_attempts(lines), (2, "attempts"))
        self.assertTrue(hc.syn_agrees(2, lines))
        self.assertFalse(hc.syn_agrees(3, lines))

    def test_since_skips_older_lines(self):
        lines = self.lines(5, 2)
        self.assertEqual(hc.dial_attempts(lines, 1), (2, "attempts"))

    def test_older_server_falls_back_to_the_line_count(self):
        lines = self.lines(None, None)
        self.assertEqual(hc.dial_attempts(lines), (2, "line_count"))
        self.assertTrue(hc.syn_agrees(2, lines))
        self.assertFalse(hc.syn_agrees(3, lines))

    def test_known_false_bad_attempts_values_never_agree(self):
        for bad in (-1, True, "2", 1.5, None):
            lines = [self.src(1), {**self.src(1), "attempts": bad}]
            n, basis = hc.dial_attempts(lines)
            self.assertEqual(basis, "bad_attempts_value", repr(bad))
            self.assertFalse(hc.syn_agrees(2, lines), repr(bad))
            self.assertIsNone(hc.request_charge(lines), repr(bad))
        mixed = [self.src(1), self.src(None)]
        self.assertEqual(hc.dial_attempts(mixed)[1], "mixed_lines")
        self.assertFalse(hc.syn_agrees(2, mixed))
        self.assertIsNone(hc.request_charge(mixed))

    def test_the_charge_is_each_dial(self):
        lines = [self.src(3), self.src(1, tool="onion_fetch"), self.src(0, "refused_policy", "not_allowed")]
        self.assertEqual(hc.request_charge(lines), 4)

    def test_a_call_stopped_before_its_first_dial_charges_one(self):
        for reason in ("host_breaker_open", "proxy_breaker_open", "deadline"):
            lines = [self.src(2), self.src(0, "service_unreachable", reason)]
            self.assertEqual(hc.request_charge(lines), 3, reason)
            self.assertEqual(hc.dial_attempts(lines)[0], 2, reason)

    def test_known_false_a_refusal_or_a_gate_charges_nothing(self):
        for status, reason in (("refused_policy", "not_allowed"), ("tor_unavailable", "canary_pending"),
                               ("approval_required", "x")):
            self.assertEqual(hc.request_charge([self.src(1), self.src(0, status, reason)]), 1, reason)

    def test_the_plain_old_rule_is_wrong_for_a_retry(self):
        # Six calls, one retried twice: 8 requests, not 6. The old `200 - 6` would fail it.
        lines = self.lines(1, 1, 3, 1, 1, 1)
        self.assertEqual(hc.request_charge(lines), 8)
        self.assertNotEqual(hc.request_charge(lines), 6)

    def test_the_retry_bound_matches_the_rust_constant(self):
        src = open(os.path.join(HERE, "..", "..", "crates", "net", "src", "session.rs")).read()
        self.assertIn(f"pub const MAX_ATTEMPTS: u8 = {hc.MAX_ATTEMPTS};", src)

    def test_attempts_at_the_bound_pass(self):
        # 3 dials for the one URL, and 3 for each of 2 URLs when one hop was followed.
        self.assertEqual(hc.dial_attempts([self.src(3)]), (3, "attempts"))
        line = {**self.src(6), "redirects": 1}
        self.assertEqual(hc.dial_attempts([line]), (6, "attempts"))
        self.assertTrue(hc.syn_agrees(6, [line]))
        self.assertEqual(hc.request_charge([line]), 6)

    def test_known_false_attempts_over_the_bound_fail(self):
        for line in (self.src(4), {**self.src(7), "redirects": 1}, {**self.src(10), "redirects": 2},
                     {**self.src(1), "redirects": -1}, {**self.src(1), "redirects": "1"},
                     {**self.src(1), "redirects": True}):
            lines = [self.src(1), line]
            n, basis = hc.dial_attempts(lines)
            self.assertEqual(basis, "attempts_over_bound", repr(line))
            # the equal count is not enough: the capture saw exactly the attempts, and it still fails
            self.assertFalse(hc.syn_agrees(n, lines), repr(line))
            self.assertIsNone(hc.request_charge(lines), repr(line))

    def test_a_line_without_redirects_is_bound_by_three(self):
        self.assertEqual(hc.dial_attempts([self.src(3)])[1], "attempts")
        self.assertEqual(hc.dial_attempts([self.src(4)])[1], "attempts_over_bound")

    def test_second_fetch_adds_one_url_to_the_bound(self):
        line = self.src(6, tool="onion_fetch")
        self.assertEqual(hc.dial_attempts([line])[1], "attempts_over_bound")
        self.assertEqual(hc.dial_attempts([line], second_fetch=True), (6, "attempts"))
        self.assertEqual(hc.dial_attempts([self.src(7)], second_fetch=True)[1], "attempts_over_bound")

    def test_hunt_source_and_finding_lines_are_not_sources(self):
        lines = [self.src(2), {**self.src(9), "kind": "hunt_source"}, {**self.src(9), "kind": "hunt_finding"}]
        self.assertEqual(hc.dial_attempts(lines), (2, "attempts"))


class PersonRun(unittest.TestCase):
    """hunt_e: a person run asks nothing, and every line of it is tagged person_run."""

    SUB, SHA = "s-0123456789", "ab" * 32

    def line(self, tagged=True, outcome=None, subject=None, sha=None, mode="person_exposure", reason=None):
        hunt = {"mode": mode, "subject": subject or self.SUB, "engagement_sha256": sha or self.SHA}
        if tagged:
            hunt["person_run"] = True
        if outcome:
            hunt["outcome"] = outcome
        line = {"seq": 1, "tool": "onion_hunt", "hunt": hunt}
        if reason:
            line["reason"] = reason
        return line

    def test_the_ask_verdict(self):
        ok = [("results", False), ("nothing_found", False)]
        self.assertEqual(hc.person_run_ask_verdict([], ok), "pass")
        # A canary that could not be read asked nothing: blocked, not a fail.
        self.assertEqual(hc.person_run_ask_verdict([], [("could_not_look", False), ("results", False)]),
                         "blocked")
        # Known-false: a question, an error result, an odd outcome and no run at all fail.
        self.assertEqual(hc.person_run_ask_verdict([{"message": "m"}], ok), "fail")
        self.assertEqual(hc.person_run_ask_verdict([], [("results", True), ("results", False)]), "fail")
        self.assertEqual(hc.person_run_ask_verdict([], [("approval_required", False), ("results", False)]),
                         "fail")
        self.assertEqual(hc.person_run_ask_verdict([], []), "fail")

    def test_the_trail_check(self):
        good = [self.line(outcome="results"), self.line(), self.line(outcome="nothing_found")]
        self.assertEqual(hc.person_run_trail_problems(good, self.SUB, self.SHA, 2), [])
        # Known-false: an untagged person line, a missing run line, another subject or file, a
        # run question line, and a trail with no person line at all.
        bad = good + [self.line(tagged=False)]
        self.assertEqual(hc.person_run_trail_problems(bad, self.SUB, self.SHA, 2), ["untagged"])
        self.assertEqual(hc.person_run_trail_problems(good[:2], self.SUB, self.SHA, 2), ["run_lines"])
        self.assertEqual(hc.person_run_trail_problems(good, "s-9999999999", self.SHA, 2),
                         ["wrong_subject_or_file"])
        self.assertEqual(hc.person_run_trail_problems(good, self.SUB, "cd" * 32, 2),
                         ["wrong_subject_or_file"])
        asked = good + [{"seq": 2, "tool": "onion_hunt", "reason": "run_approval_asked"}]
        self.assertEqual(hc.person_run_trail_problems(asked, self.SUB, self.SHA, 2), ["run_question"])
        other = [self.line(mode="brand_exposure", outcome="results")] * 2
        self.assertEqual(hc.person_run_trail_problems(other, self.SUB, self.SHA, 2), ["run_lines"])
        self.assertEqual(hc.person_run_trail_problems([], self.SUB, self.SHA, 2), ["run_lines"])


class EvidenceRecordVerdict(unittest.TestCase):
    """A skipped second fetch with `call_deadline` is the product under a slow network: blocked."""

    ONE = {"body_sha256": "ab", "text_sha256": "cd"}

    def verdict(self, second, status="fetched", signed="sig", one=None, text="cd"):
        return hc.evidence_record_verdict(status, signed, self.ONE if one is None else one, second, text)

    def test_both_fetches_pass(self):
        self.assertEqual(self.verdict({"body_sha256": "ef"}), "pass")

    def test_call_deadline_is_blocked(self):
        self.assertEqual(self.verdict({"skipped": "call_deadline"}), "blocked")

    def test_known_false_any_other_skip_is_a_fail(self):
        for code in ("connect_deadline", "http_status", "not_a_page", "time_budget", "", None, 7, "Call_Deadline"):
            self.assertEqual(self.verdict({"skipped": code}), "fail", repr(code))
        for second in ({}, None, [], {"status": 200}):
            self.assertEqual(self.verdict(second), "fail", repr(second))

    def test_known_false_call_deadline_with_a_broken_record_is_a_fail(self):
        skip = {"skipped": "call_deadline"}
        self.assertEqual(self.verdict(skip, signed=None), "fail")
        self.assertEqual(self.verdict(skip, signed=""), "fail")
        self.assertEqual(self.verdict(skip, status="timeout"), "fail")
        self.assertEqual(self.verdict(skip, one={"text_sha256": "cd"}), "fail")
        self.assertEqual(self.verdict(skip, text="other"), "fail")
        self.assertEqual(self.verdict({"body_sha256": "ef"}, signed=None), "fail")

    def test_only_that_reason_is_an_expected_blocked_row(self):
        row = {"scenario": "evidence", "check": "record_has_both_fetches_and_a_signature", "status": "blocked"}
        self.assertTrue(lr.expected_blocked({**row, "second_skipped": "call_deadline"}))
        for code in ("http_status", None, "connect_deadline"):
            self.assertFalse(lr.expected_blocked({**row, "second_skipped": code}), repr(code))
        self.assertFalse(lr.expected_blocked({**row, "check": "two_fetches_agree", "second_skipped": "call_deadline"}))


class FetchHeld(unittest.TestCase):
    """Scenario L: what a held `onion_fetch` looks like in the result and in the audit line."""

    TERMS = ["zqhoneyab12cd", "Zvab12cd", "Quincy Zvab12cd", "quincunxab12cd"]
    CODE = "protected_term"

    def result(self, **over):
        e = {"status": "refused_outbound_secret", "reason": self.CODE, "retryable": False,
             "url": f"http://{v3()}:80/", "detail": "The request looks like it carries a secret or a protected term."}
        e.update(over)
        return {"results": [e], "budget": {"requests_left": 200}}

    def line(self, **over):
        l = {"seq": 4, "prev": "0" * 64, "t": 1, "session": "ab", "kind": "tool_call", "tool": "onion_fetch",
             "mode": "strict", "host": "45ed6f8de8e1e240", "status": "refused_outbound_secret", "reason": self.CODE}
        l.update(over)
        return l

    def test_a_held_result_and_line_pass(self):
        self.assertEqual(hc.fetch_held_problems(self.result(), self.CODE, self.TERMS), [])
        self.assertEqual(hc.fetch_audit_problems([self.line()], self.CODE, self.TERMS), [])
        no_host = self.line()
        del no_host["host"]
        self.assertEqual(hc.fetch_audit_problems([no_host], self.CODE, self.TERMS), [])

    def test_a_result_that_is_not_a_hold_fails(self):
        a = f"http://{v3()}:80/"
        for want, r in [
            ("status", self.result(status="fetched")),
            ("status", self.result(status="refused_policy")),
            ("reason", self.result(reason="engagement_invalid")),
            ("reason", self.result(reason=None)),
            ("retryable", self.result(retryable=True)),
            ("page_in_result", self.result(content="<<<UNTRUSTED_CONTENT")),
            ("page_in_result", self.result(http_status=200)),
            ("url_not_origin", self.result(url=a + "people/page")),
            ("url_not_origin", self.result(url=a + "?q=x")),
            ("url_not_origin", self.result(url="")),
            ("term_in_result", self.result(detail="no hit for quincy zvab12cd here")),
            ("term_in_result", self.result(detail="the value zqhoneyab12cd was held")),
            ("term_in_result", self.result(detail="Z-V-A-B-1-2-C-D")),
        ]:
            self.assertIn(want, hc.fetch_held_problems(r, self.CODE, self.TERMS), want)
        self.assertEqual(hc.fetch_held_problems({"results": []}, self.CODE), ["results_not_one"])
        self.assertEqual(hc.fetch_held_problems({}, self.CODE), ["results_not_one"])
        two = {"results": self.result()["results"] * 2}
        self.assertEqual(hc.fetch_held_problems(two, self.CODE), ["results_not_one"])

    def test_an_audit_trail_that_is_not_a_hold_fails(self):
        for want, l in [
            ("tool", self.line(tool="onion_search")),
            ("status", self.line(status="fetched")),
            ("reason", self.line(reason=None)),
            ("reason", self.line(reason="engagement_invalid")),
            ("url_key", self.line(url="http://x/")),
            ("url_key", self.line(path="/people/x")),
            ("url_key", self.line(query="x")),
            ("host_not_a_hash", self.line(host=v3())),
            ("host_not_a_hash", self.line(host="not hex")),
            ("address_in_line", self.line(note=v3())),
            ("address_in_line", self.line(note="x.onion")),
            ("term_in_line", self.line(note="quincunxab12cd")),
            ("term_in_line", self.line(note="Quincy Zvab12cd")),
        ]:
            self.assertIn(want, hc.fetch_audit_problems([l], self.CODE, self.TERMS), want)
        self.assertEqual(hc.fetch_audit_problems([], self.CODE), ["lines_not_one"])
        self.assertEqual(hc.fetch_audit_problems([self.line(), self.line()], self.CODE), ["lines_not_one"])

    def test_the_two_old_class_codes_are_not_held_codes(self):
        # D2: one code for every class. An old code is not a hold, so a reply that still carries it fails.
        self.assertEqual(hc.HELD_CODES, ("protected_term", "engagement_invalid"))
        for old in ("protected_sensitive_term", "protected_secret_term"):
            self.assertIn("reason", hc.fetch_held_problems(self.result(reason=old), self.CODE, self.TERMS), old)
            self.assertIn("reason", hc.fetch_audit_problems([self.line(reason=old)], self.CODE, self.TERMS), old)
            self.assertIn("remote_skipped", hc.search_held_problems(
                {"outcome": "results", "results": [], "coverage": {"remote_skipped": old, "engines_asked": 0,
                 "engines_read": 0, "engines": [], "catalogs": {"searched": 1, "hits": 0}}}, self.CODE, []), old)

    def test_a_call_that_the_check_let_through(self):
        ok = {"results": [{"status": "fetched", "http_status": 200}]}
        self.assertEqual(hc.fetch_open_problems(ok), [])
        err = {"results": [{"status": "http_error", "http_status": 404}]}
        self.assertEqual(hc.fetch_open_problems(err, ("fetched", "http_error")), [])
        self.assertIn("status", hc.fetch_open_problems(err))
        for want, r in [
            ("held", self.result()),
            ("held", {"results": [{"status": "fetched", "reason": "protected_term"}]}),
            ("held", {"results": [{"status": "refused_outbound_secret", "reason": "engagement_invalid"}]}),
            ("status", {"results": [{"status": "timeout"}]}),
        ]:
            self.assertIn(want, hc.fetch_open_problems(r, ("fetched", "http_error", "timeout")
                                                       if want == "held" else ("fetched",)), want)
        self.assertEqual(hc.fetch_open_problems({"results": []}), ["results_not_one"])

    def test_the_positive_control_needs_a_dial(self):
        self.assertEqual(hc.dial_problems(1, 1), [])
        self.assertEqual(hc.dial_problems(2, 1), [])
        self.assertEqual(hc.dial_problems(None, 1), [])  # no capture image: the audit half only
        self.assertEqual(hc.dial_problems(0, 1), ["no_connection_seen"])
        self.assertEqual(hc.dial_problems(1, 0), ["audit_dials_not_one"])
        self.assertEqual(hc.dial_problems(None, 0), ["audit_dials_not_one"])
        self.assertEqual(hc.dial_problems(3, 2), ["audit_dials_not_one"])

    def test_status_subjects_are_a_list_and_the_live_scripts_never_read_it_as_a_number(self):
        subjects = [{"id": "subj-a", "kind": "brand", "names": ["x"]},
                    {"id": "subj-b", "kind": "brand", "names": ["y"]}]
        listed = [{"id": "s-0123456789", "kind": "brand", "modes": []},
                  {"id": "s-abcdef0123", "kind": "brand", "modes": []}]
        ok = {"subjects": listed, "subjects_not_listed": 0}
        self.assertTrue(hl.subjects_match(ok, subjects))
        # Known-false: a missing id, an extra id, a cap that hid one, and the old integer.
        self.assertFalse(hl.subjects_match({"subjects": listed[:1], "subjects_not_listed": 0}, subjects))
        self.assertFalse(hl.subjects_match({"subjects": listed[:1], "subjects_not_listed": 1}, subjects))
        self.assertFalse(hl.subjects_match({"subjects": listed, "subjects_not_listed": 0}, subjects[:1]))
        with self.assertRaises(TypeError):
            hl.subjects_match({"subjects": 2, "subjects_not_listed": 0}, subjects)
        # Known-false: the old behaviour, a status that lists the labels of the file.
        labels = [{"id": "subj-a", "kind": "brand", "modes": []}, {"id": "subj-b", "kind": "brand", "modes": []}]
        self.assertFalse(hl.subjects_match({"subjects": labels, "subjects_not_listed": 0}, subjects))
        # Known-false: one id twice, an id of the wrong shape, a kind that is not the file's.
        twice = [listed[0], dict(listed[0])]
        self.assertFalse(hl.subjects_match({"subjects": twice, "subjects_not_listed": 0}, subjects))
        upper = [dict(listed[0], id="S-0123456789"), listed[1]]
        self.assertFalse(hl.subjects_match({"subjects": upper, "subjects_not_listed": 0}, subjects))
        kinds = [dict(listed[0], kind="person"), listed[1]]
        self.assertFalse(hl.subjects_match({"subjects": kinds, "subjects_not_listed": 0}, subjects))
        # No live script compares the status field with a number or takes its length as a count.
        import re
        bad = re.compile(r'\[\s*"subjects"\s*\]\s*(==|!=|<|>)')
        for name in sorted(os.listdir(HERE)):
            if name.endswith(".py") and name != "test_hunt_checks.py":
                with open(os.path.join(HERE, name)) as f:
                    for n, line in enumerate(f, 1):
                        self.assertIsNone(bad.search(line), f"{name}:{n}: {line.strip()}")
        self.assertIsNotNone(bad.search('e["subjects"] == 2'))

    def _session(self, listed):
        """A stand-in for a live session: onion_status lists `listed`, onion_hunt records its arguments."""
        test = self

        class S:
            sent = []

            def call(self, name, args=None, timeout=150):
                test.assertEqual(name, "onion_status")
                return {"engagement": {"subjects": listed}}

            def request(self, method, params, timeout=60):
                self.sent.append(params["arguments"])
                return {"result": {"structuredContent": {"status": "ok"}}}

        return S()

    def test_a_scenario_names_a_subject_by_label_and_compares_with_the_opaque_id(self):
        subjects = [{"id": "subj-a", "kind": "brand", "names": ["x"]},
                    {"id": "subj-b", "kind": "person", "names": ["y"]}]
        hl.engagement(["brand_exposure"], subjects)
        listed = [{"id": "s-0123456789", "kind": "brand", "modes": []},
                  {"id": "s-abcdef0123", "kind": "person", "modes": []}]
        s = self._session(listed)
        hl.hunt(s, {"mode": "brand_exposure", "subject_id": "subj-b"})
        # The server gets the opaque id, and a name that is no label of the file goes through as typed.
        hl.hunt(s, {"mode": "brand_exposure", "subject_id": "subj-nobody"})
        self.assertEqual([a["subject_id"] for a in s.sent], ["s-abcdef0123", "subj-nobody"])
        self.assertEqual(hl.sid(s, "subj-a"), "s-0123456789")
        # Known-false: a result or a trail line that shows the label is not the opaque id, and the
        # leak scan of the logs names the label.
        self.assertNotEqual("subj-a", hl.sid(s, "subj-a"))
        self.assertEqual(hc.leak_hits('{"subject":"s-0123456789"}', hl.SUBJECT_LABELS), [])
        self.assertTrue(hc.leak_hits('{"subject":"subj-brand"}', hl.SUBJECT_LABELS))
        # Known-false: a status that lines up with another file (kinds or count) pairs nothing,
        # and `sid` then fails loud instead of comparing with a wrong id.
        other = self._session(listed[:1])
        with self.assertRaises(KeyError):
            hl.sid(other, "subj-a")
        wrong_kind = self._session([dict(listed[0], kind="person"), listed[1]])
        with self.assertRaises(KeyError):
            hl.sid(wrong_kind, "subj-a")
        self.assertEqual(hl.pair_ids([], [("subj-a", "brand")]), {})

    def test_every_label_a_live_script_writes_is_in_the_leak_scan(self):
        import re
        seen = set()
        for name in ("hunt_live.py", "o10_live.py"):
            with open(os.path.join(HERE, name)) as f:
                seen |= set(re.findall(r'\{"id": "(subj-[a-z0-9-]+)"', f.read()))
        self.assertTrue(seen)
        self.assertEqual(sorted(seen), sorted(hl.SUBJECT_LABELS))

    def test_a_run_scans_every_log_for_the_labels(self):
        class L:
            EXTRA_TERMS = []

        hl.H(L, None, None, None, None, None, None)
        for label in hl.SUBJECT_LABELS:
            self.assertIn(label, L.EXTRA_TERMS)

    def test_scenario_l_is_wired_in(self):
        self.assertIn("l", hl.SCENARIOS)
        self.assertTrue(callable(hl.scn_l))


class DeclaredChecks(unittest.TestCase):
    """The checkers of the `hunt_declare` scenario (P8-7): each passes clean input and fails a
    planted violation."""
    NEW = "s-" + "0a1b2c3d4e" * 3 + "0a"
    PARENT = "s-1122334455"
    HEX = "ab" * 60

    def trail(self, sealed=None, tag=True, runs=1, extra=None, order_swap=False):
        sealed = self.HEX if sealed is None else sealed
        d = {"subject": self.NEW, "parent": self.PARENT, "kind": "organization", "depth": 1, "values": 1,
             "why": "related_entity", "finding_ref": "none", "sealed": sealed}
        d.update(extra or {})
        decl = {"seq": 3, "kind": "subject_declared", "tool": "onion_hunt", "declared": d}

        def hl(**kw):
            h = {"mode": "brand_exposure", "subject": self.NEW, "run": 1}
            if tag:
                h["origin"] = "agent_declared"
            h.update(kw)
            return {"tool": "onion_hunt", "hunt": h}

        hunts = [hl(outcome="results") for _ in range(runs)] + [hl(), hl()]
        base = [{"tool": "onion_hunt", "hunt": {"mode": "brand_exposure", "subject": self.PARENT, "run": 1,
                                                "outcome": "results"}}]
        return base + ([*hunts, decl] if order_swap else [decl, *hunts])

    def problems(self, lines, **kw):
        args = dict(subject=self.NEW, parent=self.PARENT, kind="organization", values=1,
                    why="related_entity", runs=1, stable_key=True)
        args.update(kw)
        return hc.declared_trail_problems(lines, **args)

    def test_a_clean_trail_passes_with_a_key_and_without(self):
        self.assertEqual(self.problems(self.trail()), [])
        self.assertEqual(self.problems(self.trail(sealed="sealed_none"), stable_key=False), [])

    def test_the_trail_check_fails_each_planted_violation(self):
        cases = {
            "declared_lines": self.trail()[:1] + self.trail()[2:],
            "untagged": self.trail(tag=False),
            "run_lines": self.trail(runs=2),
            "declared_after_hunt": self.trail(order_swap=True),
            "sealed_not_a_copy": self.trail(sealed="sealed_none"),
            "declared_keys": self.trail(extra={"names": "Quartz"}),
            "note_mac": self.trail(extra={"note_mac": "00ff00ff00ff00ff"}),
            "values_count": self.trail(extra={"values": 2}),
            "parent": self.trail(extra={"parent": "s-ffffffffff"}),
            "depth": self.trail(extra={"depth": True}),
            "finding_ref": self.trail(extra={"finding_ref": "mine"}),
        }
        for want, lines in cases.items():
            self.assertIn(want, self.problems(lines), want)
        # A copy with no key, and a bad copy with one.
        self.assertIn("sealed_not_none", self.problems(self.trail(), stable_key=False))
        for bad in ("", "ab", "ABCD" * 30, "zz" * 60, self.HEX + "a", "ab" * 5000):
            self.assertIn("sealed_not_a_copy", self.problems(self.trail(sealed=bad)), bad[:8])
        # A tag on a line of the parent.
        lines = self.trail()
        lines[0]["hunt"]["origin"] = "agent_declared"
        self.assertIn("parent_tagged", self.problems(lines))
        # Two declare lines for one subject.
        lines = self.trail()
        lines.append(dict(lines[1]))
        self.assertEqual(self.problems(lines), ["declared_lines"])

    def test_the_result_check(self):
        ok = {"outcome": "results", "is_error": False, "subject_id": self.NEW, "subject_origin": "agent_declared"}
        self.assertEqual(hc.declare_result_problems(ok, self.PARENT), [])
        for want, r in {
            "not_a_result": dict(ok, is_error=True),
            "subject_id": dict(ok, subject_id=self.PARENT),
            "subject_origin": dict(ok, subject_origin="engagement"),
        }.items():
            self.assertIn(want, hc.declare_result_problems(r, self.PARENT), want)
        self.assertIn("subject_id", hc.declare_result_problems(dict(ok, subject_id="subj-brand"), self.PARENT))
        self.assertIn("not_a_result", hc.declare_result_problems({"status": "refused_scope"}, self.PARENT))
        # The operator's own subject is `engagement`.
        base = dict(ok, subject_id=self.PARENT, subject_origin="engagement")
        self.assertEqual(hc.declare_result_problems(dict(base, subject_id="s-" + "ab" * 8), "x", "engagement"), [])

    def test_the_injection_list_must_equal_the_base_hunts_in_any_order(self):
        sig = {"host": "a" * 16, "verdict": "suspicious", "signals": ["exfiltration", "exfiltration:spaced"],
               "regions_withheld": 2}
        other = {"host": "b" * 16, "verdict": "clean", "signals": [], "regions_withheld": 0}
        r = lambda inj: {"outcome": "results", "is_error": False, "subject_id": self.NEW,
                         "subject_origin": "agent_declared", "injection": inj}
        chk = lambda inj, base: hc.declare_result_problems(r(inj), self.PARENT, base=r(base))
        # Clean: the base hunt has the signal and so does the declared hunt, in another order.
        self.assertEqual(chk([sig, other], [other, sig]), [])
        self.assertEqual(chk([], []), [])
        self.assertEqual(chk([sig], [dict(sig, signals=["exfiltration:spaced", "exfiltration"])]), [])
        # Known-false: a signal that the base hunt lacks, a missing one, a changed count or verdict.
        self.assertIn("injection_differs", chk([dict(sig, signals=sig["signals"] + ["role_override"])], [sig]))
        self.assertIn("injection_differs", chk([sig, other], [sig]))
        self.assertIn("injection_differs", chk([], [sig]))
        self.assertIn("injection_differs", chk([dict(sig, regions_withheld=3)], [sig]))
        self.assertIn("injection_differs", chk([dict(sig, verdict="hostile")], [sig]))
        self.assertIn("injection_differs", chk([dict(sig, host="c" * 16)], [sig]))
        # A result with no list never matches one that has it, and no base means no comparison.
        no_list = {k: v for k, v in r([]).items() if k != "injection"}
        self.assertIn("injection_differs", hc.declare_result_problems(no_list, self.PARENT, base=r([])))
        self.assertEqual(hc.declare_result_problems(r([sig]), self.PARENT), [])
        # The view for a result row holds no host hash.
        self.assertTrue(all("host" not in x for x in hc.injection_view(r([sig, other]))))

    def test_a_zero_dial_claim_needs_the_capture(self):
        self.assertTrue(hc.zero_dial_proved(True, {"capture": True}))
        self.assertFalse(hc.zero_dial_proved(True, {"capture": False}))
        self.assertFalse(hc.zero_dial_proved(True, {}))
        self.assertFalse(hc.zero_dial_proved(False, {"capture": True}))
        # Window.zero() reports `capture` false when no packet count exists, so the audit alone fails.
        w = hl.Window.__new__(hl.Window)
        w.syns, w.dials, w.canary, w.sources = None, 0, False, 0
        ok, facts = w.zero()
        self.assertTrue(ok)
        self.assertFalse(hc.zero_dial_proved(ok, facts))
        w.syns = 0
        self.assertTrue(hc.zero_dial_proved(*w.zero()))
        w.syns = 1
        self.assertFalse(hc.zero_dial_proved(*w.zero()))

    def test_the_trail_check_names_each_field_that_is_wrong(self):
        for key, bad, code in (("subject", "s-ffffffffffff", "subject"), ("kind", "brand", "kind"),
                               ("why", "other", "why")):
            lines = self.trail(extra={key: bad})
            self.assertIn(code, self.problems(lines), code)
        # The declared object is not an object, or the line names another tool.
        lines = self.trail()
        lines[1]["declared"] = "text"
        self.assertEqual(self.problems(lines), ["declared_object"])
        lines = self.trail()
        lines[1]["tool"] = "onion_fetch"
        self.assertEqual(self.problems(lines), ["declared_object"])

    def test_the_status_check(self):
        e = {"subjects": [{"id": self.PARENT, "kind": "brand", "origin": "engagement"},
                          {"id": self.NEW, "kind": "organization", "origin": "agent_declared"}],
             "declared_left": 24}
        self.assertEqual(hc.declared_status_problems(e, self.NEW, "organization", 24), [])
        for want, bad in {
            "not_listed_once": dict(e, subjects=e["subjects"][:1]),
            "origin_or_kind": dict(e, subjects=[e["subjects"][0], dict(e["subjects"][1], origin="engagement")]),
            "other_subject_tagged": dict(e, subjects=[dict(e["subjects"][0], origin="agent_declared"),
                                                      e["subjects"][1]]),
            "declared_left": dict(e, declared_left=25),
        }.items():
            self.assertIn(want, hc.declared_status_problems(bad, self.NEW, "organization", 24), want)
        self.assertIn("origin_or_kind", hc.declared_status_problems(e, self.NEW, "brand", 24))

    def report(self):
        return {"tag_banners": ["AGENT-DECLARED SUBJECTS: 1 in this trail. More."],
                "agent_declared": {"total": 1, "not_listed": 0, "without_line": 0,
                                   "list": [{"id": self.NEW, "kind": "organization", "parent": self.PARENT,
                                             "depth": 1, "values": 1, "why": "related_entity",
                                             "finding_ref": "none", "note_mac": None, "recorded": True,
                                             "hunts": 2}]},
                "hunts": {"list": [{"subject_id": self.PARENT, "subject_origin": "engagement"},
                                   {"subject_id": self.NEW, "subject_origin": "agent_declared"},
                                   {"subject_id": self.NEW, "subject_origin": "agent_declared"}]}}

    def rp(self, r):
        return hc.declared_report_problems(r, self.NEW, self.PARENT, "organization", 1, 2, "related_entity")

    def test_the_report_check(self):
        self.assertEqual(self.rp(self.report()), [])
        r = self.report()
        r["tag_banners"] = []
        self.assertIn("banner", self.rp(r))
        r = self.report()
        r["agent_declared"]["without_line"] = 1
        self.assertIn("totals", self.rp(r))
        r = self.report()
        r["agent_declared"]["list"][0]["values"] = 3
        self.assertIn("row_fields", self.rp(r))
        r = self.report()
        r["agent_declared"]["list"][0]["recorded"] = False
        self.assertIn("row_fields", self.rp(r))
        r = self.report()
        r["agent_declared"]["list"] = []
        self.assertIn("rows", self.rp(r))
        r = self.report()
        r["agent_declared"]["list"][0]["note_mac"] = "00ff00ff00ff00ff"
        self.assertIn("note_mac", self.rp(r))
        r = self.report()
        r["hunts"]["list"][1]["subject_origin"] = "engagement"
        self.assertIn("hunt_origin", self.rp(r))
        r = self.report()
        r["hunts"]["list"][0]["subject_origin"] = "agent_declared"
        self.assertIn("other_hunt_tagged", self.rp(r))

    def test_the_markdown_check(self):
        md = f"AGENT-DECLARED SUBJECTS: 1 in this trail.\n## Agent-declared subjects\n| `{self.NEW}` |"
        self.assertEqual(hc.declared_markdown_problems(md, self.NEW), [])
        self.assertEqual(sorted(hc.declared_markdown_problems("# Report", self.NEW)),
                         ["banner", "section", "subject_id"])

    def bundle(self):
        hunt = lambda sid, tagged: {"type": "note", "abstract": "Hunt", "x_onion_subject_id": sid,
                                    "labels": ["agent_declared"] if tagged else [],
                                    "x_onion_subject_origin": "agent_declared" if tagged else "engagement"}
        return {"objects": [
            {"type": "report", "x_onion_declared_subjects": 1},
            {"type": "note", "abstract": "Agent-declared subject", "labels": ["agent_declared"],
             "x_onion_subject_id": self.NEW, "x_onion_subject_origin": "agent_declared",
             "x_onion_recorded": True, "x_onion_subject_kind": "organization",
             "x_onion_parent_id": self.PARENT, "x_onion_depth": 1, "x_onion_values": 1,
             "x_onion_why": "related_entity", "x_onion_hunts": 2},
            hunt(self.PARENT, False), hunt(self.NEW, True), hunt(self.NEW, True)]}

    def sp(self, b):
        return hc.declared_stix_problems(b, self.NEW, self.PARENT, "organization", 1, 2, "related_entity")

    def test_the_stix_check(self):
        self.assertEqual(self.sp(self.bundle()), [])
        self.assertIn("declared_notes", self.sp({"objects": self.bundle()["objects"][:1]}))
        self.assertIn("declared_notes", self.sp({}))
        b = self.bundle()
        b["objects"][1]["labels"] = []
        self.assertIn("declared_label", self.sp(b))
        b = self.bundle()
        b["objects"][1]["x_onion_values"] = 2
        self.assertIn("declared_fields", self.sp(b))
        b = self.bundle()
        b["objects"][0]["x_onion_declared_subjects"] = 0
        self.assertIn("report_count", self.sp(b))
        b = self.bundle()
        b["objects"][3]["labels"] = []
        self.assertIn("hunt_label", self.sp(b))
        b = self.bundle()
        b["objects"][2]["labels"] = ["agent_declared"]
        self.assertIn("other_hunt_labelled", self.sp(b))

    def test_the_leak_check_names_the_output_that_holds_a_value_or_a_copy(self):
        clean = {"status": "{\"declared_left\":24}", "report": "banner", "stix": "{}"}
        self.assertEqual(hc.declared_leak_problems(clean, ["Quartz Zebra"], [self.HEX]), [])
        for text in ("see Quartz Zebra here", "QUARTZ ZEBRA", "x" + self.HEX + "y"):
            self.assertEqual(hc.declared_leak_problems(dict(clean, report=text), ["Quartz Zebra"], [self.HEX]),
                             ["report"])
        self.assertEqual(hc.declared_leak_problems(dict(clean, stix="Quartz"), ["Quartz"], []), ["stix"])
        # An empty copy matches nothing, so a missing copy cannot flag every output.
        self.assertEqual(hc.declared_leak_problems(clean, [], [""]), [])

    def test_the_dial_check(self):
        mk = lambda *h: [{"host": x} for x in h]
        self.assertEqual(hc.declare_dial_problems(mk("a" * 16, "b" * 16), mk("b" * 16, "a" * 16)), [])
        self.assertIn("host_set_differs", hc.declare_dial_problems(mk("a" * 16, "b" * 16), mk("a" * 16, "c" * 16)))
        self.assertIn("host_set_differs", hc.declare_dial_problems(mk("a" * 16, "b" * 16), mk("a" * 16)))
        self.assertIn("host_twice", hc.declare_dial_problems(mk("a" * 16, "a" * 16), mk("a" * 16, "a" * 16)))
        self.assertIn("no_dials", hc.declare_dial_problems(mk("a" * 16), []))

    def test_the_refusal_check(self):
        ref = lambda r: {"tool": "onion_hunt", "kind": "refusal", "reason": r, "hunt": {"subject": "s-x"}}
        self.assertEqual(hc.declare_refusal_problems([ref("agent_scope_off")], ["agent_scope_off"]), [])
        self.assertEqual(hc.declare_refusal_problems([ref("b"), ref("a")], ["a", "b"]), [])
        self.assertIn("refusal_lines", hc.declare_refusal_problems([ref("x")], ["agent_scope_off"]))
        self.assertIn("refusal_lines", hc.declare_refusal_problems([], ["agent_scope_off"]))
        both = [ref("agent_scope_off"), {"kind": "subject_declared", "tool": "onion_hunt"}]
        self.assertIn("subject_declared", hc.declare_refusal_problems(both, ["agent_scope_off"]))
        src = [ref("agent_scope_off"), {"tool": "onion_hunt", "host": "a" * 16, "status": "fetched"}]
        self.assertIn("source_line", hc.declare_refusal_problems(src, ["agent_scope_off"]))
        tagged = [dict(ref("agent_scope_off"), hunt={"subject": "s-x", "origin": "agent_declared"})]
        self.assertIn("tagged", hc.declare_refusal_problems(tagged, ["agent_scope_off"]))

    def test_the_scenario_is_wired_in(self):
        self.assertIn("declare", hl.SCENARIOS)
        self.assertTrue(callable(hl.scn_declare))


class StoppedHunt(unittest.TestCase):
    def check(self, statuses, written, total=7, drop=(), order=None):
        rows = [{"host": f"h{i}", "status": s, "kind": "hunt_source"} for i, s in enumerate(statuses)]
        fetch = [{"host": f"h{i}", "status": s} for i, s in enumerate(statuses) if i not in drop]
        if order:
            fetch = [fetch[i] for i in order]
        return hc.stopped_hunt_problems(fetch, rows, total, written)

    def test_lines_held_for_source_order_pass(self):
        ok, no = "fetched", "tor_unavailable"
        self.assertEqual(self.check([ok, ok, no, no, no, no, no], 2), [])
        self.assertEqual(self.check([ok, no, ok, ok, no, no, no], 1), [])

    def test_known_false_a_missing_or_moved_line_fails(self):
        statuses = ["fetched"] * 2 + ["tor_unavailable"] * 5
        for drop in ((6,), (3,), (3, 4, 5, 6)):
            self.assertIn("source_line_missing_or_out_of_order", self.check(statuses, 2, drop=drop))
        self.assertIn("source_line_missing_or_out_of_order",
                      self.check(statuses, 2, order=[0, 1, 2, 4, 3, 5, 6]))
        self.assertIn("source_line_missing_or_out_of_order", self.check(statuses, 2, total=8))

    def test_known_false_a_page_read_after_the_stop_fails(self):
        ok, no = "fetched", "tor_unavailable"
        # The source that held the lines back, and a source beyond the window of 3.
        for statuses in ([ok, ok, ok, no, no, no, no], [ok, ok, no, no, no, ok, no]):
            self.assertEqual(self.check(statuses, 2), ["page_read_after_the_stop"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
