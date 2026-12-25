#!/usr/bin/env python3
"""Offline tests for tests/live/tp_list.py, with hostile pages. Part of `make verify`.

Run: python3 -I tests/live/test_tp_list.py
All addresses here are generated (valid shape, not real services), except the pinned file test,
which reads the committed Tor Project addresses.
"""
import base64
import contextlib
import hashlib
import importlib.util
import io
import glob
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import threading
import unittest
import unittest.mock as mock
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("tp_list", os.path.join(HERE, "tp_list.py"))
tp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tp)
_spec_lr = importlib.util.spec_from_file_location("live_run", os.path.join(HERE, "live_run.py"))
lr = importlib.util.module_from_spec(_spec_lr)
_spec_lr.loader.exec_module(lr)


def v3():
    pub = secrets.token_bytes(32)
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion"


def entry(name, *links):
    body = "".join(f'<li><a href="{h}">{h}</a></li>' for h in links)
    return f'<li id="{name}"><strong><a href="https://{name}">{name}</a></strong><ul>{body}</ul></li>\n'


def page(*entries):
    return "<html><body><ul>\n" + "".join(entries) + "</ul></body></html>"


A, B, C = v3(), v3(), v3()


class Parse(unittest.TestCase):
    def test_reads_each_entry(self):
        got = tp.parse(page(entry("www.torproject.org", f"http://{A}/"),
                            entry("blog.torproject.org", f"http://{B}/")))
        self.assertEqual(got, {"www.torproject.org": A, "blog.torproject.org": B})

    def test_known_false_https_only_entry_does_not_lend_its_name_to_the_next_onion(self):
        # The old regex bound the first name to the second entry's address.
        got = tp.parse(page(entry("a.torproject.org", "https://a.torproject.org/"),
                            entry("b.torproject.org", f"http://{B}/")))
        self.assertEqual(got, {"b.torproject.org": B})

    def test_known_false_name_outside_torproject_org_is_ignored(self):
        got = tp.parse(page(entry("evil.example.com", f"http://{C}/"),
                            entry("torproject.org.evil.com", f"http://{C}/"),
                            entry("x.torproject.net", f"http://{C}/")))
        self.assertEqual(got, {})

    def test_known_false_wrong_scheme_or_length_is_ignored(self):
        got = tp.parse(page(entry("a.torproject.org", f"https://{A}/", "http://short.onion/",
                                  f"http://{A}/path")))
        self.assertEqual(got, {})

    def test_legacy_plain_text_addresses_are_ignored(self):
        html = page('<li id="old.torproject.org"><strong>x</strong><ul><li>http://qrmfuxwgyzk5jdjz.onion/</li></ul></li>')
        self.assertEqual(tp.parse(html), {})

    def test_link_after_the_entry_closed_belongs_to_nobody(self):
        got = tp.parse("<ul>" + entry("a.torproject.org") + f'<li><a href="http://{C}/">x</a></li></ul>')
        self.assertEqual(got, {})

    def test_known_false_two_addresses_in_one_entry_refused(self):
        with self.assertRaises(tp.ListError):
            tp.parse(page(entry("a.torproject.org", f"http://{A}/", f"http://{B}/")))

    def test_known_false_one_name_twice_with_two_addresses_refused(self):
        with self.assertRaises(tp.ListError):
            tp.parse(page(entry("a.torproject.org", f"http://{A}/"), entry("a.torproject.org", f"http://{B}/")))

    def test_known_false_too_many_entries_refused(self):
        with self.assertRaises(tp.ListError):
            tp.parse(page(*[entry(f"n{i}.torproject.org") for i in range(tp.MAX_ENTRIES + 1)]))

    def test_known_false_page_over_the_cap_refused(self):
        with self.assertRaises(tp.ListError):
            tp.parse("x" * (tp.MAX_BYTES + 1))

    def test_read_page_stops_at_the_cap(self):
        class Big:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return b"x" * n
        with self.assertRaises(tp.ListError):
            tp.read_page(lambda url: Big())


class Pins(unittest.TestCase):
    pins = {"www.torproject.org": A, "blog.torproject.org": B}

    def test_a_matching_page_passes_and_reports_missing_names(self):
        self.assertEqual(tp.check_against_pins({"www.torproject.org": A}, self.pins), ["blog.torproject.org"])

    def test_known_false_changed_address_for_a_pinned_name_refused(self):
        with self.assertRaises(tp.ListError):
            tp.check_against_pins({"www.torproject.org": C}, self.pins)

    def test_known_false_extra_entry_with_a_random_address_is_never_chosen(self):
        hostile = tp.parse(page(entry("www.torproject.org", f"http://{A}/"),
                                entry("evil.torproject.org", f"http://{C}/")))
        self.assertIn("evil.torproject.org", hostile)
        tp.check_against_pins(hostile, self.pins)  # not an error by itself
        with self.assertRaises(tp.ListError):
            tp.require_pinned(["evil.torproject.org"], self.pins)
        tp.require_pinned(["www.torproject.org"], self.pins)

    def test_the_committed_pins_load_and_hold_the_canary(self):
        pins = tp.load_pins()
        self.assertGreater(len(pins), 20)
        self.assertEqual(pins["www.torproject.org"],
                         "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion")

    def test_known_false_bad_pin_lines_refused(self):
        for line in ("blog.torproject.org short.onion", "evil.example.com " + A, "onlyname"):
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
                f.write(line + "\n")
            try:
                with self.assertRaises((tp.ListError, ValueError)):
                    tp.load_pins(f.name)
            finally:
                os.unlink(f.name)


class Driver(unittest.TestCase):
    """The parts of live_run.py that guard the run. No container, no network."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("live_run", os.path.join(HERE, "live_run.py"))
        cls.lr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.lr)

    def test_known_false_a_missing_denylist_snapshot_stops_the_run(self):
        old = self.lr.SNAPSHOT_DIR
        with tempfile.TemporaryDirectory() as d:
            self.lr.SNAPSHOT_DIR = os.path.join(d, "snap")
            try:
                cfg = os.path.join(d, "cfg")
                with self.assertRaises(self.lr.RunRefused):
                    self.lr.denylisted_names(self.lr.PINS)
                with self.assertRaises(self.lr.RunRefused):
                    self.lr.copy_snapshot(cfg)
                os.makedirs(self.lr.SNAPSHOT_DIR)
                for name in ("denylist.txt", "denylist.meta"):
                    with open(os.path.join(self.lr.SNAPSHOT_DIR, name), "w") as f:
                        f.write("0" * 32 + "\n")
                with self.assertRaises(self.lr.RunRefused):  # a one-line list is no list
                    self.lr.denylisted_names(self.lr.PINS)
                self.lr.copy_snapshot(cfg)
                self.assertEqual(sorted(os.listdir(os.path.join(cfg, "denylist"))), ["denylist.meta", "denylist.txt"])
            finally:
                self.lr.SNAPSHOT_DIR = old

    def test_a_copy_of_an_old_snapshot_is_dated_an_hour_ago_and_the_source_is_unchanged(self):
        old = self.lr.SNAPSHOT_DIR
        with tempfile.TemporaryDirectory() as d:
            self.lr.SNAPSHOT_DIR = os.path.join(d, "snap")
            try:
                self.assertIsNone(self.lr.snapshot_age_days())  # no file: no age is made up
                os.makedirs(self.lr.SNAPSHOT_DIR)
                meta = f"fetched_at={int(time.time()) - 40 * 86400}\nsha256={'a' * 64}\n"
                for name, text in (("denylist.txt", "0" * 32 + "\n"), ("denylist.meta", meta)):
                    with open(os.path.join(self.lr.SNAPSHOT_DIR, name), "w") as f:
                        f.write(text)
                self.assertEqual(self.lr.snapshot_age_days(), 40)
                cfg = os.path.join(d, "cfg")
                before = int(time.time())
                self.lr.copy_snapshot(cfg)
                with open(os.path.join(cfg, "denylist", "denylist.meta")) as f:
                    at, sha = f.read().splitlines()
                self.assertTrue(before - 3600 <= int(at.removeprefix("fetched_at=")) <= int(time.time()) - 3600, at)
                self.assertEqual(sha, "sha256=" + "a" * 64)
                with open(os.path.join(cfg, "denylist", "denylist.txt")) as f:
                    self.assertEqual(f.read(), "0" * 32 + "\n")
                with open(os.path.join(self.lr.SNAPSHOT_DIR, "denylist.meta")) as f:
                    self.assertEqual(f.read(), meta)
            finally:
                self.lr.SNAPSHOT_DIR = old

    def test_known_false_policy_refuses_a_host_that_is_not_pinned(self):
        with self.assertRaises(ValueError):
            self.lr.policy("strict", [A])
        with self.assertRaises(ValueError):
            self.lr.policy("open", [])
        self.assertIn(self.lr.CANARY, self.lr.policy("strict", [self.lr.CANARY]))

    def test_a_blocked_check_that_nobody_listed_is_unexpected(self):
        lr = self.lr
        lr.RESULTS[:] = []
        with contextlib.redirect_stdout(io.StringIO()):
            lr.rec("open_mode", "not_run", "blocked")
        self.assertTrue(all(lr.expected_blocked(r) for r in lr.RESULTS))
        # The search rows no longer have a reason to be blocked: the engine is asked and tagged.
        for scn, chk in (("search", "query_tor"), ("search", "engine_markup_checked_on_onion"),
                         ("resilience", "arti_stopped_remote_search_is_typed"), ("resilience", "latency_fetch")):
            with contextlib.redirect_stdout(io.StringIO()):
                lr.rec(scn, chk, "blocked")
            self.assertFalse(lr.expected_blocked(lr.RESULTS[-1]), chk)
        lr.RESULTS[:] = []

def ctx_for(value=None, **extra):
    """`tp.tls_context` with a given environment. Returns (context, stderr text)."""
    env = dict(extra)
    if value is not None:
        env[tp.LAX_X509_ENV] = value
    tp._lax_said = False  # the line prints once per process: start each call fresh
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        return tp.tls_context(env), err.getvalue()


class TlsContext(unittest.TestCase):
    def test_default_keeps_strict_checks_and_says_nothing(self):
        ctx, err = ctx_for()
        self.assertTrue(ctx.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(err, "")

    def test_known_false_other_values_do_not_enable_it(self):
        for v in ("0", "true", "", "yes", "11", " 1", "1 ", "on"):
            ctx, err = ctx_for(v)
            self.assertTrue(ctx.verify_flags & ssl.VERIFY_X509_STRICT, repr(v))
            self.assertEqual(err, "", repr(v))

    def test_one_clears_only_the_strict_flag(self):
        base, _ = ctx_for()
        lax, err = ctx_for("1")
        self.assertFalse(lax.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertEqual(lax.verify_flags | ssl.VERIFY_X509_STRICT, base.verify_flags)
        self.assertEqual(lax.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(lax.check_hostname)
        self.assertEqual((lax.minimum_version, lax.options, lax.get_ca_certs()),
                         (base.minimum_version, base.options, base.get_ca_certs()))
        self.assertEqual(err.count("\n"), 1)
        self.assertIn(tp.LAX_X509_ENV, err)

    def test_the_process_environment_is_read_when_none_is_given(self):
        old = os.environ.get(tp.LAX_X509_ENV)
        try:
            os.environ[tp.LAX_X509_ENV] = "1"
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertFalse(tp.tls_context().verify_flags & ssl.VERIFY_X509_STRICT)
            del os.environ[tp.LAX_X509_ENV]
            self.assertTrue(tp.tls_context().verify_flags & ssl.VERIFY_X509_STRICT)
        finally:
            if old is None:
                os.environ.pop(tp.LAX_X509_ENV, None)
            else:
                os.environ[tp.LAX_X509_ENV] = old

    def test_the_lax_line_prints_once_per_process(self):
        tp._lax_said = False
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for _ in range(3):
                tp.tls_context({tp.LAX_X509_ENV: "1"})
        self.assertEqual(err.getvalue().count("\n"), 1)
        tp._lax_said = False
        with contextlib.redirect_stderr(err):
            tp.tls_context({})  # strict: silent, and it does not use up the flag
        self.assertFalse(tp._lax_said)

    def test_the_two_fetch_sites_share_one_copy_of_this_module(self):
        self.assertIs(lr.o10.tp, lr.tp)

    def test_the_preflight_fetch_builds_its_context_through_tls_context(self):
        import unittest.mock as mock

        class Stop(Exception):
            pass

        def run(value):
            seen = []

            def fake(url, timeout=None, context=None):
                seen.append(context)
                raise Stop()

            env = {k: v for k, v in os.environ.items() if k != tp.LAX_X509_ENV}
            if value is not None:
                env[tp.LAX_X509_ENV] = value
            lr.tp._lax_said = False
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(lr.urllib.request, "urlopen", fake), \
                    mock.patch.object(lr, "denylisted_names", lambda pins: set()), \
                    contextlib.redirect_stderr(io.StringIO()):
                lr.preflight()  # the fetch fails: the run goes on with the pins (soft preflight)
            self.assertEqual(len(seen), 1)
            self.assertIsInstance(seen[0], ssl.SSLContext)  # None would mean the default, unchecked here
            return seen[0]

        strict = run(None)
        self.assertTrue(strict.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertEqual(strict.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(strict.check_hostname)
        self.assertTrue(run("0").verify_flags & ssl.VERIFY_X509_STRICT)
        lax = run("1")
        self.assertFalse(lax.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertEqual(lax.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(lax.check_hostname)


class FakePage:
    """What `urlopen` returns: a context manager with `read`."""

    def __init__(self, text=None, size=None):
        self.data = text.encode() if text is not None else b"x" * size

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.data if n < 0 else self.data[:n]


def real_page(pins, **override):
    """A page that lists every pinned name with its pinned address, with `override` name -> address."""
    return page(*(entry(k, f"http://{override.get(k, v)}/") for k, v in pins.items()))


class SoftPreflight(unittest.TestCase):
    """The list page is a freshness cross-check. If it cannot be fetched, the run goes on with the
    pins and a warning. If it is fetched, it is enforced as before. The allowed set is the pins."""

    UNREACHABLE = {
        "http_403": lambda: urllib.error.HTTPError("https://x.invalid/", 403, "Forbidden", {}, io.BytesIO()),
        "http_500": lambda: urllib.error.HTTPError("https://x.invalid/", 500, "Error", {}, io.BytesIO()),
        "urlerror": lambda: urllib.error.URLError("no route"),
        "timeout": lambda: TimeoutError("timed out"),
        "socket_timeout": lambda: socket.timeout("timed out"),
        "ssl_error": lambda: ssl.SSLError("handshake failed"),
        "ssl_cert": lambda: ssl.SSLCertVerificationError("bad certificate"),
        "other": lambda: RuntimeError("anything"),
    }

    def run_preflight(self, opener):
        lr.PREFLIGHT["list"] = None
        err = io.StringIO()
        with mock.patch.object(lr.urllib.request, "urlopen", opener), \
                mock.patch.object(lr, "denylisted_names", lambda pins: set()), \
                contextlib.redirect_stderr(err):
            try:
                return lr.preflight(), err.getvalue()
            finally:
                self.state = lr.PREFLIGHT["list"]

    @staticmethod
    def failing(make):
        def fake(url, timeout=None, context=None):
            raise make()
        return fake

    @staticmethod
    def serving(text=None, size=None):
        return lambda url, timeout=None, context=None: FakePage(text, size)

    def test_an_unreachable_page_warns_once_and_continues(self):
        for name, make in self.UNREACHABLE.items():
            with self.subTest(name):
                (pins, denied, listed, gone, second, parallel), err = self.run_preflight(self.failing(make))
                self.assertEqual(self.state, "list_unreachable")
                self.assertEqual(err.strip(), lr.LIST_WARNING)
                self.assertEqual(listed, {})
                self.assertEqual(gone, [])

    def test_known_false_the_caught_http_error_is_closed_so_nothing_else_reaches_stderr(self):
        class Spy(urllib.error.HTTPError):
            closed_by_code = False

            def close(self):
                Spy.closed_by_code = True
                super().close()

        make = lambda: Spy("https://x.invalid/", 403, "Forbidden", {}, io.BytesIO(b"denied"))
        _, err = self.run_preflight(self.failing(make))
        self.assertTrue(Spy.closed_by_code)
        self.assertEqual(err.strip(), lr.LIST_WARNING)
        self.assertEqual(err.count("\n"), 1)  # a second line (for example a ResourceWarning) fails here

    def test_the_warning_names_no_url_and_no_host(self):
        w = lr.LIST_WARNING
        self.assertIn("Tor Project onion list page", w)
        for bad in ("http", "torproject.org", ".onion", "403"):
            self.assertNotIn(bad, w)

    def test_known_false_the_allowed_set_never_widens_when_the_page_is_unreachable(self):
        committed = lr.tp.load_pins()
        for name, make in self.UNREACHABLE.items():
            with self.subTest(name):
                (pins, _d, _l, _g, second, parallel), _ = self.run_preflight(self.failing(make))
                self.assertEqual(pins, committed)
                self.assertEqual(set(pins.values()), lr.PINNED_ADDRS)
                self.assertTrue({second, *parallel} <= set(committed))

    def test_known_false_a_reachable_page_cannot_widen_the_set_either(self):
        committed = lr.tp.load_pins()
        extra = page(entry("www.torproject.org", f"http://{committed['www.torproject.org']}/"),
                     entry("evil.torproject.org", f"http://{C}/"))
        (pins, _d, listed, _g, second, parallel), _ = self.run_preflight(self.serving(extra))
        self.assertEqual(pins, committed)
        self.assertIn("evil.torproject.org", listed)
        self.assertNotIn("evil.torproject.org", [second, *parallel])

    def test_a_reachable_good_page_is_checked_without_a_warning(self):
        (pins, _d, listed, gone, _s, _p), err = self.run_preflight(self.serving(real_page(lr.PINS)))
        self.assertEqual(self.state, "list_checked")
        self.assertEqual(err, "")
        self.assertEqual(listed, dict(lr.PINS))
        self.assertEqual(gone, [])

    def test_known_false_a_reachable_page_with_another_address_for_a_pin_still_refuses(self):
        text = real_page(lr.PINS, **{"onion.torproject.org": C})
        lr.PREFLIGHT["list"] = None
        with self.assertRaises(lr.tp.ListError):
            self.run_preflight(self.serving(text))

    def test_a_reachable_page_that_drops_a_pinned_name_is_reported_as_gone_not_refused(self):
        # As before this change: a service can go away, so a missing name is not an error.
        pins = {k: v for k, v in lr.PINS.items() if k != "support.torproject.org"}
        (_p, _d, listed, gone, _s, _pp), _ = self.run_preflight(self.serving(real_page(pins)))
        self.assertEqual(gone, ["support.torproject.org"])
        self.assertEqual(self.state, "list_checked")

    BLOCK_PAGES = {
        "proxy_block_page": "<html><body>Access denied by the proxy</body></html>",
        "empty": "",
        "no_entries": page(),
        "entries_without_onion_links": page(entry("www.torproject.org"), entry("blog.torproject.org")),
        "entry_of_another_domain": page(entry("evil.example.com", f"http://{C}/")),
    }

    def test_a_fetched_page_with_no_entries_is_unusable_warns_and_continues(self):
        for name, text in self.BLOCK_PAGES.items():
            with self.subTest(name):
                (pins, _d, listed, gone, _s, _p), err = self.run_preflight(self.serving(text))
                self.assertEqual(self.state, "list_unusable")
                self.assertEqual(err.strip(), lr.LIST_WARNING_UNUSABLE)
                self.assertEqual((listed, gone), ({}, []))

    def test_the_unusable_warning_names_no_url_and_no_host(self):
        for bad in ("http", "torproject.org", ".onion", "403"):
            self.assertNotIn(bad, lr.LIST_WARNING_UNUSABLE)
        self.assertNotEqual(lr.LIST_WARNING_UNUSABLE, lr.LIST_WARNING)

    def test_known_false_the_allowed_set_never_widens_when_the_page_is_unusable(self):
        committed = lr.tp.load_pins()
        for name, text in self.BLOCK_PAGES.items():
            with self.subTest(name):
                (pins, _d, listed, _g, second, parallel), _ = self.run_preflight(self.serving(text))
                self.assertEqual(pins, committed)
                self.assertEqual(set(pins.values()), lr.PINNED_ADDRS)
                self.assertTrue({second, *parallel} <= set(committed))

    def test_known_false_a_page_with_entries_is_never_unusable(self):
        (_p, _d, listed, _g, _s, _pp), err = self.run_preflight(self.serving(real_page(lr.PINS)))
        self.assertEqual(self.state, "list_checked")
        self.assertEqual(err, "")

    def test_known_false_a_reachable_page_over_the_cap_still_refuses(self):
        with self.assertRaises(lr.tp.ListError):
            self.run_preflight(self.serving(size=tp.MAX_BYTES + 10))

    def test_known_false_a_reachable_page_with_two_addresses_for_a_name_still_refuses(self):
        text = page(entry("www.torproject.org", f"http://{A}/", f"http://{B}/"))
        with self.assertRaises(lr.tp.ListError):
            self.run_preflight(self.serving(text))

    def test_the_result_row_carries_the_preflight_field(self):
        pins = lr.PINS
        for state, status in (("list_unreachable", "info"), ("list_unusable", "info"), ("list_checked", "pass")):
            lr.RESULTS[:] = []
            lr.PREFLIGHT["list"] = state
            with contextlib.redirect_stdout(io.StringIO()) as out:
                lr.rec_list_read({}, pins, [], "onion.torproject.org")
            row = lr.RESULTS[-1]
            self.assertEqual((row["scenario"], row["check"], row["status"], row["preflight"]),
                             ("setup", "tor_project_list_read", status, state))
            self.assertIn(f'"preflight": "{state}"', out.getvalue())
        lr.RESULTS[:] = []

    def row_for(self, state, gone=()):
        lr.RESULTS[:] = []
        lr.PREFLIGHT["list"] = state
        with contextlib.redirect_stdout(io.StringIO()):
            lr.rec_list_read({}, lr.PINS, list(gone), "onion.torproject.org")
        row = lr.RESULTS[-1]
        lr.RESULTS[:] = []
        return row

    def test_the_soft_rows_carry_the_pins_digest_and_a_checked_row_does_not(self):
        import hashlib
        with open(tp.PINS_FILE, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()[:16]
        for state in ("list_unreachable", "list_unusable"):
            self.assertEqual(self.row_for(state)["pins_sha256"], want)
        self.assertNotIn("pins_sha256", self.row_for("list_checked"))
        self.assertRegex(want, r"^[0-9a-f]{16}$")

    def test_known_false_a_changed_pins_file_changes_the_digest(self):
        with tempfile.TemporaryDirectory() as d:
            one, two = os.path.join(d, "a"), os.path.join(d, "b")
            with open(tp.PINS_FILE) as f:
                text = f.read()
            for path, extra in ((one, ""), (two, "# one more line\n")):
                with open(path, "w") as f:
                    f.write(text + extra)
            self.assertEqual(tp.pins_digest(one), tp.pins_digest(tp.PINS_FILE))
            self.assertNotEqual(tp.pins_digest(one), tp.pins_digest(two))

    def test_a_checked_page_that_covers_none_of_the_pins_is_info_not_pass(self):
        self.assertEqual(self.row_for("list_checked", gone=sorted(lr.PINS))["status"], "info")
        self.assertEqual(self.row_for("list_checked", gone=sorted(lr.PINS)[1:])["status"], "pass")
        self.assertEqual(self.row_for("list_checked")["status"], "pass")

    def test_a_page_with_only_unpinned_entries_gives_an_info_row_end_to_end(self):
        text = page(entry("other.torproject.org", f"http://{C}/"))
        (pins, _d, listed, gone, _s, _p), _ = self.run_preflight(self.serving(text))
        self.assertEqual((self.state, sorted(gone)), ("list_checked", sorted(lr.PINS)))
        lr.RESULTS[:] = []
        with contextlib.redirect_stdout(io.StringIO()):
            lr.rec_list_read(listed, pins, gone, "onion.torproject.org")
        self.assertEqual(lr.RESULTS[-1]["status"], "info")
        lr.RESULTS[:] = []

    def run_main(self, opener):
        out, err = io.StringIO(), io.StringIO()
        env = {**os.environ, "ONION_LIVE": "1"}
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", ["live_run.py", "--preflight"]), \
                mock.patch.object(lr.urllib.request, "urlopen", opener), \
                mock.patch.object(lr, "denylisted_names", lambda pins: set()), \
                mock.patch.object(lr, "denylist_md5s", lambda: set()), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lr.main()
        return code, out.getvalue(), err.getvalue()

    def test_the_preflight_command_exits_0_and_says_list_unreachable(self):
        code, out, err = self.run_main(self.failing(self.UNREACHABLE["http_403"]))
        self.assertEqual(code, 0)
        self.assertIn("preflight: list_unreachable", out)
        self.assertIn(f"pins file sha256 (first 16): {tp.pins_digest()}", out)
        self.assertNotIn("preflight: ok", out)
        self.assertIn(lr.LIST_WARNING, err)

    def test_the_preflight_command_exits_0_and_says_list_unusable_for_a_block_page(self):
        code, out, err = self.run_main(self.serving(self.BLOCK_PAGES["proxy_block_page"]))
        self.assertEqual(code, 0)
        self.assertIn("preflight: list_unusable", out)
        self.assertIn(f"pins file sha256 (first 16): {tp.pins_digest()}", out)
        self.assertNotIn("preflight: ok", out)
        self.assertIn(lr.LIST_WARNING_UNUSABLE, err)

    def test_the_preflight_command_still_exits_2_on_a_contradicting_page(self):
        code, out, err = self.run_main(self.serving(real_page(lr.PINS, **{"onion.torproject.org": C})))
        self.assertEqual(code, 2)
        self.assertIn("refusing to run", err)

    def test_the_watch_run_reports_the_same_field(self):
        spec = importlib.util.spec_from_file_location("watch_live", os.path.join(HERE, "watch_live.py"))
        wl = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wl)
        wl.lr = lr
        self.run_preflight(self.failing(self.UNREACHABLE["http_403"]))  # sets the state
        lr.PREFLIGHT["list"] = None
        err = io.StringIO()
        with mock.patch.object(lr.urllib.request, "urlopen", self.failing(self.UNREACHABLE["http_403"])), \
                mock.patch.object(lr, "denylisted_names", lambda pins: set()), \
                mock.patch.object(wl.wc, "no_other_hosts", lambda *a: []), \
                contextlib.redirect_stderr(err):
            *_, state, gone = wl.preflight()
        self.assertEqual(state, "list_unreachable")
        rows = []
        with mock.patch.object(wl, "rec", lambda *a, **k: rows.append((a, k))):
            wl.rec_list_read(0, lr.PINS, 0, {"www": "www.torproject.org"}, state, [])
            wl.rec_list_read(0, lr.PINS, 0, {"www": "www.torproject.org"}, "list_unusable", [])
            wl.rec_list_read(5, lr.PINS, 0, {"www": "www.torproject.org"}, "list_checked", [])
            wl.rec_list_read(5, lr.PINS, 0, {"www": "www.torproject.org"}, "list_checked", sorted(lr.PINS))
        self.assertEqual([(a[2], k["preflight"]) for a, k in rows],
                         [("info", "list_unreachable"), ("info", "list_unusable"), ("pass", "list_checked"),
                          ("info", "list_checked")])
        self.assertEqual([k.get("pins_sha256") for a, k in rows],
                         [tp.pins_digest(), tp.pins_digest(), None, None])


def plant(text):
    """Source text for the scan below, with `@@` removed. The patterns and the planted lines are
    written with `@@` so this file does not match its own scan."""
    return text.replace("@@", "")


# name -> regex. A hit means a way to weaken or skip certificate checks.
SCAN = {
    "cert-none": plant(r"CERT@@_NONE"),
    "hostname-off": plant(r"check_hostname\s*=(?!=)(?!\s*True\b)"),  # also a non-literal value
    "unverified-context": plant(r"_create_unver@@ified_context|_create_std@@lib_context"),
    "verify-mode-assigned": plant(r"verify_@@mode\s*=(?!=)"),
    "verify-false": plant(r"verify\s*=\s*Fal@@se"),
    # A client context must be made with PROTOCOL_TLS_CLIENT (server contexts are fine here).
    "bare-sslcontext": plant(r"SSLCont@@ext\((?!\s*(ssl\.)?PROTOCOL_TLS_(CLIENT|SERVER)\b)"),
    "setattr-tls": plant(r"setattr\([^)]*(check_host@@name|verify_@@mode|verify_fl@@ags)"),
    "default-context-replaced": plant(r"_create_default_https_@@context\s*=(?!=)"),
}
VERIFY_FLAGS_ASSIGN = re.compile(plant(r"verify_fl@@ags\s*[&|^]?=(?!=)"))
# The one assignment of verify_flags that live scripts may have.
ALLOWED_VERIFY_FLAGS = ("tp_list.py", plant("ctx.verify_fl@@ags &= ~ssl.VERIFY_X509_STRICT"))


def scan(text, filename="x.py"):
    """Names of the SCAN patterns that match, plus `verify-flags-assigned` for any `verify_flags`
    assignment other than the one allowed line of tp_list.py."""
    hits = [k for k, pat in SCAN.items() if re.search(pat, text)]
    for line in text.splitlines():
        if VERIFY_FLAGS_ASSIGN.search(line) and (filename, line.strip()) != ALLOWED_VERIFY_FLAGS:
            hits.append("verify-flags-assigned")
            break
    return hits


class TlsScan(unittest.TestCase):
    """A heuristic text scan, not a gate: it catches the usual ways to switch certificate checks off
    in `tests/live/*.py`, and it can be bypassed on purpose. The real checks are the context tests
    above."""

    PLANTED = {
        "cert-none": "x.verify_@@mode = ssl.CERT@@_NONE",
        "hostname-off": ["ctx.check_host@@name = Fal@@se", "ctx.check_host@@name = flag", "ctx.check_host@@name=0"],
        "unverified-context": ["ssl._create_unver@@ified_context()", "ssl._create_std@@lib_context()"],
        "verify-mode-assigned": "ctx.verify_@@mode = 0",
        "verify-false": "fetch(url, verify=Fal@@se)",
        "bare-sslcontext": ["c = ssl.SSLCont@@ext()", "c = ssl.SSLCont@@ext(ssl.PROTOCOL_TLS)", "SSLCont@@ext(proto)"],
        "setattr-tls": ["setattr(ctx, 'check_host@@name', False)", "setattr(ctx, \"verify_@@mode\", 0)",
                        "setattr(ctx, 'verify_fl@@ags', 0)"],
        "default-context-replaced": "ssl._create_default_https_@@context = ssl._create_unver@@ified_context",
        "verify-flags-assigned": ["ctx.verify_fl@@ags = 0", "ctx.verify_fl@@ags |= 1", "c.verify_fl@@ags &= ~ssl.VERIFY_X509_STRICT"],
    }
    FINE = [
        "ctx = ssl.SSLCont@@ext(ssl.PROTOCOL_TLS_CLIENT)",
        "srv = ssl.SSLCont@@ext(ssl.PROTOCOL_TLS_SERVER)",
        "ctx.check_host@@name = True",
        "assert ctx.check_host@@name == Fal@@se",
        "if ctx.verify_fl@@ags & ssl.VERIFY_X509_STRICT: pass",
        "self.assertEqual(a.verify_fl@@ags | ssl.VERIFY_X509_STRICT, b.verify_fl@@ags)",
        "ctx = ssl.create_default_context()",
    ]

    def test_known_false_each_planted_line_is_found(self):
        for name, lines in self.PLANTED.items():
            for line in [lines] if isinstance(lines, str) else lines:
                self.assertIn(name, scan(plant(line), "other.py"), plant(line))

    def test_lines_that_are_fine_are_not_flagged(self):
        for line in self.FINE:
            self.assertEqual(scan(plant(line), "other.py"), [], plant(line))

    def test_the_one_allowed_flag_line_is_allowed_only_in_tp_list(self):
        line = ALLOWED_VERIFY_FLAGS[1]
        self.assertEqual(scan("    " + line + "\n", "tp_list.py"), [])
        self.assertEqual(scan(line, "o10_live.py"), ["verify-flags-assigned"])
        self.assertEqual(scan("ctx.verify_" + "flags = 0", "tp_list.py"), ["verify-flags-assigned"])

    def test_the_live_scripts_hold_none_of_them(self):
        files = sorted(glob.glob(os.path.join(HERE, "*.py")))
        self.assertIn(os.path.join(HERE, "tp_list.py"), files)
        self.assertIn(os.path.join(HERE, "test_tp_list.py"), files)
        for path in files:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertEqual(scan(text, os.path.basename(path)), [], os.path.basename(path))


class NonCriticalCa(unittest.TestCase):
    """A CA whose Basic Constraints are not marked critical (the case of a TLS-intercepting proxy):
    strict mode refuses it, the opt-in accepts it. Throwaway keys in a temp folder, a socket pair, no
    network."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            # As with tcpdump in `make live-check`: under CI a missing tool fails, it does not skip.
            msg = "NonCriticalCa: the openssl CLI is not on PATH, so the throwaway-CA handshake tests did not run"
            if os.environ.get("CI"):
                raise AssertionError(msg)
            print("SKIPPED " + msg, file=sys.stderr)
            raise unittest.SkipTest(msg)
        cls.dir = tempfile.mkdtemp()
        d = cls.dir
        conf = os.path.join(d, "ca.cnf")
        with open(conf, "w") as f:
            f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Test Throwaway CA\n"
                    "[ca]\nbasicConstraints=CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier=hash\n"
                    "[leaf]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:test.invalid\n"
                    "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n")

        def run(*args):
            subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-days", "2", "-config", conf, "-extensions", "ca", "-keyout", "ca.key", "-out", "ca.pem")
        run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-subj", "/CN=test.invalid", "-keyout", "leaf.key", "-out", "leaf.csr")
        run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", conf, "-extensions", "leaf", "-out", "leaf.pem")
        crit = subprocess.run(["openssl", "x509", "-in", "ca.pem", "-noout", "-text"], cwd=d, check=True,
                              capture_output=True, text=True).stdout
        assert "Basic Constraints: critical" not in crit  # the point of this CA

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def handshake(self, ctx, name="test.invalid"):
        """None when the client verifies the server, else the client's error."""
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(os.path.join(self.dir, "leaf.pem"), os.path.join(self.dir, "leaf.key"))
        a, b = socket.socketpair()

        def serve():
            try:
                with srv_ctx.wrap_socket(b, server_side=True):
                    pass
            except OSError:
                pass

        t = threading.Thread(target=serve)
        t.start()
        a.settimeout(10)
        try:
            ctx.wrap_socket(a, server_hostname=name).close()
            return None
        except ssl.SSLError as e:
            return e
        finally:
            a.close()
            t.join(10)

    def ctx(self, value=None):
        c, _ = ctx_for(value)
        c.load_verify_locations(os.path.join(self.dir, "ca.pem"))
        return c

    def test_known_false_strict_refuses_the_ca(self):
        err = self.handshake(self.ctx())
        self.assertIsNotNone(err)
        self.assertIn("Basic Constraints", str(err))

    def test_the_opt_in_accepts_the_ca(self):
        self.assertIsNone(self.handshake(self.ctx("1")))

    def test_known_false_the_opt_in_still_checks_the_host_name(self):
        self.assertIsNotNone(self.handshake(self.ctx("1"), name="other.invalid"))

    def test_known_false_the_opt_in_still_needs_a_trusted_ca(self):
        c, _ = ctx_for("1")  # default store only, the throwaway CA is not in it
        self.assertIsNotNone(self.handshake(c))


if __name__ == "__main__":
    unittest.main(verbosity=1)
