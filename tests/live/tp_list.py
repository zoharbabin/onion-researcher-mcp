"""Reads the Tor Project's clearnet onion list (https://onion.torproject.org/) for the live run.

The page is untrusted input. It is only a cross-check: the hosts a live run may contact are the
ones in `pinned_hosts.txt`, and a run refuses when the page lists another address for a pinned name.
Bounded: at most `MAX_BYTES` read and `MAX_ENTRIES` entries. No regex runs over the whole page.
When the page cannot be fetched at all (`read_page_or_none`), the run goes on with the pins as they
are: the page never adds a host that a run contacts, so the allowed set is the same either way.

Offline tests with hostile pages: `tests/live/test_tp_list.py` (in `make verify`).
"""
import base64
import binascii
import datetime
import hashlib
import os
import re
import ssl
import sys
import urllib.error
from html.parser import HTMLParser

MAX_BYTES = 1 << 20
MAX_ENTRIES = 500
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,100}\.torproject\.org$")
HREF_RE = re.compile(r"^http://([a-z2-7]{56}\.onion)/?$")
PINS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pinned_hosts.txt")


class ListError(Exception):
    """The page or the pins are not what a live run may rely on."""


class _Entries(HTMLParser):
    """One entry per `<li id="NAME">`. An onion link counts for the entry it is inside, and for no
    other: the entry ends with its own `</li>`."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.entries = []  # (name, [addresses])
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "li":
            if self._depth == 0:
                if "id" in a:
                    if len(self.entries) >= MAX_ENTRIES:
                        raise ListError("the list has more than %d entries" % MAX_ENTRIES)
                    self.entries.append((a["id"] or "", []))
                    self._depth = 1
            else:
                self._depth += 1
        elif tag == "a" and self._depth:
            m = HREF_RE.match(a.get("href") or "")
            if m:
                self.entries[-1][1].append(m.group(1))

    def handle_endtag(self, tag):
        if tag == "li" and self._depth:
            self._depth -= 1


def parse(html, name_re=NAME_RE):
    """name -> onion address, for entries whose name matches `name_re` (default `*.torproject.org`)
    with one v3 onion link.

    An entry with no onion link is skipped. An entry with two different addresses, or a name that
    appears twice with different addresses, raises `ListError`."""
    if len(html.encode("utf-8", "replace")) > MAX_BYTES:
        raise ListError("the page is larger than %d bytes" % MAX_BYTES)
    p = _Entries()
    p.feed(html)
    p.close()
    out = {}
    for name, addrs in p.entries:
        if not name_re.match(name) or not addrs:
            continue
        if len(set(addrs)) != 1:
            raise ListError("two different addresses for one name")
        if out.setdefault(name, addrs[0]) != addrs[0]:
            raise ListError("a name is listed twice with different addresses")
    return out


EXTRA_MARK = "[o10-extra]"
EXTRA_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,100}\.[a-z]{2,10}$")
DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d$")
SOURCE_RE = re.compile(r"^https://[a-z0-9.\-]+(/[A-Za-z0-9._~/\-]*)?$")
# Who approved the pin and when: `owner:DATE`, or `owner-delegated:DATE` for a pin chosen by an agent
# under a delegation that the owner recorded in plans/DECISIONS.md. The date is not before the pin.
APPROVAL_RE = re.compile(r"^(owner|owner-delegated):(\d{4}-\d\d-\d\d)$")


def load_pins(path=PINS_FILE):
    """name -> address from the committed file: `name address` per line, `#` starts a comment.
    The Tor Project section ends at the line `[o10-extra]` (see `load_extra_pins`)."""
    pins = {}
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line == EXTRA_MARK:
                break
            if not line:
                continue
            name, addr = line.split()
            if not NAME_RE.match(name) or not re.fullmatch(r"[a-z2-7]{56}\.onion", addr):
                raise ListError("bad line in the pins file")
            if pins.setdefault(name, addr) != addr:
                raise ListError("a pinned name appears twice")
    return pins


def valid_v3(addr):
    """A v3 onion address with a correct checksum and version byte."""
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", addr):
        return False
    try:
        raw = base64.b32decode(addr[:-6].upper())
    except (binascii.Error, ValueError):
        return False
    if len(raw) != 35:
        return False
    pub, chk, ver = raw[:32], raw[32:34], raw[34:]
    return ver == b"\x03" and hashlib.sha3_256(b".onion checksum" + pub + ver).digest()[:2] == chk


def _day(text):
    """A real calendar date from `YYYY-MM-DD`, or None (2026-99-99 is not a date)."""
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def load_extra_pins(path=PINS_FILE, today=None):
    """name -> (address, date, source, approval) from the `[o10-extra]` section:
    `name address date source approval`. Hosts that are not the Tor Project's. Every line needs a
    v3 address with a valid checksum, a date, an https source and an approval (`owner:DATE` or
    `owner-delegated:DATE`), both dates real and not in the future, the approval not before the pin,
    so a host cannot be added without saying where its address came from and who agreed. An address that is
    also a Tor Project pin, or a name that appears twice, is refused."""
    extra, in_extra = {}, False
    tor = load_pins(path)
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line == EXTRA_MARK:
                in_extra = True
                continue
            if not in_extra or not line:
                continue
            parts = line.split()
            if len(parts) != 5:
                raise ListError("bad line in the extra pins: name address date source approval")
            name, addr, date, source, approval = parts
            ap = APPROVAL_RE.match(approval)
            if not (EXTRA_NAME_RE.match(name) and valid_v3(addr)
                    and DATE_RE.match(date) and SOURCE_RE.match(source) and ap):
                raise ListError("bad field in the extra pins")
            pin_day, ok_day = _day(date), _day(ap.group(2))
            if pin_day is None or ok_day is None:
                raise ListError("a date in the extra pins is not a real date")
            if ok_day < pin_day:
                raise ListError("an approval is dated before its pin")
            if ok_day > (today or datetime.date.today()):
                raise ListError("an approval is dated in the future")
            if name in extra or addr in tor.values() or name in tor:
                raise ListError("an extra pin repeats a name or a Tor Project pin")
            extra[name] = (addr, date, source, approval)
    return extra


def check_against_pins(listed, pins):
    """Refuses a page that lists another address for a pinned name. Returns the pinned names the
    page no longer lists (not an error: a service can go away)."""
    for name, addr in listed.items():
        if name in pins and pins[name] != addr:
            raise ListError("the page lists a different address for a pinned name")
    return sorted(set(pins) - set(listed))


def require_pinned(names, pins):
    """Every name a run is about to use must be pinned. A name the page added is not."""
    for n in names:
        if n not in pins:
            raise ListError("a service chosen for the run is not in the pinned set")


LAX_X509_ENV = "ONION_LIVE_TLS_LAX_X509"
_lax_said = False


def tls_context(environ=None):
    """The TLS context for the clearnet https fetches of a live run (the list fetch of the preflight
    and the index reads of `o10_live`): the default context, same CA store, certificate and host
    name checks on. Exactly `ONION_LIVE_TLS_LAX_X509=1` clears one flag, `VERIFY_X509_STRICT`, for a
    TLS-intercepting proxy whose trusted root CA fails Python's strict X.509 checks (for example a CA
    with Basic Constraints not marked critical). It never turns verification off. Prints one line to
    stderr, the first time it is active in this process."""
    global _lax_said
    ctx = ssl.create_default_context()
    if (os.environ if environ is None else environ).get(LAX_X509_ENV) == "1":
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if not _lax_said:
            _lax_said = True
            print("%s=1: strict X.509 check (VERIFY_X509_STRICT) is off for clearnet index fetches; "
                  "certificate and host name checks stay on" % LAX_X509_ENV, file=sys.stderr)
    return ctx


def read_page(opener, url="https://onion.torproject.org/"):
    """The page text, at most `MAX_BYTES`. `opener(url)` returns a file-like object."""
    with opener(url) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ListError("the page is larger than %d bytes" % MAX_BYTES)
    return data.decode("utf-8", "replace")


def pins_digest(path=PINS_FILE):
    """First 16 hex digits of the SHA-256 of the pins file, so a drift of the pins shows in a result."""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


LIST_CHECKED = "list_checked"
LIST_UNREACHABLE = "list_unreachable"
LIST_UNUSABLE = "list_unusable"  # fetched, but it holds no entries: a block page, not the list
LIST_NOT_CHECKED = (LIST_UNREACHABLE, LIST_UNUSABLE)


def read_page_or_none(opener, url="https://onion.torproject.org/"):
    """`read_page`, or None when the fetch fails for any reason (a proxy answering 403, no route, a
    timeout, a TLS error). A page that was fetched but is too large still raises `ListError`: that
    page was read and is not plausible."""
    try:
        return read_page(opener, url)
    except ListError:
        raise
    except Exception as e:
        if isinstance(e, urllib.error.HTTPError):
            e.close()  # it holds the response body: release it, or Python 3.14 warns when it is collected
        return None
