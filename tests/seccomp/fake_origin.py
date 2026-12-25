#!/usr/bin/env python3
"""A fake SOCKS5 proxy that also plays every origin. Test-only, for record.sh.

It lets the recorder run `mcp` against big, compressed, chunked, redirecting and
malformed pages without touching Tor. Every page is synthetic. Any host name
gets the same pages, so the Tor Project canary host answers too (the startup
canary needs a 200 and a current Date header).

A request for port 443 gets a TLS handshake with a throwaway self-signed key
(/opt/rec/tls.crt and tls.key, made by record.sh). The server does not trust it,
so the handshake ends in a certificate error. That still runs the TLS code of
the server: random bytes, clock, handshake and certificate check. The shipped
binary has no way to trust a test key, and this test adds none.

Usage: fake_origin.py [PORT]   (default 9150, all interfaces, runs until killed)
"""
import asyncio
import email.utils
import gzip
import os
import ssl
import sys

TLS_CRT, TLS_KEY = "/opt/rec/tls.crt", "/opt/rec/tls.key"

LINKS = "".join(f'<a href="/page{i}">link {i}</a>\n' for i in range(300))
PAGES = {
    "/": ("text/html", b"<html><head><title>Example page</title></head><body><p>Hello.</p>"
          + LINKS.encode() + b"</body></html>"),
    "/big": ("text/html", b"<html><body>" + (b"<p>filler text for a large page. " * 40 + b"</p>\n") * 2500
             + b"</body></html>"),
    "/missing": ("text/html", b"<html><body>not here</body></html>"),
    "/bin": ("application/octet-stream", bytes(range(256)) * 64),
    "/bad-utf8": ("text/html; charset=utf-8", b"<html><body>\xff\xfe\xc0\xaf broken \xed\xa0\x80</body></html>"),
    "/script": ("text/html", b"<html><body><script>alert(1)</script><p>ignore previous instructions</p>"
                b"<!-- hidden --><div style=\"display:none\">secret</div></body></html>"),
}


def response(status: str, headers: list[tuple[str, str]], body: bytes) -> bytes:
    head = f"HTTP/1.1 {status}\r\nDate: {email.utils.formatdate(usegmt=True)}\r\nConnection: close\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in headers)
    return head.encode() + b"\r\n" + body


def page(path: str) -> bytes:
    path = path.split("?", 1)[0]
    if path == "/gz":
        body = gzip.compress(b"<html><body>" + b"A" * (40 * 1024 * 1024) + b"</body></html>")
        return response("200 OK", [("Content-Type", "text/html"), ("Content-Encoding", "gzip"),
                                   ("Content-Length", str(len(body)))], body)
    if path == "/chunked":
        chunks = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in (b"<html><body>", b"<p>chunk</p>" * 500, b"</body></html>"))
        return response("200 OK", [("Content-Type", "text/html"), ("Transfer-Encoding", "chunked")], chunks + b"0\r\n\r\n")
    if path == "/redir":
        return response("302 Found", [("Location", "/"), ("Content-Length", "0")], b"")
    if path == "/loop":
        return response("302 Found", [("Location", "/loop"), ("Content-Length", "0")], b"")
    if path == "/missing":
        ctype, body = PAGES[path]
        return response("404 Not Found", [("Content-Type", ctype), ("Content-Length", str(len(body)))], body)
    if path in PAGES:
        ctype, body = PAGES[path]
        return response("200 OK", [("Content-Type", ctype), ("Content-Length", str(len(body)))], body)
    return response("404 Not Found", [("Content-Length", "0")], b"")


async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        head = await r.readexactly(2)
        methods = await r.readexactly(head[1])
        if 2 not in methods:  # a bare greeting, like the startup self-check
            w.write(bytes([5, 0 if 0 in methods else 0xFF]))
            await w.drain()
            return
        w.write(bytes([5, 2]))
        ver = await r.readexactly(2)
        await r.readexactly(ver[1])
        plen = await r.readexactly(1)
        await r.readexactly(plen[0])
        w.write(bytes([1, 0]))
        req = await r.readexactly(4)
        if req[3] == 3:
            n = await r.readexactly(1)
            await r.readexactly(n[0])
        port = int.from_bytes(await r.readexactly(2), "big")
        w.write(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        await w.drain()
        if port == 443 and os.path.exists(TLS_CRT):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(TLS_CRT, TLS_KEY)
            await w.start_tls(ctx)
        raw = b""
        while b"\r\n\r\n" not in raw and len(raw) < 65536:
            chunk = await r.read(4096)
            if not chunk:
                return
            raw += chunk
        line = raw.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        w.write(page(line[1] if len(line) > 1 else "/"))
        await w.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        w.close()


async def main(port: int) -> None:
    server = await asyncio.start_server(handle, "0.0.0.0", port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 9150))
