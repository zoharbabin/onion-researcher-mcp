#!/usr/bin/env python3
"""No shipped file turns on `open` mode. Read-only.

Run: python3 -I scripts/check-open-mode.py [--root <repo folder>]   (needs Python 3.11, for tomllib)

`open` mode lets the server fetch any valid v3 onion that policy does not refuse (plan 8.1). Only
an operator may choose it, in their own config/policy.toml, together with `allow_open_mode = true`.
A file we ship must never do that for them.

What is read, and how:

| Where | How |
|---|---|
| `*.toml` | Parsed with `tomllib`. Keys and values are decoded, so escapes, quoted keys, dotted keys, inline tables and single quotes all read as the server would read them. A file that does not parse is a failure. |
| `*.json` | Parsed with `json`, same walk. |
| fenced blocks in `*.md` | A block tagged `toml` or untagged is parsed as TOML (a block that does not parse is scanned as text). A block tagged `json` is parsed as JSON. Every other block is scanned as text. Prose outside fences is not read. |
| everything else (YAML, shell, Python) | Scanned as text after `\\uXXXX`, `\\UXXXXXXXX`, `\\xNN` and `\\"` escapes are decoded. Case is ignored. |

Roots: README.md, docs/, examples/, .claude-plugin/, agents/, compose*.yaml, docker/, tests/
and .github/. Rust files are not read: the stdio tests start `open` mode only against a fake
origin, and the live-network rule in AGENTS.md covers them.

A failure is a `mode` that is `open` or an `allow_open_mode` that is true, at any depth. Either one
alone fails: shipping the flag turned on is as wrong as shipping the mode.
"""
import argparse
import json
import pathlib
import re
import sys
import tomllib

ROOTS = [
    "README.md",
    "docs",
    "examples",
    ".claude-plugin",
    "agents",
    "docker",
    "tests",
    ".github",
]
# Files that may set open mode, each with the reason. Keep this empty unless a file really
# needs it, and say why the live-network rule in AGENTS.md does not touch it. Keys are paths
# relative to the repo root, with `/`.
ALLOW: dict[str, str] = {}

SKIP_SUFFIX = {".rs", ".png", ".jpg", ".gz", ".sha256", ".csv", ".lock"}
TEXT_COMMENT = {".yaml", ".yml", ".sh", ".py"}
FENCE = re.compile(r"^(?P<mark>```|~~~)[ \t]*(?P<lang>[A-Za-z0-9_+-]*)[^\n]*\n(?P<body>.*?)^(?P=mark)[ \t]*$", re.M | re.S)
ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})")
MODE = re.compile(r"""(?<![A-Za-z0-9_])["']?mode["']?\s*[:=]\s*["']?open["']?(?![A-Za-z0-9_-])""", re.I)
FLAG = re.compile(r"""["']?allow_open_mode["']?\s*[:=]\s*["']?true(?![A-Za-z0-9_-])""", re.I)


def decode(text: str) -> str:
    """Undoes the escapes a quoted key or value may use to hide a word."""

    def one(m: re.Match[str]) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        try:
            return chr(int(code, 16))
        except (ValueError, OverflowError):
            return m.group(0)

    return ESCAPE.sub(one, text).replace('\\"', '"')


def walk(node: object) -> list[str]:
    """The settings found in parsed data, at any depth."""
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "mode" and isinstance(v, str) and v.lower() == "open":
                found.append('mode = "open"')
            if k == "allow_open_mode" and v is True:
                found.append("allow_open_mode = true")
            found.extend(walk(v))
    elif isinstance(node, list):
        for v in node:
            found.extend(walk(v))
    return found


def scan_text(text: str, strip_comments: bool) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for n, line in enumerate(text.splitlines(), 1):
        code = decode(line)
        if strip_comments:
            code = code.split("#", 1)[0]
        if MODE.search(code):
            out.append((n, 'mode = "open"'))
        if FLAG.search(code):
            out.append((n, "allow_open_mode = true"))
    return out


def scan_toml(text: str) -> list[str] | None:
    """The settings in TOML text, or `None` when it does not parse."""
    try:
        return walk(tomllib.loads(text))
    except tomllib.TOMLDecodeError:
        return None


def scan_json(text: str) -> list[str] | None:
    try:
        return walk(json.loads(text))
    except ValueError:
        return None


def scan_markdown(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for m in FENCE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        lang = m.group("lang").lower()
        body = m.group("body")
        parsed: list[str] | None = None
        if lang in ("toml", ""):
            parsed = scan_toml(body)
        elif lang == "json":
            parsed = scan_json(body)
        if parsed is not None:
            out.extend((line, what) for what in parsed)
        else:
            out.extend((line + n, what) for n, what in scan_text(body, False))
    return out


def files_of(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for name in ROOTS:
        p = root / name
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            found.extend(sorted(x for x in p.rglob("*") if x.is_file()))
    found.extend(sorted(x for x in root.glob("compose*.y*ml") if x.is_file()))
    return found


def problems(root: pathlib.Path, allow: dict[str, str] | None = None) -> list[str]:
    allow = ALLOW if allow is None else allow
    out: list[str] = []
    for f in files_of(root):
        rel = f.relative_to(root).as_posix()
        if f.suffix in SKIP_SUFFIX or rel in allow:
            continue
        try:
            text = f.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        hits: list[tuple[int, str]] = []
        if f.suffix == ".toml":
            parsed = scan_toml(text)
            if parsed is None:
                out.append(f"{rel}: not valid TOML, so it cannot be checked")
            else:
                hits = [(0, what) for what in parsed]
        elif f.suffix == ".json":
            parsed = scan_json(text)
            if parsed is None:
                hits = scan_text(text, False)
            else:
                hits = [(0, what) for what in parsed]
        elif f.suffix == ".md":
            hits = scan_markdown(text)
        else:
            hits = scan_text(text, f.suffix in TEXT_COMMENT)
        for n, what in hits:
            where = f"{rel}:{n}" if n else rel
            out.append(f"{where}: sets {what} in a shipped file")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(pathlib.Path(__file__).resolve().parent.parent))
    root = pathlib.Path(ap.parse_args().root)
    found = problems(root)
    for line in found:
        print(line, file=sys.stderr)
    if found:
        return 1
    print("check-open-mode: no shipped file turns on open mode")
    return 0


if __name__ == "__main__":
    sys.exit(main())
