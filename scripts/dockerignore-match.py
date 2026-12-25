#!/usr/bin/env python3
"""Says whether a .dockerignore file leaves a path in the build context. Read-only.

Run: python3 -I scripts/dockerignore-match.py <.dockerignore file> <path>
Exit 0: the path stays in the context. Exit 1: it is ignored.

The rules follow Docker's matcher: a pattern is matched against the whole path and against each
parent folder of it, `*` and `?` do not cross a `/`, `**` does, `[...]` is a character class
(`^` negates), a leading `/` is dropped, the last matching rule wins, and `!` re-includes. Used by
scripts/check-dockerfiles.sh.
"""
import posixpath
import re
import sys


def class_end(pattern: str, start: int) -> int:
    """Index of the `]` that closes the `[` at `start`, or -1 (then `[` is a plain character)."""
    j = start + 1
    if j < len(pattern) and pattern[j] == "^":
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        j += 1
    while j < len(pattern):
        if pattern[j] == "\\":
            j += 2
            continue
        if pattern[j] == "]":
            return j
        j += 1
    return -1


def class_regex(body: str) -> str:
    """A `[...]` class as Docker reads it: Go regexp syntax, so `^` negates and `!` is a plain
    character. Characters that Python treats as set operators are escaped."""
    neg = body.startswith("^")
    if neg:
        body = body[1:]
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            out.append(c + body[i + 1])
            i += 2
            continue
        out.append("\\" + c if c in "[&|~" or (c == "]" and i == 0) else c)
        i += 1
    return "[" + ("^" if neg else "") + "".join(out) + "]"


def regex_of(pattern: str) -> "re.Pattern[str]":
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[" and (end := class_end(pattern, i)) > 0:
            out.append(class_regex(pattern[i + 1 : end]))
            i = end + 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("".join(out) + r"\Z")


def ignored(rules: "list[str]", path: str) -> bool:
    parts = path.split("/")
    candidates = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    result = False
    for raw in rules:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        line = posixpath.normpath(line).lstrip("/")
        rx = regex_of(line)
        if any(rx.match(c) for c in candidates):
            result = not negated
    return result


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as fh:
        return 1 if ignored(fh.read().splitlines(), sys.argv[2]) else 0


if __name__ == "__main__":
    sys.exit(main())
