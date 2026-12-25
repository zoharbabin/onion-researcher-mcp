#!/usr/bin/env python3
"""Control matrix gate. Read-only.

Reads compliance/controls.toml and fails when:
  - a control is missing a field or has a duplicate id
  - a control whose phase is <= current_phase is not `enforced`
  - an `enforced` control has no checks, or a check does not resolve

Check forms:
  script:<path>      the file exists and a gate runs it. A gate is a Makefile target that
                     `make verify` depends on, a target a workflow runs with `make <target>`,
                     or a script path named in ci.yml or release.yml.
  manual:<path>      the file exists and a Makefile target runs it, but no gate does (Docker
                     and Tor suites). It does not count as proof on its own: an enforced
                     control needs at least one check that is not `manual:`.
  test:<fn_name>     a Rust test function with that name exists under crates/ or tests/: a real
                     fn (not in a comment or a string) with a test attribute (`#[test]`,
                     `#[tokio::test]` and the like) directly above it, and no `#[ignore]`
  ci:<job>           a job id exists in .github/workflows/ci.yml: a key indented two spaces
                     under the top level `jobs:`. Other keys (`on: push`, `env`) do not count.
  workflow:<file>:<job>
                     the same rule for .github/workflows/<file>. For release controls that
                     only a tag run or a manual workflow can prove.

Limit of `test:`. The check reads source text. It does not compile, so it cannot see a test
that `#[cfg(...)]` turns off, or a file that no `mod` includes. A control that needs more than
a named test should also list a gate script.

Run: python3 -I scripts/check-controls.py [--root <repo folder>]
"""
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ("ci.yml", "release.yml")
REQUIRED = ("id", "statement", "plan", "phase", "status", "checks")
STATUSES = ("planned", "enforced")


def strip_rust(src: str) -> str:
    """The source with comments, string literals and char literals blanked out (newlines kept),
    so a name that only appears there cannot match."""
    out = list(src)
    n = len(src)
    i = 0

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    def ident_before(k: int) -> bool:
        return k >= 0 and (src[k].isalnum() or src[k] == "_")

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif (
            c == "r"
            and (not ident_before(i - 1) or (src[i - 1] == "b" and not ident_before(i - 2)))
            and RAW_STRING_OPEN.match(src, i)
        ):
            hashes = len(RAW_STRING_OPEN.match(src, i).group(1))
            end = src.find('"' + "#" * hashes, i + 2 + hashes)
            j = n if end < 0 else end + 1 + hashes
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            m = CHAR_LITERAL.match(src, i)
            if m:
                blank(i, m.end())
                i = m.end()
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


RAW_STRING_OPEN = re.compile(r'r(#*)"')
CHAR_LITERAL = re.compile(r"'(?:\\[^'\n]{1,12}|[^'\\\n])'")
QUALIFIERS = re.compile(r"(?:\bpub(?:\s*\([^)]*\))?|\basync|\bconst|\bunsafe|\bextern)\s*$")
TEST_ATTR = re.compile(r"(?:[A-Za-z_]\w*::)*test(?:\s*\(.*\))?", re.S)
IGNORE_ATTR = re.compile(r"ignore\b|cfg_attr\b.*\bignore\b", re.S)


def attributes_above(text: str, pos: int) -> list[str]:
    """The attributes written directly above the item that starts at `pos`. Comments are already
    blanked out of `text`."""
    s = text[:pos].rstrip()
    while True:
        m = QUALIFIERS.search(s)
        if not m:
            break
        s = s[: m.start()].rstrip()
    attrs: list[str] = []
    while s.endswith("]"):
        depth, j = 0, len(s) - 1
        while j >= 0:
            if s[j] == "]":
                depth += 1
            elif s[j] == "[":
                depth -= 1
                if depth == 0:
                    break
            j -= 1
        if j < 1 or s[j - 1] != "#":
            break
        attrs.append(s[j + 1 : -1].strip())
        s = s[: j - 1].rstrip()
    return attrs


def job_ids(workflow: str) -> set[str]:
    """The ids under the top level `jobs:` key of a workflow file."""
    ids: set[str] = set()
    in_jobs = False
    for line in workflow.splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
        elif re.match(r"^\S", line) and not line.startswith("#"):
            in_jobs = False
        elif in_jobs:
            m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if m:
                ids.add(m.group(1))
    return ids


def rust_test_state(name: str) -> str:
    """`live`: some file has a real fn with this name (not in a comment or a string), a test
    attribute directly above it and no ignore. Else the closest state: `ignored`, `not_a_test`
    or `missing`."""
    pat = re.compile(rf"\bfn\s+{re.escape(name)}\s*[(<]")
    best = "missing"
    for base in ("crates", "tests"):
        for path in (ROOT / base).rglob("*.rs"):
            raw = path.read_text(encoding="utf-8", errors="replace")
            if not pat.search(raw):
                continue
            text = strip_rust(raw)
            for m in pat.finditer(text):
                attrs = attributes_above(text, m.start())
                if not any(TEST_ATTR.fullmatch(a) for a in attrs):
                    best = best if best == "ignored" else "not_a_test"
                elif any(IGNORE_ATTR.match(a) for a in attrs):
                    best = "ignored"
                else:
                    return "live"
    return best


def workflow_texts() -> list[str]:
    out = []
    for name in WORKFLOWS:
        path = ROOT / ".github/workflows" / name
        if path.is_file():
            out.append(path.read_text(encoding="utf-8"))
    return out


def makefile_targets() -> dict[str, tuple[list[str], str]]:
    """target -> (prerequisites, recipe text)"""
    targets: dict[str, tuple[list[str], list[str]]] = {}
    current = None
    for line in (ROOT / "Makefile").read_text(encoding="utf-8").splitlines():
        if line.startswith("\t"):
            if current is not None:
                targets[current][1].append(line)
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?!=)\s*(.*)$", line)
        if m and not m.group(1).startswith("."):
            current = m.group(1)
            deps = targets.setdefault(current, ([], []))[0]
            deps.extend(m.group(2).split())
        else:
            current = None
    return {k: (v[0], "\n".join(v[1])) for k, v in targets.items()}


def gate_targets() -> set[str]:
    """`verify` and everything it needs, plus every target a workflow runs with `make`."""
    targets = makefile_targets()
    todo = ["verify"]
    for text in workflow_texts():
        for m in re.finditer(r"\bmake((?:[ \t]+[A-Za-z0-9_-]+)+)", text):
            todo.extend(m.group(1).split())
    seen: set[str] = set()
    while todo:
        t = todo.pop()
        if t in seen or t not in targets:
            continue
        seen.add(t)
        todo.extend(targets[t][0])
    return seen


def run_by_gate(path: str) -> bool:
    targets = makefile_targets()
    for t in gate_targets():
        if path in targets[t][1]:
            return True
    return any(path in text for text in workflow_texts())


def run_by_makefile(path: str) -> bool:
    return any(path in recipe for _, recipe in makefile_targets().values())


def resolve(check: str) -> str | None:
    kind, _, target = check.partition(":")
    if kind in ("script", "manual"):
        if not (ROOT / target).is_file():
            return f"{kind} file not found: {target}"
        if kind == "script" and not run_by_gate(target):
            return f"script is not run by verify, ci.yml or release.yml: {target}"
        if kind == "manual" and not run_by_makefile(target):
            return f"manual suite is not run by any Makefile target: {target}"
        return None
    if kind == "test":
        state = rust_test_state(target)
        if state == "live":
            return None
        return {
            "missing": f"test fn not found: {target}",
            "not_a_test": f"test fn not found: {target} (only in a comment or string, or no test attribute)",
            "ignored": f"test fn is ignored: {target}",
        }[state]
    if kind == "ci":
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        return None if target in job_ids(ci) else f"CI job not found: {target}"
    if kind == "workflow":
        name, _, job = target.partition(":")
        path = ROOT / ".github/workflows" / name
        if not name or not job or "/" in name or not path.is_file():
            return f"workflow file not found: {target}"
        text = path.read_text(encoding="utf-8")
        return None if job in job_ids(text) else f"workflow job not found: {target}"
    return f"unknown check form: {check}"


def main() -> int:
    global ROOT
    if len(sys.argv) == 3 and sys.argv[1] == "--root":
        ROOT = pathlib.Path(sys.argv[2]).resolve()
    elif len(sys.argv) != 1:
        print("usage: check-controls.py [--root <repo folder>]", file=sys.stderr)
        return 2
    data = tomllib.loads((ROOT / "compliance/controls.toml").read_text(encoding="utf-8"))
    current = data.get("current_phase")
    if not isinstance(current, int):
        print("controls.toml: current_phase must be an integer", file=sys.stderr)
        return 1

    errors: list[str] = []
    seen: set[str] = set()
    enforced = 0
    for c in data.get("control", []):
        cid = c.get("id", "<no id>")
        for field in REQUIRED:
            if field not in c:
                errors.append(f"{cid}: missing field {field}")
        if cid in seen:
            errors.append(f"{cid}: duplicate id")
        seen.add(cid)
        status = c.get("status")
        if status not in STATUSES:
            errors.append(f"{cid}: status must be one of {STATUSES}")
        if isinstance(c.get("phase"), int) and c["phase"] <= current and status != "enforced":
            errors.append(f"{cid}: phase {c['phase']} <= current_phase {current} but status is {status}")
        if status == "enforced":
            enforced += 1
            if not c.get("checks"):
                errors.append(f"{cid}: enforced but has no checks")
            if c.get("checks") and all(x.startswith("manual:") for x in c["checks"]):
                errors.append(f"{cid}: only manual checks, add one that a gate runs")
            for check in c.get("checks", []):
                problem = resolve(check)
                if problem:
                    errors.append(f"{cid}: {problem}")

    if errors:
        print("control matrix problems:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"controls: ok ({enforced} enforced of {len(seen)}, current_phase {current})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
