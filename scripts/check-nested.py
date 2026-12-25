#!/usr/bin/env python3
"""The nested runtime suite starts what the stack needs, and gVisor is registered with the flag the
split fetcher needs. Read-only.

Run: python3 -I scripts/check-nested.py [--root <repo folder>]

Since the split fetcher, `mcp` reaches Arti only through the unix socket of `net`. Under gVisor a
sandboxed process can open a host unix socket only when `runsc` runs with `--host-uds=open`. The
gate parses the registration (it does not match text) and fails when:

| Rule | Fails when |
|---|---|
| up-net | a `compose ... up` line of tests/container/nested.sh does not start both `arti` and `net` (words inside quotes do not count) |
| wait-healthy | nested.sh does not read `.State.Health.Status`, has no `= healthy ] && break`, or has no `FAIL net is not healthy` branch that exits non-zero |
| wait-bound | the loop that reads the health is not `for ... in $(seq 1 N)` with N from 30 to 600 |
| wait-sleep | the health loop has no `sleep N` with N at least 1 |
| wait-on-net | a `ps -q` line in that loop names a service other than `net` |
| no-add-runtime | `--add-runtime` appears in nested.sh or in a code line of a doc. It takes a path only, so it cannot carry `--host-uds=open` |
| runsc-json | the daemon.json that nested.sh prints, or a fenced `json` block of a doc that names `runtimes`, is not valid JSON, has no `runtimes.runsc-uds` with a path, or `runtimeArgs` is not exactly `["--host-uds=open"]`. A doc must have at least one such block |
| runsc-copy | nested.sh does not write that file to `etc/docker/daemon.json` of a scratch folder, or does not `docker cp` that folder to `$NAME:/etc/` |
| runtime-name | `runtime:` in compose.gvisor.yaml is not `runsc-uds` (the name of the JSON), or the file has no `runtime:` line. The plain `runsc` name is the default of every container on the host, so the flag must not go there |
| host-uds-open | a code line (nested.sh, or a fenced block or command line in a doc) runs `runsc install` without `--host-uds=open`, or has `--host-uds=all`. Or a file that must name the flag does not: the gVisor how-to, docs/limits.md, docs/explanation/threat-model.md, compose.gvisor.yaml |

Comment lines of shell files are not read. Prose in a doc is not a command: a sentence that says
"do not use `runsc install` alone" passes.
"""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NESTED = "tests/container/nested.sh"
GUIDE = "docs/how-to/gvisor-and-rootless.md"
# Docs with commands or settings for runsc. Each must name the flag.
MUST_NAME_FLAG = [GUIDE, "docs/limits.md", "docs/explanation/threat-model.md", "compose.gvisor.yaml"]
DOCS = [GUIDE, "README.md", "tests/README.md", "docs/limits.md", "docs/explanation/threat-model.md"]
FLAG = "--host-uds=open"
RUNTIME = "runsc-uds"  # a dedicated name: the flag then applies to these services only, not to every runsc container
WANT_ARGS = [FLAG]
WORD = lambda w: re.compile(r"(?<![\w-])" + w + r"(?![\w-])")
PRINTF_JSON = re.compile(r"printf\s+'(\{.*\})\\n'")
COMMAND_LINE = re.compile(r"^\s*(\$|sudo|runsc|/usr/\S*runsc)\b")


def code_lines(text):
    """Shell lines with comments dropped. A trailing backslash joins a line with the next."""
    out, buf = [], ""
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        buf += line.rstrip("\\") if line.endswith("\\") else line
        if not line.endswith("\\"):
            out.append(buf)
            buf = ""
    return out + ([buf] if buf else [])


def fenced_blocks(text):
    """(language, text) of each fenced block of a markdown file."""
    return [(m.group(1).strip().lower(), m.group(2)) for m in re.finditer(r"```([^\n]*)\n(.*?)```", text, re.S)]


def runtime_problem(payload):
    """Why a daemon.json payload is wrong, or None. Returns (problem, runtime name)."""
    try:
        data = json.loads(payload)
    except ValueError as e:
        return f"is not valid JSON ({e})", None
    runtimes = data.get("runtimes") if isinstance(data, dict) else None
    runsc = runtimes.get(RUNTIME) if isinstance(runtimes, dict) else None
    if not isinstance(runsc, dict):
        return f"has no runtimes.{RUNTIME} object (the name must be `{RUNTIME}`, as in compose.gvisor.yaml)", None
    path = runsc.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        return f"runtimes.{RUNTIME}.path is not an absolute path", None
    if runsc.get("runtimeArgs") != WANT_ARGS:
        return f"runtimes.{RUNTIME}.runtimeArgs is {runsc.get('runtimeArgs')!r}, it must be exactly {WANT_ARGS!r}", None
    return None, RUNTIME


def check_nested(root, errors):
    path = root / NESTED
    if not path.is_file():
        errors.append(f"{NESTED} is missing")
        return None
    lines = code_lines(path.read_text())

    ups = [l for l in lines if "compose" in l and re.search(r"\bup\b", l)]
    if not ups:
        errors.append(f"up-net: {NESTED} has no `compose up` line")
    for l in ups:
        bare = re.sub(r"\"[^\"]*\"|'[^']*'", "", l)  # a word in an echo text does not start a service
        for svc in ("arti", "net"):
            if not WORD(svc).search(bare):
                errors.append(f"up-net: a `compose up` line does not start `{svc}`: {l.strip()}")

    status = [i for i, l in enumerate(lines) if "State.Health.Status" in l]
    if not status or not any(re.search(r'=\s*"?healthy"?\s*\]\s*&&\s*break', l) for l in lines):
        errors.append(f"wait-healthy: {NESTED} does not wait for `net` to be healthy")
    if not any("FAIL net is not healthy" in l and re.search(r"\bexit\s+[1-9]", l) for l in lines):
        errors.append(f"wait-healthy: {NESTED} has no `FAIL net is not healthy` branch that exits non-zero")
    if status:
        loop = None
        for i in range(status[0], max(status[0] - 8, -1), -1):
            if re.match(r"\s*(for|while|until)\b", lines[i]):
                loop = i
                break
        m = re.match(r"\s*for\s+\w+\s+in\s+\$\(seq 1 (\d+)\)", lines[loop]) if loop is not None else None
        if not m or not 30 <= int(m.group(1)) <= 600:
            errors.append(f"wait-bound: the health loop must be `for _ in $(seq 1 N)` with N from 30 to 600: "
                          f"{lines[loop].strip() if loop is not None else 'no loop found'}")
        end = next((i for i in range(status[0], len(lines)) if re.match(r"\s*done\b", lines[i])), len(lines))
        if not any(re.search(r"\bsleep\s+[1-9]", l) for l in lines[(loop or 0):end]):
            errors.append("wait-sleep: the health loop has no `sleep N` (N at least 1), so it would spin through its tries at once")
        for l in lines[(loop or 0):status[0] + 1]:
            for svc in re.findall(r"\bps\s+(?:-\w+\s+)*(\w+)", l):
                if svc != "net":
                    errors.append(f"wait-on-net: the health loop asks about `{svc}`, not `net`: {l.strip()}")

    if any("--add-runtime" in l for l in lines):
        errors.append(f"no-add-runtime: {NESTED} uses --add-runtime, which cannot carry {FLAG} (use daemon.json)")

    name = None
    printf = [l for l in lines if '"runtimes"' in l or "daemon.json" in l and "printf" in l]
    payloads = [PRINTF_JSON.search(l) for l in printf]
    if not any(payloads):
        errors.append(f"runsc-json: {NESTED} does not print a daemon.json with `printf '{{...}}\\n'`")
    for l, m in zip(printf, payloads):
        if not m:
            errors.append(f"runsc-json: cannot read the JSON of: {l.strip()[:100]}")
            continue
        problem, name = runtime_problem(m.group(1))
        if problem:
            errors.append(f"runsc-json: {NESTED}: the daemon.json {problem}")
    if not any(re.search(r"printf .*>\s*\"\$tmp/etc/docker/daemon\.json\"", l) for l in lines) or \
            not any(re.search(r'docker cp\s+"\$tmp/etc/docker"\s+"\$NAME:/etc/"', l) for l in lines):
        errors.append(f"runsc-copy: {NESTED} must write \"$tmp/etc/docker/daemon.json\" and `docker cp` the folder to \"$NAME:/etc/\"")
    for l in lines:
        if "runsc" in l and re.search(r"runsc\s+install", l) and FLAG not in l:
            errors.append(f"host-uds-open: {NESTED}: `runsc install` without {FLAG}: {l.strip()[:100]}")
        if "--host-uds=all" in l:
            errors.append(f"host-uds-open: {NESTED}: --host-uds=all gives more than the stack needs: {l.strip()[:100]}")
    return name


def check_docs(root, errors):
    guide_json = 0
    for rel in dict.fromkeys(DOCS + MUST_NAME_FLAG):
        p = root / rel
        if not p.is_file():
            errors.append(f"{rel} is missing")
            continue
        text = p.read_text()
        if rel in MUST_NAME_FLAG and FLAG not in text:
            errors.append(f"host-uds-open: {rel} does not name {FLAG}")
        if rel == "compose.gvisor.yaml":
            continue
        cmds = []
        for lang, body in fenced_blocks(text):
            cmds += body.splitlines()
            if '"runtimes"' in body or lang == "json" and "runtimes" in body:
                problem, _ = runtime_problem(body)
                if problem:
                    errors.append(f"runsc-json: {rel}: a json block {problem}")
                elif rel == GUIDE:
                    guide_json += 1
        cmds += [l for l in text.splitlines() if COMMAND_LINE.match(l)]
        for l in cmds:
            if re.search(r"runsc\s+install", l) and FLAG not in l:
                errors.append(f"host-uds-open: {rel}: `runsc install` without {FLAG}: {l.strip()[:100]}")
            if "--host-uds=all" in l:
                errors.append(f"host-uds-open: {rel}: --host-uds=all in a command or setting: {l.strip()[:100]}")
            if "--add-runtime" in l and "runsc" in l:
                errors.append(f"no-add-runtime: {rel}: --add-runtime cannot carry {FLAG}: {l.strip()[:100]}")
    if guide_json == 0:
        errors.append(f"runsc-json: {GUIDE} has no json block with the runsc registration")


def check(root):
    errors = []
    name = check_nested(root, errors)
    check_docs(root, errors)
    cp = root / "compose.gvisor.yaml"
    if cp.is_file():
        used = re.findall(r"^\s*runtime:\s*(\S+)", cp.read_text(), re.M)
        if not used:
            errors.append(f"runtime-name: compose.gvisor.yaml has no `runtime:` line, it must set `{RUNTIME}`")
        for u in used:
            if u != RUNTIME:
                errors.append(f"runtime-name: compose.gvisor.yaml uses runtime `{u}`, it must be `{RUNTIME}` (daemon.json registers `{name or RUNTIME}`)")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=pathlib.Path, default=ROOT)
    errors = check(ap.parse_args().root)
    for e in errors:
        print(f"check-nested: {e}", file=sys.stderr)
    if errors:
        return 1
    print("check-nested: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
