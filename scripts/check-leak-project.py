#!/usr/bin/env python3
"""The leak suite never touches the default compose project. Read-only.

Run: python3 -I scripts/check-leak-project.py [--root <repo folder>]

tests/leak/ runs under its own compose project and its own subnet (tests/leak/net.yaml), so it
can run next to a dev stack. This gate fails when a file in tests/leak/:

| Rule | Fails when |
|---|---|
| compose-project | a `docker compose` command (also `docker-compose` and `docker -H x compose`) has no `-p "$PROJECT"`. Each command is judged on its own, up to the next `;`, `&` or `|`. A `down` too |
| docker-variable | `docker` is held in a variable (`d=docker`), a variable is the command word before `compose`, `network` or `volume`, or the command word or the subcommand is quoted or comes from a substitution (`"docker" compose`, `docker "compose"`, `$(which docker) compose`, a backtick form), or a variable stands before a verb that changes containers (`$D rm`, `$D system prune`). The other rules cannot read through it |
| default-project | the text `onion-researcher` appears, except as `onion-researcher-ltest` or the image path `onion-researcher/...`. This covers the project name, `onion-researcher_tor-int`, `onion-researcher-arti-1` and the volumes of the default project |
| default-subnet | `10.199.0.` appears (the subnet of compose.yaml) |
| network-name | a `docker network` or `docker volume` line does not use `net_name` or `$PROJECT` |
| container-name | `docker rm`, `stop`, `kill`, `exec`, `restart`, `start`, `pause`, `unpause`, `container`, `image` or `system` does not use `$PROJECT`, or any `docker ... prune` |
| literal-address | a `.sh` file other than pcap_judge_test.sh holds a `10.199.` address (addresses come from net.yaml) |
| subnet-clash | net.yaml has no subnet, or its `10.199.N` is used by another suite or file in the repo |

Comment lines are not read. A command that continues over lines with a backslash is read as one line.
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Third octets used outside the repo's files but known to be taken (a verifier used .80).
RESERVED = {0, 80}
# Where other suites keep their subnets.
OTHER_ROOTS = ["compose.yaml", "compose.gvisor.yaml", "compose.release.yaml", "docker", ".github"]
OTHER_TESTS = ["container", "live", "seccomp", "agent", "image-scan"]

# `docker` with global flags (`-H host`, `--context x`) before `compose`.
COMPOSE = re.compile(r"\bdocker(?:\s+-\S+(?:\s+(?!compose\b)[^-\s]\S*)?)*\s+compose\b|\bdocker-compose\b")
COMPOSE_END = re.compile(r"[;&|]")
DOCKER_VAR = re.compile(
    r"""\b\w+=\(?["']?docker(?:-compose)?["']?(?:\s|;|\)|$)"""  # d=docker
    r"""|\b\w+=["']?(?:\$\(|`)\s*(?:which|command\s+-v|type(?:\s+-\w+)?)\s+docker\b"""  # D=$(command -v docker)
    r"""|\b\w+=["']?(?:\S*/)docker(?:-compose)?\b"""  # D=/usr/bin/docker
    r"""|\$\{?\w+\}?\s+(?:compose|network|volume|rm|stop|kill|exec|restart|start|pause|unpause|container|image|system)\b"""  # $d compose, $D rm
    r"""|\bdocker["'`)]+\s+\S"""  # "docker" compose, $(which docker) compose
    r"""|\bdocker\s+["'`$]"""  # docker "compose", docker $sub
)
PROJECT_FLAG = re.compile(r'\s-p\s+"?\$\{?PROJECT\}?"?(\s|$)')
NET_OR_VOLUME = re.compile(r"\bdocker\s+(network|volume)\b")
CONTAINER_CMD = re.compile(r"\bdocker\s+(rm|stop|kill|exec|restart|start|pause|unpause|container|image|system)\b")
PRUNE = re.compile(r"\bdocker\b.*\bprune\b")
SUBNET_OCTET = re.compile(r"\b10\.199\.(\d+)\.")
ALLOWED_NAME = re.compile(r"onion-researcher-ltest|onion-researcher/")


def logical_lines(text):
    """(line number, text) with backslash continuations joined and comment lines dropped."""
    out, buf, start = [], "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        line = buf + raw
        buf = ""
        if not line.lstrip().startswith("#"):
            out.append((start, line))
    if buf:
        out.append((start, buf))
    return out


def leak_files(root):
    d = root / "tests" / "leak"
    return sorted(p for p in d.iterdir() if p.is_file() and p.suffix in (".sh", ".yaml", ".py"))


def other_octets(root):
    found = set(RESERVED)
    paths = [root / p for p in OTHER_ROOTS] + [root / "tests" / t for t in OTHER_TESTS]
    for base in paths:
        files = [base] if base.is_file() else sorted(base.rglob("*")) if base.is_dir() else []
        for f in files:
            if not f.is_file():
                continue
            try:
                text = f.read_text()
            except (UnicodeDecodeError, OSError):
                continue
            for _, line in logical_lines(text):
                found.update(int(m) for m in SUBNET_OCTET.findall(line))
    return found


def check(root):
    errors = []
    mine = set()
    net = root / "tests" / "leak" / "net.yaml"
    if not net.is_file() or not re.search(r"^\s*-\s*subnet:\s*10\.199\.\d+\.0/29\s*$", net.read_text(), re.M):
        errors.append("tests/leak/net.yaml: [subnet-clash] no `- subnet: 10.199.N.0/29` line")
    for f in leak_files(root):
        rel = f.relative_to(root).as_posix()
        for n, line in logical_lines(f.read_text()):
            def bad(rule, msg):
                errors.append(f"{rel}:{n}: [{rule}] {msg}")
            for m in COMPOSE.finditer(line):
                rest = line[m.end():]
                end = COMPOSE_END.search(rest)
                if not PROJECT_FLAG.search(" " + rest[: end.start() if end else len(rest)] + " "):
                    bad("compose-project", 'docker compose without -p "$PROJECT"')
            if DOCKER_VAR.search(line):
                bad("docker-variable", "docker or its subcommand is reached through a variable")
            if ALLOWED_NAME.sub("", line).find("onion-researcher") >= 0:
                bad("default-project", "names the default compose project")
            if "10.199.0." in line:
                bad("default-subnet", "names the default subnet 10.199.0.0/29")
            if NET_OR_VOLUME.search(line) and "net_name" not in line and "PROJECT" not in line:
                bad("network-name", "docker network or volume not derived from the project")
            if CONTAINER_CMD.search(line) and "PROJECT" not in line:
                bad("container-name", "docker container command on a name that is not derived from the project")
            if PRUNE.search(line):
                bad("container-name", "docker prune is never allowed here")
            octets = {int(m) for m in SUBNET_OCTET.findall(line)}
            mine |= octets
            if octets and f.suffix == ".sh" and f.name != "pcap_judge_test.sh":
                bad("literal-address", "10.199. address in a script (read it from net.yaml)")
    clash = sorted(mine & other_octets(root))
    if clash:
        errors.append(f"tests/leak: [subnet-clash] 10.199.{clash[0]}.x is used by another suite or file")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=pathlib.Path, default=ROOT)
    root = ap.parse_args().root
    if not (root / "tests" / "leak").is_dir():
        print(f"check-leak-project: no tests/leak under {root}", file=sys.stderr)
        return 1
    errors = check(root)
    for e in errors:
        print(f"check-leak-project: {e}", file=sys.stderr)
    if errors:
        return 1
    print("check-leak-project: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
