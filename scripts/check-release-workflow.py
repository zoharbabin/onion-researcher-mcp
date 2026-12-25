#!/usr/bin/env python3
"""Checks that the tag job of release.yml runs the release notes and main branch checks and cannot skip them.

Usage: check-release-workflow.py [release.yml]

The `prepare` job must hold the step "Tag must have a notes file". That step must:
  - have only the keys `name`, `if` and `run`. The `if` is the dry run guard, nothing else.
  - have a `run` block that is exactly two lines, in this order: the file check (`TEST`) and the
    notes check (`COMMAND`). Any other line fails, including a line with only a backslash. Empty
    lines are ignored.
The job itself must have no `continue-on-error`. It must also hold the step "Tag commit must be on
main" (`MAIN_STEP`, exact lines) and check out with the full history, so a tag off main fails.

It reads the file as text (no YAML library) because the layout of this file is fixed.
"""
import re
import sys

STEP = "Tag must have a notes file"
IF = "env.DRY_RUN != 'true'"
TEST = '          test -s "docs/releases/${GITHUB_REF_NAME}.md" || { echo "missing docs/releases/${GITHUB_REF_NAME}.md" >&2; exit 1; }'
COMMAND = '          scripts/check-release-notes.sh "docs/releases/${GITHUB_REF_NAME}.md"'
MAIN_STEP = [
    "      - name: Tag commit must be on main",
    "        if: github.event_name == 'push'",
    '        run: git merge-base --is-ancestor HEAD origin/main || { echo "the tag commit is not on main" >&2; exit 1; }',
]


def problems(text: str) -> list[str]:
    lines = text.split("\n")
    try:
        start = next(i for i, l in enumerate(lines) if l == "  prepare:")
    except StopIteration:
        return ["no `prepare` job"]
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:", lines[i])), len(lines))
    job = lines[start + 1 : end]
    out = []
    if any("continue-on-error" in l for l in job):
        out.append("the prepare job has continue-on-error")
    # Split the steps: a step starts at a line with six spaces and "- ".
    steps, cur = [], None
    for l in job:
        if l.startswith("      - "):
            cur = [l]
            steps.append(cur)
        elif cur is not None:
            cur.append(l)
    if [l for s in steps for l in s if l.strip()].count(MAIN_STEP[0]) != 1 or MAIN_STEP not in [[l for l in s if l.strip()] for s in steps]:
        out.append("the prepare job has no exact 'Tag commit must be on main' step")
    if "          fetch-depth: 0" not in job:
        out.append("the prepare job does not check out the full history")
    named = [s for s in steps if s[0].strip() == f"- name: {STEP}"]
    if len(named) != 1:
        return out + [f"the prepare job must have exactly one step named '{STEP}', found {len(named)}"]
    step = named[0]
    keys, run, in_run = [], [], False
    for n, l in enumerate(step):
        if n == 0:
            keys.append("name")
            continue
        m = re.match(r"^        ([A-Za-z-]+):(.*)$", l)
        if m:
            in_run = False
            keys.append(m.group(1))
            if m.group(1) == "if" and m.group(2).strip() != IF:
                out.append(f"the step has an `if` other than the dry run guard: {m.group(2).strip()}")
            if m.group(1) == "run":
                if m.group(2).strip() != "|":
                    out.append("the `run` of the step must be a `|` block")
                in_run = True
            continue
        if in_run and l.strip():
            run.append(l)
    if keys != ["name", "if", "run"]:
        out.append(f"the step keys must be name, if, run (found {keys})")
    if run != [TEST, COMMAND]:
        out.append("the `run` block is not exactly the file check and the notes check, in that order")
    return out


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/release.yml"
    with open(path) as f:
        found = problems(f.read())
    for p in found:
        print(f"release-workflow: {p}")
    if not found:
        print("release-workflow: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
