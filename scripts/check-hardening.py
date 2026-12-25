#!/usr/bin/env python3
"""Process hardening gate (plan section 18, control CTR-04). Read-only.

Fails when any of these is not true:
  - the workspace forbids unsafe code, and every crate takes the workspace lints
  - the release profile aborts on panic and keeps overflow checks on
  - the server image is built with `cargo build --release`
  - Arti is built with the `harden` feature and its config keeps
    `permit_debugging = false`
  - no source file uses `make_bitflags` (a macro of the landlock and enumflags2 crates that
    expands to an `unsafe` block; `forbid(unsafe_code)` does not look inside a macro of
    another crate, so the code would break invariant 6 and still compile)
    This is a text scan for that one macro name in `crates/**/*.rs`, comment lines skipped.
    It does not expand macros. Another macro that expands to `unsafe` is not found.
  - every service in compose.yaml sets `ulimits.core` to 0 (scripts/check-compose.py
    checks the rendered file; this script checks the source text too, so the
    gate still holds when Docker is missing)
Run: python3 -I scripts/check-hardening.py [--root DIR]
"""
import pathlib
import re
import sys
import tomllib


def problems(root: pathlib.Path) -> list[str]:
    out: list[str] = []
    ws = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))

    if ws.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code") != "forbid":
        out.append("Cargo.toml: [workspace.lints.rust] unsafe_code must be \"forbid\"")
    members = ws.get("workspace", {}).get("members", [])
    if not members:
        out.append("Cargo.toml: no workspace members")
    for m in members:
        crate = tomllib.loads((root / m / "Cargo.toml").read_text(encoding="utf-8"))
        if crate.get("lints", {}).get("workspace") is not True:
            out.append(f"{m}/Cargo.toml: [lints] workspace = true is missing")

    rel = ws.get("profile", {}).get("release", {})
    if rel.get("panic") != "abort":
        out.append("Cargo.toml: [profile.release] panic must be \"abort\"")
    if rel.get("overflow-checks") is not True:
        out.append("Cargo.toml: [profile.release] overflow-checks must be true")

    mcp = (root / "docker/mcp/Dockerfile").read_text(encoding="utf-8")
    if not re.search(r"cargo (auditable )?build\b[^\n]*--release", mcp):
        out.append("docker/mcp/Dockerfile: the server must be built with cargo build --release")

    arti = (root / "docker/arti/Dockerfile").read_text(encoding="utf-8")
    feats = re.search(r"^ARG ARTI_FEATURES=(.*)$", arti, re.M)
    if not feats or "harden" not in feats.group(1).split(","):
        out.append("docker/arti/Dockerfile: ARTI_FEATURES must include harden")
    cfg = tomllib.loads((root / "docker/arti/arti.toml").read_text(encoding="utf-8"))
    if cfg.get("application", {}).get("permit_debugging") is not False:
        out.append("docker/arti/arti.toml: [application] permit_debugging must be false")

    for path in sorted((root / "crates").rglob("*.rs")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            if re.search(r"\bmake_bitflags\b", line):
                out.append(
                    f"{path.relative_to(root)}:{n}: make_bitflags expands to an unsafe block, "
                    "use the | operator on the flags"
                )

    compose = (root / "compose.yaml").read_text(encoding="utf-8")
    if not re.search(r"^x-hardening:.*?^\s+ulimits:\s*\n\s+core:\s*0\s*$", compose, re.M | re.S):
        out.append("compose.yaml: x-hardening must set ulimits.core to 0")
    return out


def main(argv: list[str]) -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    if argv[:1] == ["--root"] and len(argv) == 2:
        root = pathlib.Path(argv[1])
    elif argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        found = problems(root)
    except (OSError, ValueError) as e:
        print(f"hardening: cannot read the sources: {e}", file=sys.stderr)
        return 1
    for p in found:
        print(f"hardening: {p}", file=sys.stderr)
    if not found:
        print("hardening: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
