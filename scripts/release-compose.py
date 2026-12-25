#!/usr/bin/env python3
"""Writes the release compose file: the images by digest, no local builds. `watch` and `net` use the
same image as `mcp` (one image, three services).

Usage: release-compose.py --registry ghcr.io/OWNER --mcp sha256:.. --arti sha256:.. \
           --epoch SECONDS [--source compose.yaml] > compose.release.yaml

The seccomp profiles (arti, mcp, watch, net) are read from `./seccomp-<service>.json`,
next to the output file. The release workflow attaches them under those names.

Fails on a missing or malformed digest or build epoch. The release workflow
passes the same epoch to the image build as ONION_BUILD_EPOCH.
"""
import argparse
import re
import sys

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
REGISTRY = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$")


def build_block(service: str) -> re.Pattern:
    # `build:` (indented block) followed by the `image:` line of the same service.
    return re.compile(
        rf"(?P<indent>^    )build:\n(?:      .*\n)+?    image: onion-researcher/{service}:dev\n",
        re.M,
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--mcp", required=True)
    ap.add_argument("--arti", required=True)
    ap.add_argument("--epoch", required=True)
    ap.add_argument("--source", default="compose.yaml")
    a = ap.parse_args()

    errors = []
    if not REGISTRY.match(a.registry):
        errors.append("registry must look like ghcr.io/owner")
    for name in ("mcp", "arti"):
        if not DIGEST.match(getattr(a, name)):
            errors.append(f"--{name} must be sha256:<64 hex>")
    if not re.fullmatch(r"[0-9]{9,11}", a.epoch):
        errors.append("--epoch must be unix seconds (ONION_BUILD_EPOCH)")
    if errors:
        print("release-compose: " + "; ".join(errors), file=sys.stderr)
        return 2

    text = open(a.source, encoding="utf-8").read()
    for service, digest in (("arti", a.arti), ("mcp", a.mcp)):
        pat = build_block(service)
        if len(pat.findall(text)) != 1:
            print(f"release-compose: cannot find the build block of {service}", file=sys.stderr)
            return 2
        image = f"    image: {a.registry}/onion-researcher-{service}@{digest}\n"
        text = pat.sub(image, text)

    # `net` and `watch` have no build block: they name the dev image of `mcp`, and get its digest.
    # Compose lists `net` before `mcp`, so the image line of `mcp` is the one after its build block
    # and has been replaced above. Two lines are left.
    shared_image = "    image: onion-researcher/mcp:dev\n"
    if text.count(shared_image) != 2:
        print("release-compose: cannot find the image lines of net and watch", file=sys.stderr)
        return 2
    text = text.replace(shared_image, f"    image: {a.registry}/onion-researcher-mcp@{a.mcp}\n")

    # The profiles ship next to the compose file as release assets, so the
    # path loses its folder.
    for service in ("arti", "mcp", "watch", "net"):
        old = f"seccomp=./docker/seccomp/{service}.json"
        if text.count(old) != 1:
            print(f"release-compose: cannot find the seccomp profile of {service}", file=sys.stderr)
            return 2
        text = text.replace(old, f"seccomp=./seccomp-{service}.json")

    # `mcp` and `watch` write the audit trail and get the same two values. `net` writes none.
    marker = "    network_mode: none\n    environment:\n      ONION_NET_SOCKET: /run/net/fetch.sock\n"
    if text.count(marker) != 2:
        print("release-compose: cannot find the mcp and watch environment blocks", file=sys.stderr)
        return 2
    text = text.replace(
        marker,
        marker
        + "      # Operator-supplied values: a container cannot read its own digest.\n"
        + f'      ONION_IMAGE_DIGEST_MCP: "{a.mcp}"\n'
        + f'      ONION_IMAGE_DIGEST_ARTI: "{a.arti}"\n',
    )
    if re.search(r"^\s+build:", text, re.M) or ":dev" in text:
        print("release-compose: output still has a local build or a dev tag", file=sys.stderr)
        return 2
    sys.stdout.write(
        f"# Release compose. Images are named by digest. Build epoch {a.epoch}.\n"
        "# First run `bash setup.sh` from this folder: it fills ./config with a policy and the denylist.\n"
        + text
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
