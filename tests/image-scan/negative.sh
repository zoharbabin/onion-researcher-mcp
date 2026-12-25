#!/usr/bin/env bash
# Known-false cases for scripts/check-image.py on real images. Needs Docker and
# the two built images (`make images`). No network at run time beyond what
# `docker build` needs to pull the pinned busybox and Debian bases.
#
# Each case builds a small image on the fly and the scan must reject it:
#   - the mcp image plus a shell, plus curl, plus a setuid file, plus a stray file
#   - the arti image plus a package manager, a shell, and a libc; with a group-writable config file, with a binary that needs a loader (arti and mcp)
#   - the mcp image plus rbash; the arti image plus a program under a data path
#   - an image with a fifo and a device node
#   - a plain Debian image (has a shell, apt, dpkg and setuid files)
#   - the arti image checked against the mcp allowlist (files outside the list)
# Exits 0 only if every case is rejected with the expected message.
# MCP_IMAGE and ARTI_IMAGE name other tags of the two images (default: the :dev tags).
set -u
cd "$(dirname "$0")/../.."

MCP=${MCP_IMAGE:-onion-researcher/mcp:dev}
ARTI=${ARTI_IMAGE:-onion-researcher/arti:dev}
BUSYBOX=busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
DEBIAN=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
P=onion-scan-neg
fail=0

cleanup() { docker rmi -f "$P:shell" "$P:curl" "$P:setuid" "$P:stray" "$P:apt" "$P:ashell" "$P:libc" "$P:mode" "$P:nopie" "$P:mcpint" "$P:rbash" "$P:elf" "$P:special" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM
cleanup

# build <tag> <dockerfile text>
build() { printf '%s\n' "$2" | docker build -q -t "$1" - >/dev/null; }

# expect_reject <description> <expected text> <image> <allowlist>
expect_reject() {
  local desc=$1 want=$2 err
  if err=$(python3 -I scripts/check-image.py "$3" "$4" 2>&1 >/dev/null); then
    echo "FAIL $desc: the scan PASSED"; fail=1
  elif printf '%s' "$err" | grep -qF "$want"; then
    echo "ok   $desc: rejected ($want)"
  else
    echo "FAIL $desc: rejected for another reason: $(printf '%s' "$err" | head -n 3 | tr '\n' '|')"; fail=1
  fi
}

# The real images must pass, or the cases below prove nothing.
python3 -I scripts/check-image.py "$MCP" docker/mcp/image-allowlist.txt >/dev/null || { echo "FAIL the mcp image fails the scan"; fail=1; }
python3 -I scripts/check-image.py "$ARTI" docker/arti/image-allowlist.txt >/dev/null || { echo "FAIL the arti image fails the scan"; fail=1; }

build "$P:shell" "FROM $MCP
COPY --from=$BUSYBOX /bin/busybox /bin/sh"
expect_reject "mcp image plus a shell" "forbidden program (sh)" "$P:shell" docker/mcp/image-allowlist.txt

build "$P:curl" "FROM $MCP
COPY --from=$BUSYBOX /bin/busybox /usr/bin/curl"
expect_reject "mcp image plus curl" "forbidden program (curl)" "$P:curl" docker/mcp/image-allowlist.txt

build "$P:setuid" "FROM $BUSYBOX AS b
RUN cp /bin/busybox /tool && chmod 4755 /tool
FROM $MCP
COPY --from=b /tool /opt-tool"
expect_reject "mcp image plus a setuid file" "setuid or setgid" "$P:setuid" docker/mcp/image-allowlist.txt
expect_reject "the same file is also off the allowlist" "opt-tool: not on the allowlist" "$P:setuid" docker/mcp/image-allowlist.txt

build "$P:stray" "FROM $MCP
COPY --from=$BUSYBOX /etc/passwd /notes.txt"
expect_reject "mcp image plus a stray file" "notes.txt: not on the allowlist" "$P:stray" docker/mcp/image-allowlist.txt

build "$P:apt" "FROM $ARTI
COPY --from=$DEBIAN /usr/bin/dpkg /usr/bin/dpkg"
expect_reject "arti image plus dpkg" "forbidden program (dpkg)" "$P:apt" docker/arti/image-allowlist.txt

build "$P:ashell" "FROM $ARTI
COPY --from=$BUSYBOX /bin/busybox /bin/sh"
expect_reject "arti image plus a shell" "forbidden program (sh)" "$P:ashell" docker/arti/image-allowlist.txt

# The arti image is static and holds no libc. A libc (or a loader) must not be added to it.
build "$P:libc" "FROM $DEBIAN AS d
RUN cp \"\$(ls /lib/*-linux-gnu/libc.so.6)\" /libc.so.6
FROM $ARTI
COPY --from=d /libc.so.6 /lib/libc.so.6"
expect_reject "arti image plus a libc" "lib/libc.so.6: program or script" "$P:libc" docker/arti/image-allowlist.txt

# The umask trap: a config file that the group can write (0664 from a checkout under umask 0002).
# Arti refuses to start with such a file, and the scan must catch it before that.
build "$P:mode" "FROM $ARTI
COPY --from=$ARTI --chmod=0664 /etc/arti/arti.toml /etc/arti/arti.toml"
expect_reject "arti image with a group-writable config file" "etc/arti/arti.toml: writable by group or others (mode 664)" "$P:mode" docker/arti/image-allowlist.txt

# A binary with a program interpreter in place of Arti or the server (busybox is dynamic). The type
# EXEC case (non-PIE) has no real image to use here, check-image-test.py covers it with a tar file.
build "$P:nopie" "FROM $ARTI
COPY --from=$BUSYBOX /bin/busybox /usr/local/bin/arti"
expect_reject "arti image with a binary that needs a loader" "usr/local/bin/arti: must be a static-pie executable, but it has a program interpreter" "$P:nopie" docker/arti/image-allowlist.txt

build "$P:mcpint" "FROM $MCP
COPY --from=$BUSYBOX /bin/busybox /onion-researcher-mcp"
expect_reject "mcp image with a binary that needs a loader" "onion-researcher-mcp: must be a static-pie executable, but it has a program interpreter" "$P:mcpint" docker/mcp/image-allowlist.txt

build "$P:rbash" "FROM $MCP
COPY --from=$BUSYBOX /bin/busybox /usr/bin/rbash"
expect_reject "mcp image plus rbash" "forbidden program (rbash)" "$P:rbash" docker/mcp/image-allowlist.txt

build "$P:elf" "FROM $ARTI
COPY --from=$MCP /onion-researcher-mcp /usr/share/doc/ghost"
expect_reject "arti image plus a program under a data path" "usr/share/doc/ghost: program or script" "$P:elf" docker/arti/image-allowlist.txt

build "$P:special" "FROM $BUSYBOX
RUN mkfifo /usr/share-fifo && mknod /usr/share-null c 1 3"
expect_reject "an image with a fifo and a device node" "special file" "$P:special" docker/mcp/image-allowlist.txt

expect_reject "plain Debian image: a shell" "forbidden program (sh)" "$DEBIAN" docker/arti/image-allowlist.txt
expect_reject "plain Debian image: apt" "forbidden program (apt-get)" "$DEBIAN" docker/arti/image-allowlist.txt
expect_reject "plain Debian image: setuid files" "setuid or setgid" "$DEBIAN" docker/arti/image-allowlist.txt
expect_reject "arti image against the mcp allowlist" "not on the allowlist" "$ARTI" docker/mcp/image-allowlist.txt

[ "$fail" -eq 0 ] && echo "image-scan negative: all known-false cases rejected" || echo "image-scan negative: FAILED"
exit "$fail"
