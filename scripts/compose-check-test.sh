#!/usr/bin/env bash
# Shows that scripts/check-compose.py accepts the repo's compose file and rejects
# a seccomp profile that is missing, shared between services, unconfined, or
# another file, and breaks of the single-writer rule (control MON-01): a second
# writer, `mcp` writing the state volume, a state volume on a host path, and a
# `watch` service that is exposed, has a route out, or is not hardened, a third service
# that mounts `state` (also read-only), and a tmpfs without noexec, nosuid or nodev. Also the
# split fetcher (task P7-1, controls NET-01 and NET-02): `mcp` or `watch` with a route out, a port,
# a network or a Docker socket, a third member of `tor-int`, and a wrong `net-run` mount. Each case
# is a copy of compose.yaml with one edit, checked with COMPOSE_FILE set, so the
# profile file must exist next to the copy.
set -u
cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 || { echo "compose-check-test: Docker Compose is needed" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# mk <case> <python statements on s (the compose text) and d (the case folder)>
mk() {
  local d=$tmp/$1
  mkdir -p "$d"
  cp -R docker "$d/docker"
  cp compose.yaml "$d/compose.yaml"
  cp compose.gvisor.yaml "$d/compose.gvisor.yaml"
  python3 -I - "$d" "$2" <<'PY'
import os, shutil, sys
d = sys.argv[1]
s = open(os.path.join(d, "compose.yaml")).read()
g = open(os.path.join(d, "compose.gvisor.yaml")).read()
NONET = "    network_mode: none\n"
exec(sys.argv[2])
open(os.path.join(d, "compose.yaml"), "w").write(s)
open(os.path.join(d, "compose.gvisor.yaml"), "w").write(g)
PY
}
run() { COMPOSE_FILE="$tmp/$1/compose.yaml" python3 -I scripts/check-compose.py 2>&1; }

mk good 'pass'
run good >/dev/null || { echo "FAIL: the repo's compose file is rejected"; fail=1; }
python3 -I scripts/check-compose.py >/dev/null 2>&1 || { echo "FAIL: compose.yaml is rejected without COMPOSE_FILE"; fail=1; }

# The release layout: profiles next to the file, named seccomp-<service>.json.
mk release 'for n in ("mcp", "arti", "watch", "net"): s = s.replace("./docker/seccomp/%s.json" % n, "./seccomp-%s.json" % n); shutil.copy(d + "/docker/seccomp/%s.json" % n, d + "/seccomp-%s.json" % n)'
run release >/dev/null || { echo "FAIL: the release layout is rejected"; fail=1; }

rej() { # <case> <python edit> <expected text>
  local out
  mk "$1" "$2"
  if out=$(run "$1"); then
    echo "FAIL: accepted: $1"; fail=1
  elif ! printf '%s' "$out" | grep -qF -- "$3"; then
    echo "FAIL: $1 rejected for another reason: $out"; fail=1
  fi
}
rej mcp-uses-arti-profile  's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./docker/seccomp/arti.json")' "service mcp: seccomp profile must be"
rej arti-uses-mcp-profile  's = s.replace("seccomp=./docker/seccomp/arti.json", "seccomp=./docker/seccomp/mcp.json")' "service arti: seccomp profile must be"
rej other-file             's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./docker/seccomp/mine.json"); shutil.copy(d + "/docker/seccomp/mcp.json", d + "/docker/seccomp/mine.json")' "seccomp profile must be"
rej outside-folder         's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./seccomp/mcp.json"); os.makedirs(d + "/seccomp"); shutil.copy(d + "/docker/seccomp/mcp.json", d + "/seccomp/mcp.json")' "seccomp profile must be"
rej parent-folder          's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./docker/seccomp/../seccomp/mcp.json")' "seccomp profile must be"
rej absolute-path          's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=" + d + "/docker/seccomp/mcp.json")' "seccomp profile must be"
rej unconfined             's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=unconfined")' "seccomp profile must be"
rej unconfined-colon       's = s.replace("seccomp=./docker/seccomp/arti.json", "seccomp:unconfined")' "seccomp profile must be"
rej file-missing-mcp       'os.remove(d + "/docker/seccomp/mcp.json")' "seccomp profile not found"
rej file-missing-arti      'os.remove(d + "/docker/seccomp/arti.json")' "seccomp profile not found"
rej no-seccomp-line        's = s.replace("      - seccomp=./docker/seccomp/mcp.json\n", "")' "exactly one seccomp"
rej two-seccomp-lines      's = s.replace("      - seccomp=./docker/seccomp/mcp.json\n", "      - seccomp=./docker/seccomp/mcp.json\n      - seccomp=./docker/seccomp/arti.json\n")' "exactly one seccomp"
rej release-cross-use      's = s.replace("./docker/seccomp/mcp.json", "./seccomp-arti.json").replace("./docker/seccomp/arti.json", "./seccomp-arti.json"); shutil.copy(d + "/docker/seccomp/arti.json", d + "/seccomp-arti.json")' "service mcp: seccomp profile must be"
rej release-file-missing   's = s.replace("./docker/seccomp/mcp.json", "./seccomp-mcp.json").replace("./docker/seccomp/arti.json", "./seccomp-arti.json")' "seccomp profile not found"
rej release-watch-missing  's = s.replace("./docker/seccomp/watch.json", "./seccomp-watch.json")' "service watch: seccomp profile not found"

# The watch service has its own profile, never the one of mcp.
rej watch-uses-mcp-profile 's = s.replace("seccomp=./docker/seccomp/watch.json", "seccomp=./docker/seccomp/mcp.json")' "service watch: seccomp profile must be"
rej mcp-uses-watch-profile 's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./docker/seccomp/watch.json")' "service mcp: seccomp profile must be"
rej watch-unconfined       's = s.replace("seccomp=./docker/seccomp/watch.json", "seccomp=unconfined")' "service watch: seccomp profile must be"
rej watch-no-seccomp       's = s.replace("      - seccomp=./docker/seccomp/watch.json\n", "")' "service watch: must set exactly one seccomp"
rej watch-profile-missing  'os.remove(d + "/docker/seccomp/watch.json")' "service watch: seccomp profile not found"

# Single writer: a second service that writes the state volume, or any other writable mount.
rej writer-arti-state      's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - state:/state\n")' "service arti: mount /state must be read-only"
rej writer-arti-extra      's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - state:/mnt\n")' "service arti: mount /mnt must be read-only"
rej writer-watch-extra     's = s.replace("      - state:/state\n", "      - state:/state\n      - arti-data:/mnt\n")' "service watch: mount /mnt must be read-only"
rej writer-watch-host-rw   's = s.replace("      - state:/state\n", "      - state:/state\n      - /srv/out:/out\n")' "service watch: mount /out must be read-only"
rej writer-mcp-config-rw   's = s.replace(":/config:ro\n", ":/config\n", 1)' "service mcp: mount /config must be read-only"
rej writer-mcp-state-short 's = s.replace("      - state:/state:ro\n", "      - state:/state\n")' "service mcp: mount /state must be read-only"
rej writer-mcp-state-long  's = s.replace("      - state:/state:ro\n", "      - type: volume\n        source: state\n        target: /state\n        read_only: false\n")' "service mcp: mount /state must be read-only"
rej writer-mcp-state-bind  's = s.replace("      - state:/state:ro\n", "      - ./state:/state:ro\n")' "service mcp: must mount the named volume state at /state read-only"
rej mcp-no-state           's = s.replace("      - state:/state:ro\n", "")' "service mcp: must mount the named volume state at /state read-only"
rej writer-watch-config-rw 'i = s.rindex(":/config:ro\n"); s = s[:i] + ":/config\n" + s[i + len(":/config:ro\n"):]' "service watch: mount /config must be read-only"
rej writer-none-removed    'a = s.index("  # Opt-in:"); b = s.index("\nnetworks:\n", a); s = s[:a] + s[b + 1:]' "no service writes the state volume"
rej writer-none-ro         's = s.replace("      - state:/state\n", "      - state:/state:ro\n")' "service watch: mount /state must be writable"
rej state-host-bind        's = s.replace("      - state:/state\n", "      - ./state:/state\n")' "service watch: must mount the named volume state at /state (not a host path)"
rej state-driver-opts      's = s.replace("  state: {}\n", "  state:\n    driver_opts:\n      type: none\n      o: bind\n      device: /srv/state\n")' "volume state must be a plain named volume"
rej state-external         's = s.replace("  state: {}\n", "  state:\n    external: true\n")' "volume state must be a plain named volume"

# A third service that reads the state volume, and arti reading it: only mcp may.
rej state-ro-third-service 'i = s.index("\nnetworks:\n"); s = s[:i] + "\n  extra:\n    <<: *hardening\n    image: onion-researcher/mcp:dev\n    volumes:\n      - state:/state:ro\n    networks:\n      tor-int:\n        ipv4_address: 10.199.0.6\n" + s[i:]' "service extra: must not mount state or /state"
rej state-ro-on-arti       's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - state:/state:ro\n")' "service arti: must not mount state or /state"
rej state-ro-on-arti-other 's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - state:/mnt:ro\n")' "service arti: must not mount state or /state"

# tmpfs: every service, every option.
for svc in arti net mcp watch; do
  for drop in noexec nosuid nodev; do
    rej "tmpfs-$svc-no-$drop" 'T = "/tmp:size=64m,noexec,nosuid,nodev"; i = s.index(T, s.index("\n  '$svc':\n")); s = s[:i] + T.replace(",'$drop'", "") + s[i + len(T):]' "service $svc: tmpfs /tmp must set noexec, nosuid and nodev (missing $drop)"
  done
done
rej tmpfs-extra-plain      's = s.replace("      - /tmp:size=64m,noexec,nosuid,nodev\n", "      - /tmp:size=64m,noexec,nosuid,nodev\n      - /run:size=1m\n", 1)' "tmpfs /run must set noexec, nosuid and nodev"

# watch: no port, no route out, hardened, no Docker socket, same image as mcp.
rej watch-port             's = s.replace("    profiles: [\"watch\"]\n", "    profiles: [\"watch\"]\n    ports:\n      - \"127.0.0.1:9999:9999\"\n")' "service watch: must not publish ports"
rej watch-on-tor-ext       'i = s.index("    network_mode: none\n", s.index("    profiles: [\"watch\"]")); s = s[:i] + "    networks:\n      tor-ext: {}\n" + s[i + len("    network_mode: none\n"):]' "service watch: must set network_mode: none"
rej watch-no-cap-drop      's = s.replace("    command: [\"watch\"]\n", "    command: [\"watch\"]\n    cap_drop: []\n")' "service watch: must cap_drop ALL"
rej watch-docker-socket    's = s.replace("      - state:/state\n", "      - state:/state\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n")' "service watch: must not mount the Docker socket"
rej watch-own-build        's = s.replace("    command: [\"watch\"]\n", "    command: [\"watch\"]\n    build:\n      context: .\n")' "service watch: must use the image of mcp and have no build block"
rej watch-other-image      's = s.replace("    image: onion-researcher/mcp:dev\n    command", "    image: onion-researcher/other:dev\n    command")' "service watch: must use the image of mcp"

# Split fetcher (task P7-1). `mcp` and `watch` have no network. The old shape, `mcp` on `tor-int` at a
# fixed address, and every way to give it a route out, must fail. Only `net` and `arti` are on tor-int.
rej mcp-old-shape-tor-int   's = s.replace(NONET, "    networks:\n      tor-int:\n        ipv4_address: 10.199.0.4\n", 1)' "service mcp: must set network_mode: none"
rej mcp-route-out-tor-ext   's = s.replace(NONET, "    networks:\n      tor-ext: {}\n", 1)' "service mcp: must set network_mode: none"
rej mcp-default-network     's = s.replace(NONET, "", 1)' "service mcp: must set network_mode: none"
rej mcp-both-networks       's = s.replace(NONET, "    networks:\n      tor-int: {}\n      tor-ext: {}\n", 1)' "service mcp: must not attach to any network"
for mode in host bridge default "service:net" "container:x"; do
  rej "mcp-network-mode-$mode" 's = s.replace(NONET, "    network_mode: '"'$mode'"'\n", 1)' "service mcp: must set network_mode: none"
  rej "watch-network-mode-$mode" 'i = s.index(NONET, s.index("    profiles: [\"watch\"]")); s = s[:i] + "    network_mode: '"'$mode'"'\n" + s[i + len(NONET):]' "service watch: must set network_mode: none"
done
rej mcp-port                's = s.replace(NONET, NONET + "    ports:\n      - \"9000:9000\"\n", 1)' "service mcp: must not publish ports"
rej mcp-docker-socket       's = s.replace("      - net-run:/run/net:ro\n", "      - net-run:/run/net:ro\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n", 1)' "service mcp: must not mount the Docker socket"
rej mcp-no-depends-on-net   's = s.replace("    depends_on:\n      - net\n", "", 1)' "service mcp: must depend on net"
rej watch-no-depends-on-net 'i = s.rindex("    depends_on:\n      - net\n"); s = s[:i] + s[i + len("    depends_on:\n      - net\n"):]' "service watch: must depend on net"
rej third-service-on-tor-int 'i = s.index("\nnetworks:\n"); s = s[:i] + "\n  extra:\n    <<: *hardening\n    image: onion-researcher/mcp:dev\n    networks:\n      tor-int:\n        ipv4_address: 10.199.0.6\n" + s[i:]' "service extra: must not attach to tor-int: only arti and net are on it"
rej net-missing             'a = s.index("  # The fetcher."); b = s.index("  mcp:\n"); s = s[:a] + s[b:]' "Docker Compose cannot render"
rej net-port                's = s.replace("    command: [\"net-serve\"]\n", "    command: [\"net-serve\"]\n    ports:\n      - \"127.0.0.1:9150:9150\"\n")' "service net: must not publish ports"
rej net-on-tor-ext          's = s.replace("        ipv4_address: 10.199.0.3\n", "        ipv4_address: 10.199.0.3\n      tor-ext: {}\n")' "service net: may attach only to tor-int"
rej net-no-tor-int          'a = s.index("        ipv4_address: 10.199.0.3\n"); s = s[:a - len("      tor-int:\n")] + "      tor-ext: {}\n" + s[a + len("        ipv4_address: 10.199.0.3\n"):]' "service net: must attach to tor-int"
rej net-network-mode-none   's = s.replace("    command: [\"net-serve\"]\n", "    command: [\"net-serve\"]\n    network_mode: none\n")' "Docker Compose cannot render"
rej net-docker-socket       's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net\n      - /var/run/docker.sock:/var/run/docker.sock\n", 1)' "service net: must not mount the Docker socket"
rej net-config-mount        's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net\n      - ./config:/config:ro\n", 1)' "service net: must mount net-run and nothing else"
rej net-state-mount         's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net\n      - state:/state:ro\n", 1)' "service net: must not mount state or /state"
rej net-key                 's = s.replace("    command: [\"net-serve\"]\n", "    command: [\"net-serve\"]\n    secrets:\n      - state_key\n")' "service net: must not use secrets"
rej net-socket-readonly     's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net:ro\n", 1)' "service net: mount /run/net must be writable"
rej net-socket-host-path    's = s.replace("      - net-run:/run/net\n", "      - /srv/run:/run/net\n", 1)' "service net: must mount the named volume net-run at /run/net (not a host path)"
rej net-own-build           's = s.replace("    command: [\"net-serve\"]\n", "    command: [\"net-serve\"]\n    build:\n      context: .\n")' "service net: must use the image of mcp and have no build block"
rej net-other-image         's = s.replace("    image: onion-researcher/mcp:dev\n    command: [\"net-serve\"]", "    image: onion-researcher/other:dev\n    command: [\"net-serve\"]")' "service net: must use the image of mcp"
rej net-socks-hostname      's = s.replace("ONION_SOCKS_ADDR: \"10.199.0.2:9150\"", "ONION_SOCKS_ADDR: \"arti:9150\"")' "service net: ONION_SOCKS_ADDR must be a literal IPv4 address and port"
rej net-socks-ipv6          's = s.replace("ONION_SOCKS_ADDR: \"10.199.0.2:9150\"", "ONION_SOCKS_ADDR: \"[::1]:9150\"")' "service net: ONION_SOCKS_ADDR must be a literal IPv4 address and port"
rej net-socket-elsewhere    's = s.replace("ONION_NET_SOCKET: /run/net/fetch.sock", "ONION_NET_SOCKET: /tmp/fetch.sock")' "must name a file in /run/net"
rej net-socket-mismatch     's = s.replace("      ONION_NET_SOCKET: /run/net/fetch.sock\n    # Healthy when", "      ONION_NET_SOCKET: /run/net/other.sock\n    # Healthy when")' "must be the socket that net listens on"
rej net-uses-mcp-profile    's = s.replace("seccomp=./docker/seccomp/net.json", "seccomp=./docker/seccomp/mcp.json")' "service net: seccomp profile must be"
rej net-profile-missing     'os.remove(d + "/docker/seccomp/net.json")' "service net: seccomp profile not found"
rej mcp-uses-net-profile    's = s.replace("seccomp=./docker/seccomp/mcp.json", "seccomp=./docker/seccomp/net.json")' "service mcp: seccomp profile must be"
rej mcp-socks-env           's = s.replace("      ONION_NET_SOCKET: /run/net/fetch.sock\n    volumes:\n      # Operator", "      ONION_NET_SOCKET: /run/net/fetch.sock\n      ONION_SOCKS_ADDR: \"10.199.0.2:9150\"\n    volumes:\n      # Operator")' "service mcp: must not set ONION_SOCKS_ADDR"
rej mcp-socket-env-wrong    's = s.replace("      ONION_NET_SOCKET: /run/net/fetch.sock\n    volumes:\n      # Operator", "      ONION_NET_SOCKET: /config/fetch.sock\n    volumes:\n      # Operator")' "service mcp: ONION_NET_SOCKET must name a file in /run/net"
rej mcp-socket-writable     's = s.replace("      - net-run:/run/net:ro\n", "      - net-run:/run/net\n", 1)' "service mcp: mount /run/net must be read-only"
rej mcp-no-socket-mount     's = s.replace("      - net-run:/run/net:ro\n", "", 1)' "service mcp: must mount the named volume net-run at /run/net read-only"
rej watch-socket-writable   'i = s.rindex("      - net-run:/run/net:ro\n"); s = s[:i] + "      - net-run:/run/net\n" + s[i + len("      - net-run:/run/net:ro\n"):]' "service watch: mount /run/net must be read-only"
rej mcp-socket-host-path    's = s.replace("      - net-run:/run/net:ro\n", "      - /srv/run:/run/net:ro\n", 1)' "service mcp: must mount the named volume net-run at /run/net read-only"
rej arti-sees-socket        's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - net-run:/run/net:ro\n")' "service arti: must not mount net-run or /run/net"
rej socket-volume-driver    's = s.replace("  net-run: {}\n", "  net-run:\n    driver_opts:\n      type: none\n      o: bind\n      device: /srv/run\n")' "volume net-run must be a plain named volume"
rej socket-volume-external  's = s.replace("  net-run: {}\n", "  net-run:\n    external: true\n")' "volume net-run must be a plain named volume"
rej socket-volume-missing   's = s.replace("  net-run: {}\n", "")' "Docker Compose cannot render"

# The state key: a file secret, only on watch, no write bit.
rej key-on-mcp             'i = s.index("    depends_on:\n      - net\n"); s = s[:i] + "    secrets:\n      - state_key\n" + s[i:]' "service mcp: must not use secrets"
rej key-missing-on-watch   's = s.replace("    secrets:\n      - state_key\n", "")' "service watch: must use exactly the secret state_key"
rej key-writable-mode      's = s.replace("    secrets:\n      - state_key\n", "    secrets:\n      - source: state_key\n        mode: 0o666\n")' "with no write bit"
rej key-from-environment   's = s.replace("    file: ${ONION_STATE_KEY_HOST_FILE:-${ONION_CONFIG_HOST_DIR:-./config}/state.key}\n", "    environment: STATE_KEY\n")' "secret state_key must be declared as a file secret"

# gVisor override (task P7-2): the merged file passes every rule, and the override may change
# only `runtime` of mcp and watch. `s` is compose.yaml, `g` the override.
rej gv-mcp-default-runtime  'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "")' "service mcp: must run under runtime runsc-uds"
rej gv-watch-default-runtime 'g = g.replace("  watch:\n    runtime: runsc-uds\n", "")' "service watch: must run under runtime runsc-uds"
rej gv-plain-runsc-mcp      'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc\n")' "service mcp: runtime runsc has no --host-uds=open, use runsc-uds"
rej gv-plain-runsc-watch    'g = g.replace("  watch:\n    runtime: runsc-uds\n", "  watch:\n    runtime: runsc\n")' "service watch: runtime runsc has no --host-uds=open, use runsc-uds"
rej gv-other-runtime        'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: kata\n")' "runtime must be runsc-uds or the default, found 'kata'"
rej gv-arti-other-runtime   'g = g.replace("services:\n", "services:\n  arti:\n    runtime: nvidia\n", 1)' "service arti: runtime must stay the default"
rej gv-arti-runsc           'g = g.replace("services:\n", "services:\n  arti:\n    runtime: runsc-uds\n", 1)' "service arti: runtime must stay the default, compose.gvisor.yaml sets runsc-uds for mcp and watch only (found 'runsc-uds')"
rej gv-tor-ext-changed      'g = g + "\nnetworks:\n  tor-ext:\n    internal: true\n"' "network tor-ext: compose.gvisor.yaml must not change it"
rej gv-tor-ext-subnet       'g = g + "\nnetworks:\n  tor-ext:\n    ipam:\n      config:\n        - subnet: 10.250.0.0/24\n"' "network tor-ext: compose.gvisor.yaml must not change it"
rej base-network-mode-host  's = s.replace("    network_mode: none\n    environment:\n      ONION_NET_SOCKET", "    network_mode: host\n    environment:\n      ONION_NET_SOCKET", 1)' "service mcp: must set network_mode: none"
rej gv-base-uses-runsc      's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    runtime: runsc-uds\n", 1)' "service mcp: compose.yaml must use the default runtime"
rej gv-privileged           'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    privileged: true\n")' "gvisor: service mcp: must not be privileged"
rej gv-port                 'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    ports:\n      - \"9000:9000\"\n")' "gvisor: service mcp: must not publish ports"
rej gv-cap-add              'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    cap_add: [NET_ADMIN]\n")' "gvisor: service mcp: must not cap_add"
rej gv-network-mode         'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    network_mode: host\n")' "gvisor: service mcp: must set network_mode: none"
rej gv-writable-root        'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    read_only: false\n")' "gvisor: service mcp: must set read_only"
rej gv-root-user            'g = g.replace("  watch:\n    runtime: runsc-uds\n", "  watch:\n    runtime: runsc-uds\n    user: \"0:0\"\n")' "gvisor: service watch: must run as a non-root user"
rej gv-docker-socket        'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n")' "gvisor: service mcp: must not mount the Docker socket"
rej gv-changes-more-than-runtime 'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    mem_limit: 4g\n")' "may change only runtime (changed: ['mem_limit'])"
rej gv-second-seccomp       'g = g.replace("  mcp:\n    runtime: runsc-uds\n", "  mcp:\n    runtime: runsc-uds\n    security_opt:\n      - seccomp=unconfined\n")' "gvisor: service mcp: must set exactly one seccomp"
rej gv-new-service          'g = g.replace("services:\n", "services:\n  extra:\n    image: busybox\n", 1)' "must not add or remove a service"
rej gv-new-network          'g = g.replace("  watch:\n    runtime: runsc-uds\n", "  watch:\n    runtime: runsc-uds\n  net:\n    networks:\n      extra: {}\n") + "\nnetworks:\n  extra: {}\n"' "must not add or remove a network"
rej gv-net-runsc            'g = g.replace("  watch:\n    runtime: runsc-uds\n", "  watch:\n    runtime: runsc-uds\n  net:\n    runtime: runsc-uds\n")' "service net: runtime must stay the default"
rej gv-network-not-internal 'g = g + "\nnetworks:\n  tor-int:\n    internal: false\n"' "network tor-int must be internal: true"
rej gv-network-ipv6         'g = g + "\nnetworks:\n  tor-int:\n    enable_ipv6: true\n"' "network tor-int must not enable IPv6"
rej gv-network-driver       'g = g + "\nnetworks:\n  tor-int:\n    driver: macvlan\n"' "network tor-int: compose.gvisor.yaml must not change it"
# The old /24 subnet of the override is gone: any subnet change is refused now.
rej gv-subnet-override      'g = g + "\nnetworks:\n  tor-int:\n    ipam:\n      config: !override\n        - subnet: 10.199.0.0/24\n"' "network tor-int: compose.gvisor.yaml must not change it"
rej gv-subnet-other         'g = g + "\nnetworks:\n  tor-int:\n    ipam:\n      config: !override\n        - subnet: 10.200.0.0/29\n"' "network tor-int: compose.gvisor.yaml must not change it"

# Rootless Docker and Podman: settings that need a real root or the host namespaces.
rej rl-userns-host          's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    userns_mode: host\n", 1)' "service mcp: rootless: must not set userns_mode"
rej rl-pid-host             's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    pid: host\n", 1)' "service mcp: rootless: must not use the host pid namespace"
rej rl-uts-host             's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    uts: host\n", 1)' "service mcp: rootless: must not use the host uts namespace"
rej rl-ipc-host             's = s.replace("  ipc: private\n", "  ipc: host\n", 1)' "rootless: ipc must be private"
rej rl-device               's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    devices:\n      - /dev/fuse:/dev/fuse\n", 1)' "service mcp: rootless: must not map host devices"
rej rl-sysctl               's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    sysctls:\n      net.ipv4.ip_forward: 1\n", 1)' "service mcp: rootless: must not set sysctls"
rej rl-user-name            's = s.replace("user: \"65532:65532\"", "user: \"nobody\"")' "rootless: user must be a numeric uid:gid"
rej rl-user-no-gid          's = s.replace("user: \"65532:65532\"", "user: \"65532\"")' "rootless: user must be a numeric uid:gid"
rej rl-user-out-of-range    's = s.replace("user: \"65532:65532\"", "user: \"70000:70000\"")' "rootless: user must be a numeric uid:gid, both from 1 to 65535"
rej rl-user-root-group      's = s.replace("user: \"65532:65532\"", "user: \"65532:0\"")' "rootless: user must be a numeric uid:gid"
rej rl-writable-host-path   's = s.replace("      - state:/state\n", "      - state:/state\n      - ./out:/out\n")' "rootless: writable mount /out must be a named volume"

# Hardening review (task P7-1, stage B): a default protection switched off, a key nobody listed,
# no swap cap, no open-file cap, no log cap, a tmpfs with no size, and the health check of `net`.
rej hard-apparmor-off       's = s.replace("      - seccomp=./docker/seccomp/mcp.json\n", "      - seccomp=./docker/seccomp/mcp.json\n      - apparmor=unconfined\n")' "service mcp: security_opt may hold only no-new-privileges:true and one seccomp profile"
rej hard-selinux-off        's = s.replace("      - seccomp=./docker/seccomp/net.json\n", "      - seccomp=./docker/seccomp/net.json\n      - label=disable\n")' "service net: security_opt may hold only"
rej hard-systempaths-off    's = s.replace("      - seccomp=./docker/seccomp/watch.json\n", "      - seccomp=./docker/seccomp/watch.json\n      - systempaths=unconfined\n")' "service watch: security_opt may hold only"
rej hard-unknown-key        's = s.replace("    restart: \"no\"\n", "    restart: \"no\"\n    init: true\n", 1)' "service mcp: uses a key that is not on the list"
rej hard-unknown-key-hosts  's = s.replace("    restart: unless-stopped\n    security_opt:\n      - no-new-privileges:true\n      - seccomp=./docker/seccomp/net.json\n", "    restart: unless-stopped\n    extra_hosts:\n      - \"x:10.0.0.1\"\n    security_opt:\n      - no-new-privileges:true\n      - seccomp=./docker/seccomp/net.json\n")' "service net: uses a key that is not on the list"
rej hard-no-memswap         's = s.replace("    memswap_limit: 512m\n", "", 1)' "service arti: must set memswap_limit equal to mem_limit"
rej hard-more-swap          's = s.replace("    memswap_limit: 512m\n", "    memswap_limit: 1g\n", 1)' "service arti: must set memswap_limit equal to mem_limit"
rej hard-no-nofile          's = s.replace("    nofile: 65536\n", "")' "must set ulimits.nofile to at most 65536"
rej hard-nofile-high        's = s.replace("    nofile: 65536\n", "    nofile: 1048576\n")' "must set ulimits.nofile to at most 65536"
rej hard-no-logging         's = s.replace("  logging:\n    driver: json-file\n    options:\n      max-size: \"10m\"\n      max-file: \"3\"\n", "")' "must set logging with the json-file or local driver and max-size and max-file"
rej hard-log-no-size        's = s.replace("\n      max-size: \"10m\"\n", "\n")' "must set logging with the json-file or local driver and max-size and max-file"
rej hard-log-other-driver   's = s.replace("    driver: json-file\n", "    driver: syslog\n")' "must set logging with the json-file or local driver"

# `mcp` keeps no container log unless the user asks. Only `mcp` may have none.
MCP_DRIVER='"${ONION_MCP_LOG_DRIVER:-none}"'
rej mcp-log-kept-by-default "s = s.replace('$MCP_DRIVER', '\"\${ONION_MCP_LOG_DRIVER:-json-file}\"')" "service mcp: must keep no container log by default"
rej mcp-log-fixed-driver    "s = s.replace('$MCP_DRIVER', 'json-file')" "service mcp: must keep no container log by default"
rej mcp-log-inherited       'i = s.index("    logging:\n      driver: \"${ONION_MCP"); j = s.index("    stdin_open: true\n", i); s = s[:i] + s[j:]' "service mcp: must keep no container log by default"
rej mcp-log-no-cap          's = s.replace("        max-size: \"10m\"\n", "")' "service mcp: must set max-size and max-file"
rej watch-log-off           's = s.replace("    command: [\"watch\"]\n", "    command: [\"watch\"]\n    logging:\n      driver: none\n")' "service watch: must set logging with the json-file or local driver"

# The setting turns the log on with the caps, and the check still judges the default.
ONION_MCP_LOG_DRIVER=json-file run good >/dev/null || { echo "FAIL: the check reads the setting of the user, not the default"; fail=1; }
log_of_mcp() { # <value of the setting>
  ONION_MCP_LOG_DRIVER=$1 docker compose -f "$tmp/good/compose.yaml" config --format json |
    python3 -I -c 'import json,sys; l=json.load(sys.stdin)["services"]["mcp"]["logging"]; print(l["driver"], l["options"]["max-size"], l["options"]["max-file"])'
}
[ "$(log_of_mcp '')" = "none 10m 3" ] || { echo "FAIL: mcp keeps a log with the setting empty"; fail=1; }
[ "$(log_of_mcp json-file)" = "json-file 10m 3" ] || { echo "FAIL: the setting does not turn the mcp log on with its caps"; fail=1; }
rej hard-tmpfs-no-size      's = s.replace("      - /tmp:size=64m,noexec,nosuid,nodev\n", "      - /tmp:noexec,nosuid,nodev\n", 1)' "tmpfs /tmp must set a size"
rej hard-net-no-healthcheck 'i = s.index("    healthcheck:\n"); j = s.index("    volumes:\n", i); s = s[:i] + s[j:]' "service net: must set the healthcheck"
rej hard-net-other-healthcheck 's = s.replace("\"net-check\"", "\"--version\"")' "service net: must set the healthcheck"
rej hard-mcp-healthcheck    's = s.replace("    stdin_open: true\n", "    stdin_open: true\n    healthcheck:\n      test: [\"CMD\", \"/onion-researcher-mcp\", \"--version\"]\n")' "service mcp: must not set a healthcheck"

# Mounts: every service has an exact list (the hardening review of task P7-1). A host folder that
# holds the sockets or the whole host, and a volume of another service, are refused.
mnt_edit='s = s.replace("      - net-run:/run/net:ro\n", "      - net-run:/run/net:ro\n      - %s\n", 1)'
rej hard-mcp-mount-root      "${mnt_edit//%s//:/host:ro}" "service mcp: mount bind '/' at /host is not on the list"
rej hard-mcp-mount-var-run   "${mnt_edit//%s//var/run:/hostrun:ro}" "service mcp: mount bind '/var/run' at /hostrun is not on the list"
rej hard-mcp-mount-run       "${mnt_edit//%s//run:/hostrun:ro}" "service mcp: mount bind '/run' at /hostrun is not on the list"
rej hard-mcp-foreign-volume  "${mnt_edit//%s/arti-data:/x:ro}" "service mcp: mount volume 'arti-data' at /x is not on the list"
rej hard-mcp-tmpfs-mount     "${mnt_edit//%s/type=tmpfs}" "not on the list"
rej hard-mcp-second-config   "${mnt_edit//%s//srv/other:/other:ro}" "service mcp: mount bind '/srv/other' at /other is not on the list"
rej hard-mcp-config-is-root  's = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - /:/config:ro\n", 1)' "service mcp: mount /config: the host path '/' is not a config folder"
rej hard-mcp-config-var-run  's = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - /var/run/:/config:ro\n", 1)' "service mcp: mount /config: the host path '/var/run/' is not a config folder"
# A config folder is judged after the path is cleaned: dot parts are refused, and the sockets of the
# container runtime (also the rootless folder and the data folder) and their parents are refused.
cfg_edit='s = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - %s:/config:ro\n", 1)'
for pair in "dotdot-run:/var/run/../run" "double-slash:/var//run" "dot:/." "tmp-dotdot:/tmp/.." "rootless-docker:/run/user/1000" \
  "docker-data:/var/lib/docker" "docker-data-sub:/var/lib/docker/volumes" "private-var-run:/private/var/run" "var:/var" \
  "var-lib:/var/lib" "etc-sub:/etc/docker" "dev:/dev/shm" "proc:/proc/1/root" "trailing-dots:/srv/cfg/./x"; do
  rej "hard-mcp-config-${pair%%:*}" "${cfg_edit//%s/${pair#*:}}" "service mcp: mount /config: the host path '${pair#*:}' is not a config folder"
done
# A mount takes no option: propagation, SELinux label, subpath, nocopy. (`create_host_path: false` is not tested: the render drops a false value, so the checker cannot see it.)
long_cfg='s = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - type: bind\n        source: ${ONION_CONFIG_HOST_DIR:-./config}\n        target: /config\n        read_only: true\n        bind:\n          %s\n", 1)'
rej hard-mcp-config-propagation "${long_cfg//%s/propagation: rshared}" "service mcp: mount /config has bind options ['propagation']"
rej hard-mcp-config-selinux     "${long_cfg//%s/selinux: z}" "service mcp: mount /config has bind options ['selinux']"
long_run='s = s.replace("      - net-run:/run/net:ro\n", "      - type: volume\n        source: net-run\n        target: /run/net\n        read_only: true\n        volume:\n          %s\n", 1)'
rej hard-mcp-socket-nocopy      "${long_run//%s/nocopy: true}" "service mcp: mount /run/net has volume options ['nocopy']"
rej hard-mcp-socket-subpath     "${long_run//%s/subpath: x}" "service mcp: mount /run/net has volume options ['subpath']"
rej hard-watch-mount-root    'i = s.rindex("      - net-run:/run/net:ro\n"); s = s[:i] + "      - /:/host:ro\n" + s[i:]' "service watch: mount bind '/' at /host is not on the list"
rej hard-arti-mount-var-run  's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - /var/run:/hostrun:ro\n", 1)' "service arti: mount bind '/var/run' at /hostrun is not on the list"
rej hard-arti-mount-root     's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - /:/host:ro\n", 1)' "service arti: mount bind '/' at /host is not on the list"
rej hard-arti-state-readonly 's = s.replace("      - arti-data:/var/lib/arti\n", "      - arti-data:/var/lib/arti\n      - state:/x:ro\n", 1)' "service arti: mount volume 'state' at /x is not on the list"
rej hard-net-foreign-volume  's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net\n      - arti-data:/x:ro\n", 1)' "service net: mount volume 'arti-data' at /x is not on the list"
rej hard-net-mount-run       's = s.replace("      - net-run:/run/net\n", "      - net-run:/run/net\n      - /run:/hostrun:ro\n", 1)' "service net: mount bind '/run' at /hostrun is not on the list"

# Limits that mean "no limit" or that are far too high.
rej hard-pids-unlimited      's = s.replace("  pids_limit: 256\n", "  pids_limit: -1\n", 1)' "pids_limit must be a number above 0 and at most 1024 (found -1)"
rej hard-pids-high           's = s.replace("  pids_limit: 256\n", "  pids_limit: 100000\n", 1)' "pids_limit must be a number above 0 and at most 1024"
rej hard-pids-missing        's = s.replace("  pids_limit: 256\n", "", 1)' "must set pids_limit"
rej hard-mem-high            's = s.replace("    mem_limit: 512m\n", "    mem_limit: 64g\n", 1)' "service arti: mem_limit must be a number of bytes above 0 and at most"
rej hard-mem-missing         's = s.replace("    mem_limit: 512m\n", "", 1)' "service arti: must set mem_limit"
rej hard-cpus-zero           's = s.replace("    cpus: 1.0\n", "    cpus: 0\n", 1)' "service arti: must set cpus above 0 and at most 4"
rej hard-cpus-high           's = s.replace("    cpus: 1.0\n", "    cpus: 64\n", 1)' "service arti: must set cpus above 0 and at most 4"
rej hard-cpus-missing        's = s.replace("    cpus: 1.0\n", "", 1)' "service arti: must set cpus above 0"

mk mcp-config-long 's = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - type: bind\n        source: ${ONION_CONFIG_HOST_DIR:-./config}\n        target: /config\n        read_only: true\n", 1)'
run mcp-config-long >/dev/null || { echo "FAIL: the long form of the config mount without options is rejected"; fail=1; }
mk config-in-home 's = s.replace("      - ${ONION_CONFIG_HOST_DIR:-./config}:/config:ro\n", "      - /home/op/onion/config:/config:ro\n", 1)'
run config-in-home >/dev/null || { echo "FAIL: a config folder under /home is rejected"; fail=1; }
# Accepted: the long form of the same read-only mount, and a read-only key mode.
mk mcp-state-long-ro 's = s.replace("      - state:/state:ro\n", "      - type: volume\n        source: state\n        target: /state\n        read_only: true\n")'
run mcp-state-long-ro >/dev/null || { echo "FAIL: the long read-only form of the mcp state mount is rejected"; fail=1; }
mk key-mode-ro 's = s.replace("    secrets:\n      - state_key\n", "    secrets:\n      - source: state_key\n        mode: 0o440\n")'
run key-mode-ro >/dev/null || { echo "FAIL: a read-only secret mode is rejected"; fail=1; }

[ "$fail" = 0 ] && echo "compose-check: ok"
exit "$fail"
