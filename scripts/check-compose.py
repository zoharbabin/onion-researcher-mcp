#!/usr/bin/env python3
"""Compose invariants. Read-only.

Renders compose.yaml with `docker compose config` (all profiles, so the opt-in
`watch` service is included) and fails if any service breaks a rule from AGENTS.md
"Invariants". Single writer (control MON-01): only `watch` has a writable mount, the
named volume `state` at /state, plus Arti's own `arti-data`. `mcp` mounts `state`
read-only. Only `watch` holds the secret `state_key`. The check covers the Docker secret form
only: `mcp` can read a copy of the key file through its read-only config mount.

Split fetcher (task P7-1, controls NET-01 and NET-02). `mcp` and `watch` have no network at all:
`network_mode: none`, no `networks`, no address. The one way out of them is the Unix socket of the
`net` service, in the named volume `net-run`, mounted read-only. Only `net` and `arti` may attach to
`tor-int`, and only `arti` to a network with a route out. `net` writes `net-run` (its own socket) and
nothing else, runs the image of `mcp`, and holds no config, key or state. `mcp` and `watch` start
`net` first (`depends_on`). The Arti address of `net` is a literal IPv4 address inside `tor-int`.

Two more rule sets (task P7-2):
  - gVisor: `compose.gvisor.yaml` is an override. The merged file must pass every rule above.
    It may differ from compose.yaml in one thing only: `runtime: runsc-uds` on `mcp` and `watch` (`net` and
    `arti` keep the default). The plain `runsc` runtime is an error: it has no `--host-uds=open`, so `mcp`
    cannot open the socket of `net`. Any other runtime, and any other change, is an error. (Before the split
    fetcher it also set a wider subnet for `tor-int`. `mcp` has no route now, so that is gone.)
  - rootless Docker and Podman: settings that need a real root or the host namespaces are
    refused (userns_mode, host pid, ipc, uts or cgroup, devices, sysctls), the user must be a
    numeric uid:gid inside the 16-bit range of a default subordinate ID map, and a writable
    mount must be a named volume, because a volume takes its owner from the image folder.
Run: python3 -I scripts/check-compose.py
"""
import ipaddress
import re
import json
import os
import pathlib
import posixpath
import subprocess
import sys

# Services that may attach to a network with a route out. Only Arti.
EGRESS_SERVICES = {"arti"}
INTERNAL_NET = "tor-int"
# The split fetcher (task P7-1). These two have no network at all. `net` is the only service besides
# Arti on `tor-int`, and it is the only one that writes the socket volume.
NO_NETWORK_SERVICES = {"mcp", "watch"}
FETCHER = "net"
INTERNAL_MEMBERS = {"arti", FETCHER}
SOCKET_VOLUME = "net-run"
SOCKET_TARGET = "/run/net"
SOCKET_ENV = "ONION_NET_SOCKET"
SOCKS_ENV = "ONION_SOCKS_ADDR"
# The single-writer rule (invariant 10, control MON-01). A mount may be writable only when it
# is listed here: `watch` writes the named volume `state`, and Arti keeps its own guard state.
# Every other mount of every service is read-only.
WRITER = "watch"
STATE_VOLUME = "state"
STATE_TARGET = "/state"
WRITABLE_MOUNTS = {
    "watch": {(STATE_VOLUME, STATE_TARGET)},
    "arti": {("arti-data", "/var/lib/arti")},
    "net": {(SOCKET_VOLUME, SOCKET_TARGET)},
}
# The keys a service may use. Compose adds `entrypoint`, `ipc` and `command` to a rendered file.
ALLOWED_KEYS = {
    "build", "cap_drop", "command", "cpus", "depends_on", "entrypoint", "environment", "healthcheck",
    "image", "ipc", "logging", "mem_limit", "memswap_limit", "network_mode", "networks", "pids_limit",
    "profiles", "read_only", "restart", "runtime", "secrets", "security_opt", "stdin_open", "tmpfs",
    "ulimits", "user", "volumes",
    # Rejected on their own, so a clear message is better than "unknown key": cap_add, ports, privileged.
    "cap_add", "ports", "privileged",
}
MAX_NOFILE = 65536
# Bounds of the resource limits. A value of -1, 0 or a text that is no number is "no limit" to Docker.
MAX_PIDS = 1024
MAX_MEM = 2 * 1024 ** 3
MAX_CPUS = 4.0
# The mounts of each service, and nothing else (hardening review, task P7-1). A mount that is not
# listed here is refused, so a new host path, the Docker socket, `/var/run` or a foreign volume cannot
# slip in. Each entry is (type, source, target). A source of None is the operator's config folder: any
# host path, except the ones in FORBIDDEN_BIND_SOURCES (checked below).
CONFIG_BIND = ("bind", None, "/config")
STATE_MOUNT = ("volume", STATE_VOLUME, STATE_TARGET)
SOCKET_MOUNT = ("volume", SOCKET_VOLUME, SOCKET_TARGET)
ALLOWED_MOUNTS = {
    "mcp": {CONFIG_BIND, STATE_MOUNT, SOCKET_MOUNT},
    "watch": {CONFIG_BIND, STATE_MOUNT, SOCKET_MOUNT},
    "net": {SOCKET_MOUNT},
    "arti": {("volume", "arti-data", "/var/lib/arti")},
}
# A config folder is a plain folder. It is not a system folder, not a folder with a container runtime
# socket (`/run`, `/var/run`, the rootless folder `/run/user/<uid>`, the Docker data folder) and not a
# parent of one. The check reads text: it cannot see a symlink, so it works on the path as written,
# after the dot components are refused and the double slashes are folded.
FORBIDDEN_TREES = (
    "/run", "/var/run", "/private/var/run", "/var/lib/docker", "/private/var/lib/docker",
    "/proc", "/sys", "/dev", "/etc", "/private/etc",
)
# Exact paths that are too wide (their children are fine).
FORBIDDEN_EXACT = {"/", "/root", "/home", "/usr", "/lib", "/bin", "/sbin", "/boot", "/mnt", "/media", "/tmp"}
# The keys of one mount, and the only sub-options a mount may carry.
MOUNT_KEYS = {"type", "source", "target", "read_only", "bind", "volume"}
NET_HEALTHCHECK = ["CMD", "/onion-researcher-mcp", "net-check"]
# `mcp` must mount the state volume, read-only. `watch` must hold the key and nothing else may.
READER = "mcp"
# The setting that turns the container log of `mcp` on. The check reads the default, so it empties it.
LOG_SETTING = "ONION_MCP_LOG_DRIVER"
SECRET = "state_key"
ROOT = pathlib.Path(__file__).resolve().parent.parent
# Compose resolves a relative profile path against the folder of the compose file.
BASE = pathlib.Path(os.environ["COMPOSE_FILE"]).resolve().parent if "COMPOSE_FILE" in os.environ else ROOT


def seccomp_problem(opts: list[str], service: str, base: pathlib.Path) -> str | None:
    """None when `opts` hold exactly one seccomp profile, the one of this service, and the file exists.

    The repo layout is docker/seccomp/<service>.json. The release layout puts
    the file next to the compose file as seccomp-<service>.json. `base` is the
    folder of the compose file. Compose resolves the path against it.
    """
    found = [o for o in opts if o.split("=", 1)[0].split(":", 1)[0] == "seccomp"]
    if len(found) != 1:
        return "must set exactly one seccomp=<profile>.json (custom allowlist)"
    value = found[0][len("seccomp") + 1:]
    allowed = {f"docker/seccomp/{service}.json", f"seccomp-{service}.json"}
    if value.removeprefix("./") not in allowed:
        return (f"seccomp profile must be docker/seccomp/{service}.json (or seccomp-{service}.json "
                f"in a release), found {value!r}")
    if not (base / value).is_file():
        return f"seccomp profile not found: {base / value}"
    return None


def config_path_problem(source: str) -> str | None:
    """Why `source` is not a config folder, or None."""
    if not source.startswith("/"):
        return "it is not an absolute path"
    parts = [p for p in source.split("/") if p]
    if any(p in (".", "..") for p in parts):
        return "it has a . or .. part"
    path = posixpath.normpath("/" + "/".join(parts))
    if path in FORBIDDEN_EXACT:
        return "it is too wide"
    for tree in FORBIDDEN_TREES:
        if path == tree or path.startswith(tree + "/"):
            return f"it is inside {tree}"
        if tree.startswith(path + "/"):
            return f"it holds {tree}"
    return None


def mount_option_problem(vol: dict) -> str | None:
    """A mount takes no option: propagation, SELinux label, subpath, nocopy and the like change what is mounted."""
    unknown = sorted(set(vol) - MOUNT_KEYS)
    if unknown:
        return f"has the key {unknown}"
    bind = vol.get("bind") or {}
    # `create_host_path: true` is what Compose adds to a short bind. A folder made by Docker is root's.
    extra = {k: v for k, v in bind.items() if not (k == "create_host_path" and v is True)}
    if extra:
        return f"has bind options {sorted(extra)}"
    if vol.get("volume"):
        return f"has volume options {sorted(vol['volume'])}"
    return None


def mount_id(vol: dict) -> tuple[str, str]:
    return str(vol.get("source", "")), str(vol.get("target", ""))


def render(files: list[pathlib.Path]) -> dict:
    """The merged config of `files`, all profiles on, so the opt-in `watch` service is in it."""
    cmd = ["docker", "compose"]
    for f in files:
        cmd += ["-f", str(f)]
    cmd += ["--profile", "*", "config", "--format", "json"]
    # An empty value wins over `.env` and reads as unset, so the render shows the default of the file.
    env = {**os.environ, LOG_SETTING: ""}
    return json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True, env=env).stdout)


def rootless_problems(svc: dict) -> list[str]:
    """Settings that break rootless Docker or Podman. See the module docs."""
    out: list[str] = []
    if svc.get("userns_mode"):
        out.append("must not set userns_mode (rootless runs in its own user namespace)")
    for key in ("pid", "uts", "cgroup"):
        if svc.get(key) == "host":
            out.append(f"must not use the host {key} namespace")
    if svc.get("ipc") not in (None, "", "private"):
        out.append("ipc must be private")
    if svc.get("devices"):
        out.append("must not map host devices")
    if svc.get("sysctls"):
        out.append("must not set sysctls")
    if not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", str(svc.get("user") or "")) or any(
            int(x) > 65535 for x in str(svc.get("user")).split(":")):
        out.append("user must be a numeric uid:gid, both from 1 to 65535 (the default subordinate ID range)")
    for vol in svc.get("volumes") or []:
        if not vol.get("read_only") and vol.get("type") != "volume":
            out.append(f"writable mount {vol.get('target')} must be a named volume (a host path keeps its host owner)")
    return out


GVISOR_FILE = "compose.gvisor.yaml"
GVISOR_SERVICES = {"mcp", "watch"}
GVISOR_RUNTIME = "runsc-uds"  # registered by the operator with `--host-uds=open` (docs/how-to/gvisor-and-rootless.md)


def without(d: dict, *keys: str) -> dict:
    return {k: v for k, v in d.items() if k not in keys}


def overlay_problems(base: dict, merged: dict) -> list[str]:
    """What the gVisor override may change: `runtime` of mcp and watch, and nothing else."""
    out: list[str] = []
    bsvc, msvc = base.get("services") or {}, merged.get("services") or {}
    if set(bsvc) != set(msvc):
        out.append(f"{GVISOR_FILE} must not add or remove a service (found {sorted(set(bsvc) ^ set(msvc))})")
    for name in sorted(set(bsvc) & set(msvc)):
        if bsvc[name].get("runtime") not in (None, "", "runc"):
            out.append(f"service {name}: compose.yaml must use the default runtime, found {bsvc[name].get('runtime')!r}")
        runtime = msvc[name].get("runtime")
        if name in GVISOR_SERVICES:
            if runtime == "runsc":
                out.append(f"service {name}: runtime runsc has no --host-uds=open, use {GVISOR_RUNTIME} in {GVISOR_FILE}")
            elif runtime not in (None, "", "runc", GVISOR_RUNTIME):
                out.append(f"service {name}: runtime must be {GVISOR_RUNTIME} or the default, found {runtime!r}")
            elif runtime != GVISOR_RUNTIME:
                out.append(f"service {name}: must run under runtime {GVISOR_RUNTIME} in {GVISOR_FILE}")
        elif runtime not in (None, "", "runc"):
            # arti keeps the default: its process hardening cannot start under gVisor (CTR-07). net keeps it
            # too: it makes the socket file, and gVisor needs a daemon flag for that.
            out.append(f"service {name}: runtime must stay the default, {GVISOR_FILE} sets {GVISOR_RUNTIME} for "
                       f"{' and '.join(sorted(GVISOR_SERVICES))} only (found {runtime!r})")
        if without(bsvc[name], "runtime") != without(msvc[name], "runtime"):
            changed = sorted(k for k in set(bsvc[name]) | set(msvc[name])
                             if k != "runtime" and bsvc[name].get(k) != msvc[name].get(k))
            out.append(f"service {name}: {GVISOR_FILE} may change only runtime (changed: {changed})")
    bnet, mnet = base.get("networks") or {}, merged.get("networks") or {}
    if set(bnet) != set(mnet):
        out.append(f"{GVISOR_FILE} must not add or remove a network (found {sorted(set(bnet) ^ set(mnet))})")
    for name in sorted(set(bnet) & set(mnet)):
        if bnet[name] != mnet[name]:
            out.append(f"network {name}: {GVISOR_FILE} must not change it")
    return out


def check(cfg: dict, label: str) -> list[str]:
    errors: list[str] = []

    nets = cfg.get("networks") or {}
    if not (nets.get(INTERNAL_NET) or {}).get("internal"):
        errors.append(f"network {INTERNAL_NET} must be internal: true")
    if (nets.get(INTERNAL_NET) or {}).get("enable_ipv6"):
        errors.append(f"network {INTERNAL_NET} must not enable IPv6")

    services = cfg.get("services") or {}
    state_vol = (cfg.get("volumes") or {}).get(STATE_VOLUME)
    if state_vol is None:
        errors.append(f"volume {STATE_VOLUME} is not declared")
    elif any(state_vol.get(k) for k in ("driver", "driver_opts", "external")):
        errors.append(f"volume {STATE_VOLUME} must be a plain named volume (no driver, driver_opts or external)")
    sock_vol = (cfg.get("volumes") or {}).get(SOCKET_VOLUME)
    if sock_vol is None:
        errors.append(f"volume {SOCKET_VOLUME} is not declared")
    elif any(sock_vol.get(k) for k in ("driver", "driver_opts", "external")):
        errors.append(f"volume {SOCKET_VOLUME} must be a plain named volume (no driver, driver_opts or external)")
    secret = (cfg.get("secrets") or {}).get(SECRET)
    if secret is None or not secret.get("file") or any(secret.get(k) for k in ("environment", "content", "external")):
        errors.append(f"secret {SECRET} must be declared as a file secret")
    if FETCHER not in services:
        errors.append(f"service {FETCHER} is missing: nothing can fetch for {' or '.join(sorted(NO_NETWORK_SERVICES))}")
    elif READER in services and (services[FETCHER].get("image") != services[READER].get("image")
                                 or services[FETCHER].get("build")):
        errors.append(f"service {FETCHER}: must use the image of {READER} and have no build block")
    if WRITER not in services:
        errors.append(f"service {WRITER} is missing: no service writes the {STATE_VOLUME} volume")
    elif READER in services and (services[WRITER].get("image") != services[READER].get("image")
                                 or services[WRITER].get("build")):
        errors.append(f"service {WRITER}: must use the image of {READER} and have no build block")

    for name, svc in services.items():
        def bad(msg: str) -> None:
            errors.append(f"service {name}: {msg}")

        if svc.get("ports"):
            bad("must not publish ports")
        if name in NO_NETWORK_SERVICES:
            if svc.get("network_mode") != "none":
                bad("must set network_mode: none (no network at all)")
            if svc.get("networks"):
                bad(f"must not attach to any network (found {sorted(svc.get('networks'))})")
            if FETCHER not in (svc.get("depends_on") or {}):
                bad(f"must depend on {FETCHER}, so the socket exists when it starts")
        elif svc.get("network_mode"):
            bad("must not set network_mode")
        if svc.get("privileged"):
            bad("must not be privileged")
        if not svc.get("read_only"):
            bad("must set read_only: true")
        if "ALL" not in (svc.get("cap_drop") or []):
            bad("must cap_drop ALL")
        if svc.get("cap_add"):
            bad("must not cap_add")
        if "no-new-privileges:true" not in (svc.get("security_opt") or []):
            bad("must set no-new-privileges:true")
        problem = seccomp_problem(svc.get("security_opt") or [], name, BASE)
        if problem:
            bad(problem)
        user = str(svc.get("user") or "")
        if not user or user.split(":")[0] in ("0", "root"):
            bad("must run as a non-root user")
        for problem in rootless_problems(svc):
            bad(f"rootless: {problem}")
        mem = svc.get("mem_limit")
        if not svc.get("mem_limit"):
            bad("must set mem_limit")
        elif not (isinstance(mem, (int, str)) and str(mem).isdigit() and 0 < int(mem) <= MAX_MEM):
            bad(f"mem_limit must be a number of bytes above 0 and at most {MAX_MEM} (found {mem!r})")
        pids = svc.get("pids_limit")
        if not pids:
            bad("must set pids_limit")
        elif isinstance(pids, bool) or not isinstance(pids, int) or not 0 < pids <= MAX_PIDS:
            bad(f"pids_limit must be a number above 0 and at most {MAX_PIDS} (found {pids!r})")
        cpus = svc.get("cpus")
        try:
            cpu_ok = not isinstance(cpus, bool) and 0 < float(cpus) <= MAX_CPUS
        except (TypeError, ValueError):
            cpu_ok = False
        if not cpu_ok:
            bad(f"must set cpus above 0 and at most {MAX_CPUS:g} (found {cpus!r})")
        # The JSON render drops zero fields: `core: 0` comes out as `{}`.
        core = (svc.get("ulimits") or {}).get("core", "unset")
        if isinstance(core, dict):
            core = max(core.get("soft", 0), core.get("hard", 0))
        if core != 0:
            bad("must set ulimits.core to 0 (no core dumps)")
        # Hardening review (task P7-1, stage B). Every key of a service is on a list, so a new key
        # (`pid`, `sysctls`, `extra_hosts`, `devices`, `cgroup_parent`, `labels` that a tool acts on,
        # `volumes_from`, `links`, `init`...) is a change that someone must read and add here.
        unknown = sorted(set(svc) - ALLOWED_KEYS)
        if unknown:
            bad(f"uses a key that is not on the list of {pathlib.Path(__file__).name} (found {unknown})")
        # Only these two security options, and the seccomp one is checked above. `apparmor=unconfined`,
        # `label=disable`, `systempaths=unconfined` (unmasks /proc/sys and more) and the like turn
        # a default protection off.
        extra_opts = [o for o in (svc.get("security_opt") or [])
                      if o != "no-new-privileges:true" and o.split("=", 1)[0].split(":", 1)[0] != "seccomp"]
        if extra_opts:
            bad(f"security_opt may hold only no-new-privileges:true and one seccomp profile (found {extra_opts})")
        # No swap on top of the memory cap: a process cannot page hostile data out to disk.
        if not svc.get("memswap_limit") or str(svc.get("memswap_limit")) != str(svc.get("mem_limit")):
            bad("must set memswap_limit equal to mem_limit (no swap)")
        nofile = (svc.get("ulimits") or {}).get("nofile")
        if isinstance(nofile, dict):
            nofile = max(nofile.get("soft", 0), nofile.get("hard", 0))
        if not isinstance(nofile, int) or not 0 < nofile <= MAX_NOFILE:
            bad(f"must set ulimits.nofile to at most {MAX_NOFILE} (found {nofile!r})")
        logging = svc.get("logging") or {}
        lopts = logging.get("options") or {}
        if name == READER:
            # A container log of `mcp` would hold every tool result, page text included.
            if logging.get("driver") != "none":
                bad(f"must keep no container log by default (logging driver none, set by {LOG_SETTING})")
            if not lopts.get("max-size") or not lopts.get("max-file"):
                bad("must set max-size and max-file, so a log that a user turns on is capped")
        elif logging.get("driver") not in ("json-file", "local") or not lopts.get("max-size") or not lopts.get("max-file"):
            bad("must set logging with the json-file or local driver and max-size and max-file")
        if name == FETCHER:
            if (svc.get("healthcheck") or {}).get("test") != NET_HEALTHCHECK:
                bad(f"must set the healthcheck {NET_HEALTHCHECK}")
        elif svc.get("healthcheck"):
            bad(f"must not set a healthcheck (only {FETCHER} has one)")
        # A writable scratch folder must not run code, hold a setuid file or hold a device node.
        for entry in svc.get("tmpfs") or []:
            opts = str(entry).partition(":")[2].split(",")
            missing = [o for o in ("noexec", "nosuid", "nodev") if o not in opts]
            if missing:
                bad(f"tmpfs {str(entry).partition(':')[0]} must set noexec, nosuid and nodev (missing {', '.join(missing)})")
            if not any(o.startswith("size=") for o in opts):
                bad(f"tmpfs {str(entry).partition(':')[0]} must set a size")
        for vol in svc.get("volumes") or []:
            if "docker.sock" in str(vol.get("source", "")):
                bad("must not mount the Docker socket")
            kind, source, target = vol.get("type"), str(vol.get("source", "")), str(vol.get("target", ""))
            allowed = ALLOWED_MOUNTS.get(name, set())
            if kind == "bind" and (kind, None, target) in allowed:
                why = config_path_problem(source)
                if why:
                    bad(f"mount {target}: the host path {source!r} is not a config folder ({why})")
            elif (kind, source, target) not in allowed:
                bad(f"mount {kind} {source!r} at {target} is not on the list of {pathlib.Path(__file__).name} for this service")
            why = mount_option_problem(vol)
            if why:
                bad(f"mount {target} {why}: a mount takes no option")
        vols = svc.get("volumes") or []
        for vol in vols:
            if not vol.get("read_only") and mount_id(vol) not in WRITABLE_MOUNTS.get(name, set()):
                bad(f"mount {vol.get('target')} must be read-only (only {WRITER} writes {STATE_TARGET})")
        state_mounts = [v for v in vols if v.get("target") == STATE_TARGET or v.get("source") == STATE_VOLUME]
        if name == WRITER:
            ok = [v for v in state_mounts if v.get("type") == "volume" and mount_id(v) == (STATE_VOLUME, STATE_TARGET)]
            if len(ok) != 1 or len(state_mounts) != 1:
                bad(f"must mount the named volume {STATE_VOLUME} at {STATE_TARGET} (not a host path)")
            elif ok[0].get("read_only"):
                bad(f"mount {STATE_TARGET} must be writable: nothing else may write the state")
            if len([v for v in vols if not v.get("read_only")]) != 1:
                bad(f"must have exactly one writable mount, {STATE_VOLUME} at {STATE_TARGET}")
        elif name == READER:
            if len(state_mounts) != 1 or state_mounts[0].get("type") != "volume" \
                    or mount_id(state_mounts[0]) != (STATE_VOLUME, STATE_TARGET) or not state_mounts[0].get("read_only"):
                bad(f"must mount the named volume {STATE_VOLUME} at {STATE_TARGET} read-only")
        elif state_mounts:
            bad(f"must not mount {STATE_VOLUME} or {STATE_TARGET}")
        # The socket volume (task P7-1). `net` writes its own socket there. `mcp` and `watch` mount it
        # read-only: a connect to a socket needs no write access to the mount. Nobody else sees it.
        sock_mounts = [v for v in vols if v.get("target") == SOCKET_TARGET or v.get("source") == SOCKET_VOLUME]
        if name == FETCHER:
            ok = [v for v in sock_mounts if v.get("type") == "volume" and mount_id(v) == (SOCKET_VOLUME, SOCKET_TARGET)]
            if len(ok) != 1 or len(sock_mounts) != 1:
                bad(f"must mount the named volume {SOCKET_VOLUME} at {SOCKET_TARGET} (not a host path)")
            elif ok[0].get("read_only"):
                bad(f"mount {SOCKET_TARGET} must be writable: `net` makes its socket there")
            if len(vols) != 1:
                bad(f"must mount {SOCKET_VOLUME} and nothing else (no config, key or state)")
        elif name in NO_NETWORK_SERVICES:
            if len(sock_mounts) != 1 or sock_mounts[0].get("type") != "volume" \
                    or mount_id(sock_mounts[0]) != (SOCKET_VOLUME, SOCKET_TARGET) or not sock_mounts[0].get("read_only"):
                bad(f"must mount the named volume {SOCKET_VOLUME} at {SOCKET_TARGET} read-only")
        elif sock_mounts:
            bad(f"must not mount {SOCKET_VOLUME} or {SOCKET_TARGET}")
        env = svc.get("environment") or {}
        if name in NO_NETWORK_SERVICES:
            if SOCKS_ENV in env:
                bad(f"must not set {SOCKS_ENV}: it has no network and reaches Arti only through `net`")
            sock = str(env.get(SOCKET_ENV, ""))
            if not sock.startswith(SOCKET_TARGET + "/") or "/" in sock[len(SOCKET_TARGET) + 1:]:
                bad(f"{SOCKET_ENV} must name a file in {SOCKET_TARGET}")
        elif name == FETCHER:
            addr = str(env.get(SOCKS_ENV, ""))
            try:
                host, _, port = addr.rpartition(":")
                if not isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address) or not 0 < int(port) < 65536:
                    raise ValueError(addr)
            except ValueError:
                bad(f"{SOCKS_ENV} must be a literal IPv4 address and port (the binary has no DNS resolver)")
            sock = str(env.get(SOCKET_ENV, ""))
            if not sock.startswith(SOCKET_TARGET + "/") or "/" in sock[len(SOCKET_TARGET) + 1:]:
                bad(f"{SOCKET_ENV} must name a file in {SOCKET_TARGET}")
            for other in NO_NETWORK_SERVICES & set(services):
                if (services[other].get("environment") or {}).get(SOCKET_ENV) != sock:
                    errors.append(f"service {other}: {SOCKET_ENV} must be the socket that {FETCHER} listens on ({sock})")
        # A file secret is mounted read-only by Docker. Only the writer holds the key, only that one
        # secret, and no mode that adds a write bit.
        secrets = svc.get("secrets") or []
        if name == WRITER:
            if [x.get("source") for x in secrets] != [SECRET]:
                bad(f"must use exactly the secret {SECRET}")
            for x in secrets:
                mode = x.get("mode")  # the render gives an octal number as text, for example "0440"
                if x.get("target") != "/run/secrets/" + SECRET or (mode is not None and int(str(mode), 8) & 0o222):
                    bad(f"secret {SECRET} must be mounted at /run/secrets/{SECRET} with no write bit")
        elif secrets:
            bad("must not use secrets (only the writer holds the state key)")
        attached = set((svc.get("networks") or {}).keys())
        if name not in NO_NETWORK_SERVICES:
            if INTERNAL_NET not in attached:
                bad(f"must attach to {INTERNAL_NET}")
            if name not in INTERNAL_MEMBERS:
                bad(f"must not attach to {INTERNAL_NET}: only {' and '.join(sorted(INTERNAL_MEMBERS))} are on it")
            if name not in EGRESS_SERVICES and attached != {INTERNAL_NET}:
                bad(f"may attach only to {INTERNAL_NET}, found {sorted(attached)}")
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            env = svc.get("environment") or {}
            if key in env or key.lower() in env:
                bad(f"must not set {key}")

    return [label + e for e in errors]


def main() -> int:
    base_file = pathlib.Path(os.environ["COMPOSE_FILE"]).resolve() if "COMPOSE_FILE" in os.environ else ROOT / "compose.yaml"
    overlay = BASE / GVISOR_FILE
    try:
        base = render([base_file])
    except subprocess.CalledProcessError as e:
        # Compose refuses some files itself, for example a service with both network_mode and
        # networks. That is a failed check, not a crash. Say which rule when the text shows it.
        errors = ["Docker Compose cannot render " + base_file.name + ": " + " ".join(str(e.stderr).split())[:300]]
        if re.search(r"^\s*network_mode\s*:", base_file.read_text(encoding="utf-8"), re.M):
            errors.append("a service must not set network_mode (it would leave the tor-int and tor-ext networks)")
        return finish(errors, 0, "")
    errors = check(base, "")
    count = len(base.get("services") or {})
    if overlay.is_file():
        try:
            merged = render([base_file, overlay])
        except subprocess.CalledProcessError as e:
            errors.append("gvisor: the override cannot be merged with the compose file: "
                          + " ".join(str(e.stderr).split())[:300])
            merged = None
        if merged is None:
            return finish(errors, count, "")
        errors += check(merged, "gvisor: ") + [f"gvisor: {e}" for e in overlay_problems(base, merged)]
        extra = " and the gVisor override"
    elif "COMPOSE_FILE" not in os.environ:
        errors.append(f"{GVISOR_FILE} is missing")
        extra = ""
    else:
        extra = ""

    return finish(errors, count, extra)


def finish(errors: list[str], count: int, extra: str) -> int:
    if errors:
        print("compose invariants broken:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"compose: ok ({count} services{extra})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
