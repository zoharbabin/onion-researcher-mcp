# Run under gVisor or rootless Docker

Two optional, stronger setups. Linux only for gVisor.

## gVisor

What was run and what was not: [architecture, isolation test runs](../explanation/architecture.md#isolation-test-runs).

An opt-in override runs `mcp` and `watch` under [gVisor](https://gvisor.dev) (`runsc`), a user-space kernel. A bug in the page parser then meets gVisor, not the host kernel. Linux only. Docker Desktop has only `runc`.

Install gVisor on the host (from [gvisor.dev/docs/user_guide/install](https://gvisor.dev/docs/user_guide/install/)). Two routes. They differ in where `runsc` ends up, and the registration below must use that path.

| Route | `runsc` path | Checked |
|---|---|---|
| Tarball (any Linux) | `/usr/local/bin/runsc` | Yes, on 2026-12-14 (Ubuntu 24.04 VM, `release-20261207.4`) |
| apt (Debian, Ubuntu) | the path of `command -v runsc` (expected `/usr/bin/runsc`) | **Not checked.** No run used the apt package |

Tarball route. Download `gvisor.tar.bz2` and its `.sha512` from `https://storage.googleapis.com/gvisor/releases/release/latest/$(uname -m)/`, check the hash, unpack it and copy everything to `/usr/local/bin`. The archive holds `runsc`, `containerd-shim-runsc-v1` and a `gvisor-bin/` folder. A release (`release-20261207.4`) fails without that folder next to `runsc`, so copy it too (`cp -a`).

apt route (Debian and Ubuntu, not checked):

```bash
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null
sudo apt-get update && sudo apt-get install -y runsc
command -v runsc        # use this path in daemon.json below
```

Register `runsc` in `/etc/docker/daemon.json` as a runtime of its own, `runsc-uds`, with `--host-uds=open` (merge with the keys you have). Do not add the flag to a runtime named `runsc`: it would apply to every gVisor container on the host. Tarball route:

```json
{"runtimes":{"runsc-uds":{"path":"/usr/local/bin/runsc","runtimeArgs":["--host-uds=open"]}}}
```

On the apt route, change `path` to what `command -v runsc` printed. Keep the name `runsc-uds`: `compose.gvisor.yaml` uses it. Then restart Docker. This stops running containers, unless `live-restore` is on.

```bash
sudo systemctl restart docker
docker info | grep -i runtimes        # must list runsc-uds
```

**Why the flag.** `mcp` and `watch` reach Arti only through a unix socket that `net` makes on the `net-run` volume. Without `--host-uds=open` gVisor cannot open that host socket. The server then fails with `socks_greeting`, and the self-check says `connect: proxy i/o error: connection refused`.

**What the flag exposes.** A process under `runsc` can then connect to host Unix sockets that it can reach by path. It cannot create one (`--host-uds=all` does, so do not use it). `mcp` and `watch` mount `/config`, `state` and `net-run`, `watch` also the `state_key` secret, and nothing else. So the only socket they can reach is the one of `net`. `scripts/check-compose.py` rejects any other mount and the Docker socket. Do not put a Unix socket in your config folder. The flag belongs to the `runsc-uds` runtime of the daemon, so it applies only to containers that run under `runsc-uds`. A `runsc` runtime you already have is not changed. Use `runsc-uds` for nothing else.

Start the stack with the override.

```bash
docker compose -f compose.yaml -f compose.gvisor.yaml up -d arti net
docker compose -f compose.yaml -f compose.gvisor.yaml run --rm -T mcp
```

For a release, put `compose.gvisor.yaml` from the same tag next to `compose.release.yaml` and use `-f compose.release.yaml -f compose.gvisor.yaml`. The release does not attach it yet.

| Difference | Why |
|---|---|
| `net` stays on the default runtime | `net` creates a Unix socket on a host volume. gVisor cannot create or open host socket files unless the Docker daemon runs `runsc` with `--host-uds=all` (to create) or `--host-uds=open` (to connect). `mcp` and `watch` only connect, so they need `--host-uds=open` through the `runsc-uds` runtime (see above). `net` on `runc` makes the socket |
| `arti` stays on the default runtime | Arti's process hardening checks `/proc/self/status` for a tracer and fails under gVisor, so Arti refuses to start. The only way around it is `application.permit_debugging = true`, which weakens control CTR-04. That is an owner decision and is not made (`plans/STATUS.md`, Blockers) |
| The sandbox state is `unavailable` | gVisor has no Landlock. Do not set `ONION_SANDBOX_REQUIRE=1` |
| The seccomp profiles still apply | gVisor applies the OCI seccomp profile to the program inside. All four profiles allow `clock_gettime`: on `runc` with a vDSO clock path it needs no system call, but under gVisor, or on a host whose clocksource has none (`hpet` was tested, others are expected to behave the same), it is a real call, and without it the process panics at start |

`scripts/check-compose.py` renders the merged file and applies every container rule to it. It also fails if the override changes anything other than `runtime` of `mcp` and `watch`.

## Rootless Docker and Podman

What was run and what was not: [architecture, isolation test runs](../explanation/architecture.md#isolation-test-runs).

Rootless Docker runs the daemon and the containers in a user namespace, without root on the host. It is the safer way to run this stack. What changes:

| Topic | What to do |
|---|---|
| Users | The container user is `65532:65532`. The user needs a subordinate ID range that holds it: the default 65 536 IDs from `/etc/subuid` do |
| Bind mounts | Files of the host user show up as owner `0` in the container. The server (65532) reads them as "other". Make the config folder `0755` and its files `0644`, including `state.key`. A `0600` file gives `policy.toml cannot be read (permission denied)` and `watch` cannot read the key. Keep the parent of the config folder private (`0700`), so other host users still cannot reach it |
| Named volumes | `state` and `arti-data` need nothing. A new volume takes its owner (`65532`) from the folder in the image, and the server can write it |
| Limits | `mem_limit`, `cpus` and `pids_limit` need cgroup v2 with systemd delegation (`docker info` shows `Cgroup Driver: systemd`, not `none`). Without it the limits are not enforced |
| Settings to avoid | `privileged`, `userns_mode`, `pid`, `ipc`, `uts` or `cgroup` set to `host`, `devices`, `sysctls`, a user that is a name or above 65535, and a writable bind mount. `scripts/check-compose.py` rejects them (control CTR-08) |
| Ubuntu 24.04 host, nested test | `tests/container/nested.sh rootless` runs a rootless daemon in a privileged container. Ubuntu 24.04 blocks that until you run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (`=1` reverts it). Without it: `fork/exec /proc/self/exe: operation not permitted`. A native rootless Docker is a different setup, see [isolation test runs](../explanation/architecture.md#isolation-test-runs) |
| Podman | Not tested |
