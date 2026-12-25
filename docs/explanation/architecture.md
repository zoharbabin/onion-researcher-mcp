# Architecture

How the server is built. To run it, start with the [README](../../README.md).

## Design

```mermaid
flowchart LR
  client["MCP client"]
  subgraph nonet["No network"]
    mcp["mcp"]
    watch["watch (opt-in)"]
  end
  subgraph torint["Network tor-int (no route out)"]
    net["net"]
    arti["arti"]
  end
  client -- stdio --> mcp
  mcp -- "Unix socket (volume net-run)" --> net
  watch -- "Unix socket (volume net-run)" --> net
  net -- SOCKS5 --> arti
  arti -- "tor-ext" --> tor(("Tor network"))
```

| Crate | Holds |
|---|---|
| `crates/core` | Pure logic: policy, sanitizer, matching, grading, reports. No I/O, no network, no clock. |
| `crates/net` | SOCKS5 client, HTTP over it, engine adapters |
| `crates/server` | The binary: `mcp`, `watch`, `net-serve`, `audit-verify` and other subcommands |

Design and settled choices: [`plans/ONION_RESEARCHER_PLAN.md`](../../plans/ONION_RESEARCHER_PLAN.md), [`plans/DECISIONS.md`](../../plans/DECISIONS.md). Rules for changes: [`AGENTS.md`](../../AGENTS.md).

## Network layout

| Service | Network | What it reaches |
|---|---|---|
| `arti` | `tor-int` (10.199.0.2) and `tor-ext` | Tor. The only container with a route out. |
| `net` | `tor-int` (10.199.0.3) | Arti SOCKS port, nothing else. Listens on a Unix socket in the volume `net-run`. |
| `mcp`, `watch` | None (`network_mode: none`), only loopback | The socket of `net`, mounted read-only at `/run/net`. |

`mcp` and `watch` parse pages, match terms, run the policy and write the audit trail. They have no network interface to send a byte on, so a bug in a parser cannot open a connection. When they need a page, they send a typed request to `net` over the socket. `net` checks it (a canonical v3 onion URL, GET or HEAD, fixed headers, caps that only go down), sends it to Arti as a SOCKS5 domain name, and returns the page. `net` does not check the policy, the allowlist, the denylist or budgets. Those, the sanitizer and the audit trail stay in `mcp` and `watch`.

- Many `docker compose run mcp` sessions can run at once. `mcp` has no fixed address, and each session has its own isolation nonce, so sessions share `net` and never share circuits.
- `docker compose up -d arti net` starts the stack. `mcp` and `watch` depend on `net`, and `net` depends on `arti`.
- If `net` or Arti is down, a fetch ends in `tor_unavailable`. There is no other path.
- `net` logs no host and no path.
- `mcp` keeps no container log by default (`ONION_MCP_LOG_DRIVER`, see [keep a Docker log](../reference/audit-and-reports.md#keep-a-docker-log-of-mcp)).
- `docker compose ps` shows `net` as `healthy` when it answers on its socket and Arti answers a SOCKS5 greeting (`net-check`, run every 30 s). `mcp` does not wait for it. If Arti or `net` stays down for the 30 s the server waits at start, it ends with `self-check failed: socks_greeting` (exit 77).
- Every service has a memory cap with no swap, an open-file cap (65536), a log cap (3 files of 10 MB) and a `/tmp` tmpfs with a size and `noexec,nosuid,nodev`. `scripts/check-compose.py` fails a compose file that drops one, or that adds a `security_opt` such as `apparmor=unconfined`, `label=disable` or `systempaths=unconfined`, or a key it does not know.

## Request flow

What one `onion_fetch` call goes through. The order is fixed, and a call that stops before the fetch opens no connection.

```mermaid
flowchart TD
  call["onion_fetch"] --> checks
  subgraph checks["Checks, in this order"]
    direction TB
    args["Arguments and URL"] --> policy["Policy: host, port, query string, redaction level"]
    policy --> deny["Abuse denylist"]
    deny --> scan["Outbound scanner and protected terms"]
    scan --> tor["Tor usable?"]
    tor --> approve["Person approval (discover mode, unlisted host)"]
    approve --> budget["Session budget"]
  end
  checks -- "one fails" --> refuse["Refused: typed status, or an argument error"]
  checks -- "all pass" --> fetch["Fetch through net and Arti<br/>(each redirect is checked again)"]
  fetch --> clean["Sanitize, redact, sanitize"]
  clean --> frame["Result, page text inside an untrusted block"]
```

The code and the exact order: `crates/server/src/fetch_tool.rs`.

## File system sandbox

After start-up the `mcp` process asks the Linux kernel to restrict its own file access with [Landlock](https://landlock.io). The container already has a read-only root and a seccomp allowlist. This is a third layer inside the process: a parser bug cannot create, write, delete, rename, truncate or run a file, whatever the mounts say. It does not block mode, owner or time changes (chmod, chown, utime): Landlock ABI 3 has no right for them. The code is `crates/server/src/sandbox.rs`.

| What | Rule |
|---|---|
| Allowed | Read files and list folders under the config folder, the state folder (`ONION_STATE_DIR`, default `/state`), the state key file, the evidence key file, the denylist folder, `/proc`, `/sys` and `/dev` |
| Denied | Everything else: any read outside that list, and every write, create, remove, rename, link, truncate and execute |
| When | After the config is loaded, before the async runtime exists, so every later thread has it. It cannot be lifted |
| Not covered | Mode, owner, time and attribute changes (Landlock has no right for them, the seccomp profile has no such call), and the network |
| `watch` | Does not apply it. It writes the state volume |

`onion_status` reports `sandbox.landlock.state`. The server prints one `sandbox:` line to stderr at start.

The sandbox sets `no_new_privs` on the process. The `no_new_privileges` start-up check therefore reads `/proc/self/status` before the sandbox is applied, so it still judges the container settings and not the sandbox.

| State | Meaning |
|---|---|
| `enforced` | The kernel enforces every rule above. Landlock ABI 3 (Linux 6.2) or newer |
| `partial` | The kernel enforces some rules, an older ABI. For example, before ABI 3 the kernel does not stop a truncate by path |
| `unavailable` | No Landlock in the kernel, it is off at boot, the call is blocked by the seccomp profile, or the platform is not Linux. gVisor has no Landlock |
| `failed` | The kernel has Landlock and a later call returned an error |
| `not_applied` | Nothing was tried. Only the test twin reports this |

The state never says more than the kernel confirmed. By default a state other than `enforced` does not stop the server: it only shows up in `onion_status` and on stderr. Set `ONION_SANDBOX_REQUIRE=1` to make it mandatory. Then the server refuses to start (exit 77) unless the state is `enforced`. Do not set it under gVisor, or on a host kernel older than 6.2.

Checked on the Docker VM of Rancher Desktop (kernel 6.6.93, ABI 3): `enforced` in the real image under `docker/seccomp/mcp.json` (`tests/seccomp/start-mcp.sh`), in a full session that fetched the canary (`tests/container/mcp_session.py`), and in a test that tries every write, an exec of `/bin/true` and an exec of a program inside a granted folder from a sandboxed process and from an unsandboxed control (`crates/server/tests/sandbox_linux.rs`, run in a Rust container). A bare Linux host and `amd64` were not checked. The reads of `onion_report` and `onion_monitor_findings` under the sandbox were not run in the real image.

The three Landlock calls are in `docker/seccomp/mcp.json` only. `watch.json` and `arti.json` do not have them, and `make seccomp-check` fails if they do.

## Seccomp profiles

Each service runs under its own allowlist. Everything not on the list fails with an error.

| Where | File |
|---|---|
| Repo | `docker/seccomp/mcp.json`, `docker/seccomp/net.json`, `docker/seccomp/arti.json`, `docker/seccomp/watch.json` |
| Release | `seccomp-mcp.json`, `seccomp-net.json`, `seccomp-arti.json` and `seccomp-watch.json`, next to `compose.release.yaml` |

`compose.release.yaml` points at the release files by relative path. Compose resolves that path against the folder of the compose file, or against `--project-directory`, not against the working folder. Download the compose file and the four profiles into one folder. The release notes list the SHA-256 of each profile. The workflow signs them with keyless cosign, and each profile has a `.sigstore.json` bundle in the release.

Rules the profiles enforce:

- `mcp` cannot open a file to create, truncate, append or read and write (control DAT-01). The profile still allows a write-only open of an existing file, which the container start needs. The read-only mounts and Landlock cover that. It cannot create a namespace (`clone` with a namespace flag is refused). The profile allows `execve` and plain `clone`, which the container start and the runtime threads need, but the image is `FROM scratch` and holds no other program to run. It can make a Unix socket pair (AF_UNIX only): the async runtime of the one binary needs it at start, and without it the server dies with exit 139. `make test-seccomp` starts the real image under the profile to prove it.
- `mcp` and `watch` have no network (`network_mode: none`) and the profiles back that up: `socket` is allowed for `AF_UNIX` only, and `bind`, `listen`, `accept` and `accept4` are not on the list. They can `connect` to the socket of `net` and nothing else. `scripts/check-seccomp.py` fails a profile that allows `AF_INET` or `AF_INET6` for them.
- `net` listens on one Unix socket and dials Arti over TCP. Its profile is the `mcp` profile, without the Landlock calls, `prctl` and `clone`, plus `bind`, `listen`, `accept4`, `unlink`, `unlinkat` and `rmdir` (to remove a stale socket). `socket` is allowed for `AF_UNIX` and `AF_INET` only. Like `mcp`, it cannot open a file to create or truncate it. The list comes from a recording of `net-serve` under `strace` (`tests/seccomp/record.sh`, on `arm64`), plus the exit paths and runc calls every profile has.
- `watch` can open files to write, take a file lock, sync, shorten a file, make folders, rename and remove, and, like `mcp`, make a Unix socket pair. It cannot link, change modes or owners, or open unnamed files (control MON-01). It allows `execve` and plain `clone`, but the image holds no other program. The profile is the `mcp` recording plus the calls of the state writer and the signal handler. Checked with Tor (`make live-watch`, see `plans/STATUS.md`): `--once`, a refused run, the loop with SIGTERM and `purge` run in the real container under this profile with no refused call, and an `strace` recording of those four commands shows no syscall that the profile lacks. Paths that run took no part in (an error while writing, a sealed index file) are not recorded.
- Neither image holds a shell, a package manager or a setuid file (`make image-scan`).
- Both images are static-pie executables on `scratch` (the Arti image holds no libc). `make image-scan` checks that the binaries are position independent and have no program interpreter. `make image-scan-run` scans the images you already built and does not rebuild them: after you update the repo, run `make images` first, or an image built from older sources fails the scan.
- If a profile blocks a call a new Arti or server version needs, the service fails with `Operation not permitted`. Do not set `seccomp=unconfined`: the server then refuses to start (`seccomp_filter`). Ask for a new release instead.

The `amd64` lists come from an `arm64` recording plus a table of older `amd64` calls. Run the recording again on `amd64` before you rely on them.

## Image digests

A container cannot read its own digest. The release compose file passes both digests in as `ONION_IMAGE_DIGEST_MCP` and `ONION_IMAGE_DIGEST_ARTI`, to `mcp` and to `watch`. `watch` uses the `mcp` image. The server checks their form, not their truth. Dev builds report `unknown`.

The release workflow (`.github/workflows/release.yml`) signs both images by digest and the release files with keyless cosign, and builds the images with an SBOM and build provenance (control SUP-04). The release notes list both digests. `.github/workflows/verify-release.yml` checks a published release by hand.

## Isolation test runs

What was run for [gVisor and rootless Docker](../how-to/gvisor-and-rootless.md), and what was not.

### gVisor

Checked on 2026-12-14 with an earlier development build on an isolated Ubuntu 24.04 `aarch64` VM, `runsc` registered with `--host-uds=open` under the name `runsc` (before the dedicated `runsc-uds` runtime), `arti` and `net` on `runc` and `mcp` on `runsc`: `tests/container/mcp_session.py`, the selftest, `ONION_SANDBOX_REQUIRE=1` (exit 77), `audit-verify`, `make compose-check` and `make test-leak` with `LEAK_EXTRA_COMPOSE=compose.gvisor.yaml` passed. The same VM and images without the flag failed with `socks_greeting`. `watch` under gVisor and the KVM platform were not checked.

Checked on 2026-12-10 with runsc `release-20261207.3`, `arm64`, platform `systrap`, in a Docker daemon inside a privileged container on the Rancher Desktop VM: the stack came up (Arti on `runc`, `mcp` on `runsc`) and `tests/container/mcp_session.py --sandbox unavailable` passed every check, including the canary fetch over Tor. Not checked: `watch` under gVisor, `amd64`, a native Linux host, the KVM platform, and `make test-container` as a whole.

### Rootless Docker

Checked on 2026-12-10 with Docker 27.5.1 rootless (`docker:27-dind-rootless`, a privileged container on the Rancher Desktop VM, no cgroups): Arti and `mcp` ran, the sandbox was `enforced` with `ONION_SANDBOX_REQUIRE=1`, and `tests/container/mcp_session.py` passed every check, including the canary fetch, on the second run. The first run failed one check: the canary fetch returned `timeout` while Tor was `ready`. The rerun fetched it. The cause of the first timeout is not known. A `0700` config folder with a `0600` `policy.toml` failed with the permission error above. A `0600` key file was not readable by `65532` and a `0644` one was. Both named volumes were writable by `65532`. Not checked: limits (no cgroups there), `watch` with a real engagement, Podman, a host with systemd.

Checked on 2026-12-14 with an earlier development build on an isolated Ubuntu 24.04 `aarch64` VM: native rootless Docker with systemd delegation passed `make test-seccomp`, `make test-container` (94 ok) and `make test-leak`, and the memory, CPU and PID limits were enforced. The repo's `nested.sh rootless` of that build did not start `net` and failed; with `net` added in a scratch copy it passed (12 ok). The fixed `nested.sh` was not run by that check.
