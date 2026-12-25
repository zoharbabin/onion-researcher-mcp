# Configuration

Files, environment variables and build age. All settings are read at start.

## Files

| Item | Where | Read when |
|---|---|---|
| `policy.toml` | Host folder `ONION_CONFIG_HOST_DIR`, mounted read-only at `/config` | At server start, once |
| Template | [`examples/policy.example.toml`](../../examples/policy.example.toml) | Copy it, then edit |
| `denylist/denylist.txt` and `denylist.meta` | Folder `denylist/` inside the config folder, written by `scripts/setup.sh` | At server start, once. See [Abuse denylist](denylist.md#abuse-denylist). |
| `catalogs/catalogs.toml` and the catalog files it names | Folder `catalogs/` inside the config folder | At server start, once. See [Catalogs](search.md#catalogs). |
| `monitors.toml` | Template [`examples/monitors.example.toml`](../../examples/monitors.example.toml) | Read once at start by `watch` and by `mcp` (for `onion_monitor_findings`). See [Monitors](monitors.md). |
| `engagement.toml` | Template [`examples/engagement.example.toml`](../../examples/engagement.example.toml) | At server start, once. A missing file is fine (hunts are refused). A bad file does not stop the server: hunts are refused and `onion_status` says why. See [Engagements](engagement.md#engagements). |

- No `policy.toml` means `strict` mode and an empty allowlist. Nothing can be fetched.
- A file that exists but cannot be read or parsed stops the start (exit 78). There is no fallback to a weaker mode.
- The server never writes to the config folder. No tool can change policy.
- A change to `policy.toml` takes effect at the next server start.
- Unknown keys are an error. Error messages name the field, or for an unknown key only its table and line. They never hold a value from the file.

## Environment variables

Only variables the code reads.

| Variable | Read by | Meaning |
|---|---|---|
| `ONION_CONFIG_HOST_DIR` | Compose, on the host | Folder mounted at `/config`. Default `./config` in plain compose. The plugin sets `~/.config/onion-researcher`. |
| `ONION_AUDIT_LOG_DIR` | `scripts/save-audit.sh`, on the host | Absolute path of a folder. Saves the audit trail of each `mcp` session to a file. Unset or empty: off. Shell only, not `.env`. See [Save the audit trail to a file](audit-and-reports.md#save-the-audit-trail-to-a-file). |
| `ONION_MCP_LOG_DRIVER` | Compose, on the host | Log driver of the `mcp` container. Unset or empty: `none`. `json-file` or `local` keeps a log. A wrong value stops the server from starting. See [Keep a Docker log of mcp](audit-and-reports.md#keep-a-docker-log-of-mcp). |
| `ONION_CONFIG_DIR` | Server | Folder the server reads inside the container. Default `/config`. Leave it alone. |
| `ONION_SOCKS_ADDR` | `net-serve` | Arti SOCKS address. A literal IPv4 address and port. `compose.yaml` sets `10.199.0.2:9150` on the `net` service only. Unset in `net-serve`: exit 78. Set to anything else, including an empty value or a hostname: exit 78. `compose.yaml` does not set it for `mcp` or `watch`. If it is set there without `ONION_NET_SOCKET`, they dial Arti directly. |
| `ONION_NET_SOCKET` | Server, `watch`, `net-serve` | Path of the Unix socket of the `net` service. An absolute path of at most 100 bytes. `compose.yaml` sets `/run/net/fetch.sock` for `mcp`, `watch` and `net`. In `mcp` and `watch` it names the socket they dial. In `net-serve` it names the socket to create (default `/run/net/fetch.sock`). Setting it together with `ONION_SOCKS_ADDR` in `mcp` or `watch` stops the start (exit 78). Unset in `mcp`: the start-up self-check fails at `socks_greeting` (exit 77). |
| `ONION_IMAGE_DIGEST_MCP`, `ONION_IMAGE_DIGEST_ARTI` | Server | Image digests, written to the audit start event. Form `sha256:<64 lowercase hex>`. Empty, unset or `unknown` is allowed. Anything else: exit 78. |
| `ONION_DENYLIST_DIR` | Server | Folder with the denylist snapshot. Default `denylist/` in the config folder (`/config/denylist` in the container). Leave it alone. A missing or broken snapshot does not stop the start. See [Abuse denylist](denylist.md#abuse-denylist). |
| `ONION_SANDBOX_REQUIRE` | `mcp` | `1`: refuse to start unless the file system sandbox is enforced (see [File system sandbox](../explanation/architecture.md#file-system-sandbox)). `0`, empty or unset: best effort, the state is reported. Any other value: exit 78. |
| `ONION_STATE_DIR` | `watch` | Folder of the state volume. `compose.yaml` sets `/state`. Unset: exit 78. |
| `ONION_STATE_KEY_FILE` | `watch` | File with the root key of the state: 64 lower case hex characters and an optional line feed, not writable by everyone. `compose.yaml` mounts the secret at `/run/secrets/state_key`. Unset or unreadable: exit 78. `mcp` reads the same key (default `state.key` in the config folder) for `onion_monitor_findings`, the local index of `onion_search` and to key the subject ids. With no readable key `mcp` still starts and the ids change per start. |
| `ONION_EVIDENCE_KEY_FILE` | Server | File with the Ed25519 seed that signs evidence records: same form as the state key. Unset: the server reads `evidence.key` in the config folder, and no file means unsigned records. Set but unreadable or bad: exit 78. See [Evidence records](verification.md#evidence-records). |
| `ONION_WATCH_CANARY_WAIT_SECS` | `watch --once` | How long `--once` waits for the Tor canary before it exits 4. 1 to 600, default 60. |
| `ONION_BUILD_EPOCH` | `docker build`, not the running server | Build time in Unix seconds, 9 to 11 digits. Compiled into the binary. Unset or empty is a dev build. |

The server reads no proxy variable (`HTTP_PROXY` and the like). A test fails if code does.

## Build age

The server knows when its build was made, from `ONION_BUILD_EPOCH`. For a release that is the commit time.

| Build age | `build.stale` | Effect |
|---|---|---|
| No build time (dev build) | `unknown` | None. Never refused. |
| Under 90 days | `ok` | None |
| 90 days up to 180 | `warn` | One audit event when it starts |
| 180 days or more | `refuse` | Every tool except `onion_status` is refused: `refused_policy`, reason `build_stale`. |
| 180 days or more, with `allow_stale = true` | `warn`, `overridden` true | Works |

Limits are the defaults. Change them in `policy.toml`:

```toml
[staleness]
warn_days = 90
refuse_days = 180
allow_stale = false
```

Both are 1 to 3650, and `warn_days` must not be above `refuse_days`. The fix for a refusal is a fresh build. Use `allow_stale` only as a stopgap.

If the build time is later than the clock, `age_days` is null, `clock_skew` is true, and the server never refuses.

`watch` does not check the build age. It keeps running past 180 days, so update it yourself.

To set the build time: `ONION_BUILD_EPOCH=<unix seconds> docker compose build mcp`.
