# Troubleshoot

Ask `Run onion_status` first.

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

## The server does not start

See the error. Run the server by hand in your clone (this starts Arti):

```bash
docker compose run --rm -T mcp < /dev/null
```

| You see | Fix |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker |
| An image cannot be pulled or found | `make images` |
| `self-check failed: socks_greeting` (exit 77) | Arti was not ready. `make up`, wait, try again. |
| Another `self-check failed: <id>` (exit 77) | `compose.yaml` was changed. See the [check list](../reference/status-and-startup.md#exit-77-self-check). |
| `policy.toml is invalid: <code> at <field>` (exit 78) | Fix that field |
| `Pool overlaps with other one on this address space` | Another Docker network uses `10.199.0.0/29`. [Find it](#find-the-network-that-overlaps). |
| `bind source path does not exist`, with `state_key` | You run the watcher with no key, or the wrong folder. [Make the key](keys.md) and set `$CFG`. |
| `unable to get local issuer certificate` or `UnknownIssuer` in `make images` | [Add your proxy's root certificate](../get-started.md#behind-a-tls-intercepting-proxy) |

### The plugin does not connect

A log line with `pull access denied for onion-researcher/...` means that there is no local image. Run `make images` in your clone, at the version of the plugin. Then start a new session.

Behind a TLS-intercepting proxy, a plugin added from GitHub cannot build the images itself: its cached copy does not hold your certificate. The last log line then holds `unsupported arch: ${TARGETARCH}`. Your arch is fine: that is the text of the build step that failed. The real error is above it. [Add your proxy's root certificate](../get-started.md#behind-a-tls-intercepting-proxy) in your clone, then run `make images` there.

### Find the network that overlaps

```bash
docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

**Before you remove it, check that nothing you need uses it**, stopped containers too: it can belong to another project. Then `docker network rm <name>`.

## My settings are ignored

`onion_status` shows `policy.file_sha256: null`, or the wrong `allowlist_size`.

| Cause | Fix |
|---|---|
| You edited the other folder | Plugin: `~/.config/onion-researcher`. Plain compose: `./config`. |
| Docker's VM does not share that folder, so it looks empty | Use a folder under your home folder |
| The server started before your edit | Start a new session |
| User 65532 cannot read the file | `chmod 0755 "$CFG"` and `chmod 0644 "$CFG/policy.toml"` |

## A tool call fails

Every failed result has a `reason` and a `next_step`. The full list is the resource `onion://reasons`.

| `status` / `reason` | Fix |
|---|---|
| `tor_bootstrapping` / `canary_pending` | Wait, then ask again |
| `tor_unavailable` / `canary_failed`, `proxy_unreachable`, `proxy_breaker_open` | `make up`. Check `tor.last_failure`. On `clock_skew`, fix your clock. |
| `service_unreachable`, `descriptor_not_found`, `timeout`, `host_breaker_open` | The site is down or slow. Try later. |
| `refused_policy` / `host_not_allowed`, `port_not_allowed` | [Allow the host](allow-hosts.md) |
| `refused_policy` / `search_off_in_strict` | [Turn on search](search.md) |
| `refused_policy` / `denylist_untrusted` | [Set up the denylist](../get-started.md#set-up-the-denylist) |
| `refused_policy` / `budget_requests`, `budget_new_hosts`, `budget_bytes`, `budget_searches` | Start a new session, or raise `[budget.session]` in `policy.toml` |
| `refused_policy` / `build_stale` | Upgrade: [lifecycle](lifecycle.md#upgrade) |
| `refused_denylist` / `denylist_hit` | The host is on the abuse denylist and you chose `block` |
| `refused_outbound_secret` / `protected_term` | The query or URL holds a name or secret of your engagement. This is on purpose. |
| `approval_required` / `no_elicitation`, `elicitation_timeout` | Add the host to `policy.toml` |
| `refused_scope` / `no_engagement`, `engagement_invalid` | [Add or fix `engagement.toml`](hunt.md). `onion_status` shows `engagement.error`. |
| `refused_scope` / `engagement_expired` | [Renew the engagement](../reference/engagement.md#renew-an-engagement), then start a new session |
| `refused_scope` / `engagement_not_started` | Fix `starts` in `engagement.toml`, then start a new session |
| `refused_scope` / `unknown_subject`, `mode_not_allowed` | Use ids and modes from `onion_status` |
| `could_not_look` from a hunt | [Allow the catalog hosts](hunt.md) |
| Warning `call_deadline_reached` from a hunt | Run the hunt again. One call that does not lower `batch.left` is normal. After three in a row, or a second `wait_and_retry` in a row, raise `deadline_secs` under `[budget.hunt]` in `policy.toml` |
| `state_unavailable` / `state_key_file_missing`, `state_authentication_failed` | [Put the right `state.key` in `$CFG`](keys.md) |
| `trail_file_missing` | [Save the trail first](reports.md#report-an-older-session) |

## Still stuck

- What the tool cannot do: [limits](../limits.md).
- Start-up codes: [status and start-up](../reference/status-and-startup.md#when-the-server-will-not-start).
- A security problem: [`SECURITY.md`](../../SECURITY.md), not a public issue.
