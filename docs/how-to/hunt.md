# Hunt

A hunt reads catalog sites and looks for your names, domains or other terms.

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

You need all three:

| Need | Without it |
|---|---|
| An active `engagement.toml` ([renew](../reference/engagement.md#renew-an-engagement) when it ends) | `no_engagement`, `engagement_not_started`, `engagement_expired` |
| [Catalogs](search.md#2-add-a-catalog) with the right category | Warning `no_sources` |
| Those catalog hosts allowed in [`policy.toml`](allow-hosts.md) | `could_not_look` |

## 1. Say what you hunt for

This copies the sample only when you have no file yet:

```bash
[ -e "$CFG/engagement.toml" ] || cp examples/engagement.example.toml "$CFG/engagement.toml"
```

Edit it:

| Set | Note |
|---|---|
| `id`, `owner`, `approver`, `basis`, `purpose` | Your record of who allowed this and why. `id` shows in logs, so keep names out of it. |
| `starts`, `expires` | Keep the window short. Format: `2026-01-01T00:00:00Z`. |
| `modes` | Only what you need |
| `[[subject]]` | Your names, domains and so on. Delete the sample ones. |

A subject looks like this:

```toml
[[subject]]
id = "org-main"                  # your label, used in monitors.toml
kind = "organization"
names = ["Your Company"]
domains = ["yourcompany.example"]
```

## 2. Pick a mode and give it sources

Each mode reads the catalog hosts with these categories:

| Mode | Looks for | Categories |
|---|---|---|
| `leak_site_watch`, `supplier_watch` | Your names on leak sites | `leak-site`, `ransomware`, `extortion` |
| `credential_exposure` | Addresses at your domains | `forum`, `leak`, `paste`, `breach` |
| `secret_leak` | Your planted values | `forum`, `leak`, `paste`, `breach`, `leak-site`, `ransomware`, `extortion` |
| `brand_exposure`, `clone_hunt` | Your brand, copies of your site | Every catalog host |

Other modes: [hunt reference](../reference/hunts.md#running-a-hunt).

Allow each of those hosts in `policy.toml`. A hunt never asks you about a host.

One call reads at most 20 sources, 3 at a time, and stops after 90 seconds. To read the rest, run the same hunt again: call until `batch.left` is 0. Stop earlier when warnings show `budget_*`, when a second call in a row says `wait_and_retry`, or after three calls in a row that do not lower `batch.left`. Ask for `sources same` to read the last batch again.

For slow sources, give a call more time in `policy.toml`, if your MCP client waits that long (30 to 3600 seconds):

```toml
[budget.hunt]
deadline_secs = 180
```

A session reaches at most 100 new hosts by default, which is five batches. For a longer list, raise `max_new_hosts` under `[budget.session]` in `policy.toml`. That does not approve an unlisted host. A `policy.toml` written by an earlier `setup.sh` sets 20, the batch size, so a later batch cannot reach new hosts until you raise it.

## 3. Run it

Start a new session and ask:

1. `Run onion_status.` Check `engagement.validity` is `active`. Note the subject ids (`s-...`).
2. `Run onion_hunt with mode leak_site_watch on subject s-....`
3. `Run onion_report.`

Which id is which subject? This needs the [state key](keys.md), which also keeps the ids the same between sessions. It prints your own labels, so do not paste it into a model.

```bash
docker compose run --rm -T --no-deps mcp subjects
```

## Read the result

| `outcome` | Means |
|---|---|
| `results` | There is a finding. A match is not proof. |
| `nothing_found` | Every source was read in full, and nothing matched |
| `partly_read` | Nothing matched, but some source was not read. A list of more than 20 sources always ends here or in `results` |
| `could_not_look` | No source was read |

Passwords, card numbers and the like are masked or withheld.

## The agent can add subjects

`onion_hunt` takes `declare`, so the agent can follow a lead for the session. Those subjects are tagged `agent_declared`. A person can be one. To turn it off, add to `engagement.toml`:

```toml
[agent_scope]
enabled = false
```

More limits: [agent-declared scope](../reference/engagement.md#agent-declared-scope-agent_scope).

The sample catalog has placeholder addresses, so a hunt over it finds nothing real. Use your own list.
