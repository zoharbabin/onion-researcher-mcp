# Harden

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

## On by default

`strict` mode, no network in the server container, read-only containers with no root and no capabilities, seccomp profiles, a file system sandbox where the kernel has Landlock, redacted output, [no Docker log of the server](../reference/audit-and-reports.md#keep-a-docker-log-of-mcp).

## Settings to consider

| Goal | Do |
|---|---|
| Reach less | Stay in `strict`. Keep the allowlist short. |
| Never read listed abuse hosts | Change the `denylist` line in `policy.toml` to `"block"` |
| Show less personal data | Change `redaction` under `[output]` to `"strict"` |
| Stop the agent from adding subjects | `enabled = false` under `[agent_scope]` in `engagement.toml` |
| No person hunts | Leave `person_exposure` out of `modes` |
| Hostile text away from your main agent | Use the agent `onion-researcher:onion-analyst` |

Start a new session, then check `onion_status`.

## Protect the settings

- An agent with a shell on your computer can edit `$CFG`. Add a deny rule for that folder in your client settings.
- Note `policy.file_sha256` from `onion_status`, and look for changes.
- Everything a tool returns goes to your model provider. Use an endpoint with zero retention and no training.
- What else leaves your machine: [data handling](../compliance/data-handling.md#what-leaves-your-machine).

For Claude Code, add this to `~/.claude/settings.json` (plugin folder shown):

```json
{
  "permissions": {
    "deny": [
      "Read(~/.config/onion-researcher/**)",
      "Edit(~/.config/onion-researcher/**)"
    ]
  }
}
```

It covers Claude's file tools. A shell command can still get around it. Details: [Claude Code permissions](https://code.claude.com/docs/en/permissions).

## Stronger isolation

The plugin uses only `compose.yaml` with its default settings. For the options below, turn the plugin off and add your own server:

```bash
claude plugin disable onion-researcher@onion-researcher
claude mcp add --scope user onion-hardened -e ONION_CONFIG_HOST_DIR="$CFG" -- \
  docker compose --project-directory "$PWD" -f "$PWD/compose.yaml" \
  run --rm -T -e ONION_SANDBOX_REQUIRE=1 mcp
```

A session with this entry was not tried. The `onion-analyst` agent does not see its tools.

| Option | What it adds | Change |
|---|---|---|
| Require the sandbox | The server refuses to start without it | `-e ONION_SANDBOX_REQUIRE=1`, as above |
| [gVisor](gvisor-and-rootless.md#gvisor) (Linux) | A second kernel layer around the page parser | Add `-f "$PWD/compose.gvisor.yaml"`. Drop the sandbox requirement: gVisor has no Landlock. |
| [Rootless Docker](gvisor-and-rootless.md#rootless-docker-and-podman) | No root daemon on the host | No change to the command |

## Before you rely on it

Read the [limits](../limits.md) and the [threat model](../explanation/threat-model.md). There was no outside security review.
