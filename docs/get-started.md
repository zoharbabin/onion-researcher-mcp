# Get started

Install, set up, and make the first calls. Short version: [README quickstart](../README.md#install).

## What you need

| Need | Note |
|---|---|
| Docker with Compose | Linux, or a Docker VM such as Rancher Desktop or Docker Desktop. Docker Desktop was not tested with [the watcher key](reference/monitors.md#create-the-root-key). |
| `git`, `make` | To build the images |
| An MCP client | Claude Code for the plugin. Any client that runs a stdio server works without it. |

## Install

Claude Code can add the plugin from GitHub, with no clone of your own:

```bash
claude plugin install onion-researcher --marketplace zoharbabin/onion-researcher-mcp
cd ~/.claude/plugins/marketplaces/onion-researcher   # the copy Claude Code made: use it as your clone
make images
```

Or clone first:

```bash
git clone https://github.com/zoharbabin/onion-researcher-mcp
cd onion-researcher-mcp
make images
```

The first build is slow: Arti compiles from source. The plugin and `docker compose` build the images on your machine. Releases also publish signed images: [verify a release](how-to/verify-release.md).

**Certificate error?** `unable to get local issuer certificate` or `UnknownIssuer` means your network re-signs HTTPS. [Add its root certificate](#behind-a-tls-intercepting-proxy), then run `make images` again.

Then pick one client:

| Client | Commands |
|---|---|
| Claude Code, from your clone | `claude plugin install onion-researcher --marketplace "$PWD"`, then `scripts/setup.sh` |
| Claude Code, added from GitHub | `scripts/setup.sh` (the plugin is already added) |
| Another MCP client | `make denylist`, then add the stdio server below |

```bash
docker compose --project-directory <clone> -f <clone>/compose.yaml run --rm -T mcp
```

## Your config folder

All settings live in one folder on your computer.

| You run | Folder |
|---|---|
| The Claude Code plugin | `~/.config/onion-researcher` |
| `docker compose` in the clone | `./config` |

The how-to pages use `$CFG` for this folder. In each new shell, run this in your clone. The `export` makes `docker compose` use the same folder as the plugin.

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

| File | For |
|---|---|
| `policy.toml` | What may be fetched ([policy](reference/policy.md)) |
| `denylist/` | The abuse denylist ([denylist](reference/denylist.md)) |
| `catalogs/` | Your lists of onion sites, for search and hunts |
| `engagement.toml` | Scope of hunts and monitors ([engagement](reference/engagement.md)) |
| `monitors.toml` | What the watcher checks ([monitors](reference/monitors.md)) |
| `state.key`, `evidence.key` | [Keys](how-to/keys.md) |

The server reads these at start. After a change, start a new session. All files and variables: [configuration](reference/configuration.md).

## Set up the denylist

The images hold no abuse denylist. The setup script downloads it (one clearnet request, not over Tor) and writes a `strict` `policy.toml` if there is none. Run it again to refresh the list, then start a new session.

| You run | Command | Fills |
|---|---|---|
| Plugin, added from your clone | `scripts/setup.sh` | `~/.config/onion-researcher` |
| Plugin, added from GitHub | `bash ~/.claude/plugins/marketplaces/onion-researcher/scripts/setup.sh` | `~/.config/onion-researcher` |
| Plain `docker compose` | `make denylist` | `./config` |
| A release (`compose.release.yaml`) | Put `setup.sh`, `fetch-denylist.sh` and `policy.example.toml` next to it, then `bash setup.sh` | `config/` next to it |

- `ONION_CONFIG_HOST_DIR` picks another folder. The script does not read `.env`, so set the variable in your shell too.
- Download blocked (for example HTTP 403 behind a proxy)? Open <https://ahmia.fi/blacklist/banned/> in a browser and save the text. Then run `scripts/setup.sh --from <file>` for the plugin, or `ONION_CONFIG_HOST_DIR="$PWD/config" scripts/setup.sh --from <file>` for plain `docker compose`.

**By default a listed host is read and tagged, not refused.** The list includes child abuse services, and reading such text can be an offence in some countries. That risk is yours. To refuse listed hosts, set `denylist = "block"` in `policy.toml`. All the rules: [denylist](reference/denylist.md).

## First calls

Start a new session and ask:

1. `Run onion_status.`

   | Field | Good value |
   |---|---|
   | `tor.state` | `ready`. On `bootstrapping`, wait and ask again. |
   | `policy.allowlist_size` | `1` |
   | `denylist.loaded` | `true` |

2. `Fetch http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/`

That is the Tor Project website, the one host the starter policy allows. Check the address at <https://onion.torproject.org/>. The first fetch can take some seconds.

Something failed? See [troubleshoot](how-to/troubleshoot.md).

## Stop

The session starts Arti, and **Arti stays connected to Tor after the session ends**. To stop it, run `docker compose --profile watch down` in the clone. Your config folder and watcher data stay. Do not add `-v`: it deletes the watcher data.

`down` removes the watcher audit trail. If you use the watcher, [save the trail first](how-to/lifecycle.md#save-the-watcher-audit-trail).

## Behind a TLS-intercepting proxy

Some networks re-sign HTTPS with a TLS-intercepting proxy. Save the root CA of the proxy as `docker/extra-ca/<name>.crt` (PEM), then run `make images` again.

The whole build stage then trusts that CA, so the proxy can read and change what the build downloads over HTTPS.

Get the certificate from your IT team, or export it. On macOS:

```bash
security find-certificate -a -c "<name in the proxy certificate>" -p /Library/Keychains/System.keychain > docker/extra-ca/proxy.crt
```

An empty file means no certificate matched that name. Find the name in Keychain Access, under System. More: [`docker/extra-ca/README.md`](../docker/extra-ca/README.md).

## Next

| Task | Page |
|---|---|
| Let it read more sites | [Allow hosts](how-to/allow-hosts.md) |
| Find sites | [Search](how-to/search.md) |
| Look for your names and data | [Hunt](how-to/hunt.md) |
| Everything else | [Docs index](README.md) |
