# Search

`onion_search` is off in the default `strict` mode (`search_off_in_strict`).

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

## 1. Turn it on

Change the `mode` line in `$CFG/policy.toml`:

```toml
mode = "discover"
```

## 2. Add a catalog

A catalog is a list of onion addresses you got elsewhere. Try the sample. It copies nothing when you already have a `catalogs.toml`.

```bash
mkdir -p "$CFG/catalogs"
[ -e "$CFG/catalogs/catalogs.toml" ] || cp examples/catalogs/* "$CFG/catalogs/"
```

The sample holds the Tor Project website and some addresses that do not exist.

## 3. Search

Start a new session and ask:

`Run onion_search for "official" with local_only true.`

You get the Tor Project host with `allowed: true`.

## Use your own list

1. Put the file in `$CFG/catalogs/`.
2. Add a `[[catalog]]` block to `$CFG/catalogs/catalogs.toml`:

   ```toml
   [[catalog]]
   file = "my-sites.csv"
   format = "csv"
   source = "My list"
   license = "Where it came from"
   category = "forum"          # optional. Hunts pick sites by this word.
   ```

| `format` | The file holds |
|---|---|
| `list` | One address or URL per line. `#` starts a comment line. |
| `csv` | A header with an `onion_url` column. `site_name` and `category` are optional. |
| `markdown` | Tables with a name column and a link column |
| `html` | The Tor Project onion list page |

`Run onion_status` and look at `catalogs` to see what loaded.

## Search engines

Ahmia is on. **An engine sees every query you send.** Engines are asked when your catalogs and local index have no match, or when the call sets `remote: true`.

The starter `policy.toml` already has a `[search]` table: edit it, do not add a second one.

| To | Set in `[search]` |
|---|---|
| Turn Ahmia off | `disabled = ["ahmia"]` |
| Add VormWeb | `engines = ["vormweb"]` and `acknowledged = ["vormweb"]` |

The VormWeb address is on the abuse denylist: with `denylist = "tag"` it is asked and tagged, with `"block"` it is not asked.

## Read the answer

| `outcome` | Means |
|---|---|
| `results` | Found something |
| `nothing_found` | Looked, found nothing. Check `coverage` for parts not read. |
| `could_not_look` | No source could be read. This is not "nothing". |

A result does not allow a fetch. For `allowed: false`, see [allow hosts](allow-hosts.md). Titles and snippets are untrusted text.

All fields: [search reference](../reference/search.md#search-engines).
