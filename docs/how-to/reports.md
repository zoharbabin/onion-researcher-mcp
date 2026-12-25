# Reports and evidence

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

## Report this session

`Run onion_report.`

| Ask for | You get |
|---|---|
| Nothing more | Markdown |
| `format json` | The same facts as data |
| `format stix` | A STIX 2.1 bundle for a STIX tool |

A report holds codes, counts, hashes and ids. No page text, address, term or name.

The source and finding tables of the Markdown are short:

| You see | It means |
|---|---|
| `Same for every row: ...` | Every row below has these values. A column or code named here is not repeated. |
| `Other notes`, `Other checks not run` | What a row has on top of the shared codes |
| Two or more hashes or ids in one row | Each of them has the values of that row |
| `Source (keyed host hash): ...` with no table | The sources are alike in everything else |
| `Sources listed: 20. Of these, not read: N.` | N of the listed sources were not read. They come first. It says nothing about sources with no row. |
| `Read state unknown: N` | The trail has no read record for N listed sources, as in an unfinished hunt |
| `Not tried in this call, and not listed: N` | N more sources fit the hunt and were not contacted. They have no row. |
| Rows of a source or finding table | Not in trail order. The JSON keeps the order. |
| `Sources: the same as in Hunt N.` | The same table as that hunt. `Findings:` works the same way. |

**Make it before the session ends**, or [keep the audit trail](#keep-the-audit-trail). By default no copy is kept.

Read the first line:

| `trust` | Means |
|---|---|
| `intact` | The trail checks out |
| `intact_unanchored` | It checks out, but a change to the last line could not be seen |
| `incomplete` | Lines are missing |
| `damaged` | A check failed. Do not rely on the lines after the damage. |

## Keep the audit trail

Off by default. Set this in the shell, then start a new session:

```bash
export ONION_AUDIT_LOG_DIR="$HOME/onion-audit"   # an absolute path
```

| You use | Do |
|---|---|
| The plugin | Export it in the shell that starts your MCP client |
| A plain clone | Put `sh scripts/save-audit.sh` before your command: `sh scripts/save-audit.sh docker compose run --rm -T mcp`. In a client config, use full paths. |

- **Shell only.** A value in `.env` does nothing.
- Each session makes one new file, `mcp-audit-<UTC time>-<number>.log`. It holds the audit trail and no page text.
- You delete the files. `retention_days` does not.

If nothing shows up, see [save the audit trail to a file](../reference/audit-and-reports.md#save-the-audit-trail-to-a-file).

## Report an older session

Copy a saved file to your config folder. Then ask: `Run onion_report with source file.`

```bash
cp "$ONION_AUDIT_LOG_DIR/<file>" "$CFG/audit-trail.log"
chmod 0644 "$CFG/audit-trail.log"   # the server runs as another user and must read it
```

The stderr of a server you run yourself works too ([how to capture it](../reference/audit-and-reports.md#capture-and-verify)).

Check a saved trail by hand:

```bash
docker compose run --rm -T --no-deps mcp audit-verify - < "$CFG/audit-trail.log"
```

| Exit | Means |
|---|---|
| 0 | Good |
| 1 | A check failed |
| 2 | The input cannot be read |
| 3 | Good, but the session did not end cleanly |

For stronger proof, check against the head of the finished trail:

1. When a session ends, the last stderr line is `onion-researcher-mcp: audit chain head <hex>`. Keep that `<hex>` away from the log file.
2. Later, add `--head <hex>` to the command above.

The `audit_chain_head` of `onion_status` does not work here: later lines change the head.

## Keep proof of a page

`Fetch <url> with evidence true.`

You get the time, status and hashes of the page. With an [evidence key](keys.md) the record is signed. Save it to `record.json`, then:

```bash
docker compose run --rm -T --no-deps mcp evidence-verify --key <public key hex> - < record.json
```

A record shows what this install received. It does not show who wrote the page. See [limits](../limits.md#evidence).
