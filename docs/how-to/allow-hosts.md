# Allow hosts

The server reads only hosts you allow. `$CFG` is [your config folder](../get-started.md#your-config-folder).

## Add a host

1. Get the address from a source you trust, not from a page the tool read.
2. Check it (no network): `Run onion_verify on <address>.onion`. Look at `checksum_valid` and `lookalike_of`.
3. Add it at the end of `$CFG/policy.toml`:

   ```toml
   [[allow]]
   host = "<56 characters>.onion"
   # ports = [80]              # default: 80 and 443
   # mirrors = []              # other addresses of the same site
   ```

4. Start a new session.
5. `Run onion_status` and check `policy.allowlist_size`.

Use `http://` for port 80 and `https://` for port 443. Any other port must be in `ports`.

## Or be asked per host

Change the `mode` line in `$CFG/policy.toml`:

```toml
mode = "discover"
```

| What happens | Detail |
|---|---|
| `onion_fetch` of a new host | The server asks **you**. The model cannot answer. |
| Your client cannot show the question | The result is `approval_required`, with the `[[allow]]` lines to paste. Whether Claude Code shows it is not checked. |
| Search | `discover` also turns on [`onion_search`](search.md). |
| Redirects | Never ask. A redirect to a new host is refused. |

A third mode, `open`, reads any valid address with no question. It needs a second setting on purpose. See [modes](../reference/policy.md#modes) before you use it.

## Refused?

| Reason | Fix |
|---|---|
| `host_not_allowed` | Add the host, or use `discover` mode. |
| `port_not_allowed` | Add the port to `ports`. |
| `query_string_not_allowed` | Allow the host, or drop the part from `?` on. |
| `invalid_url` | Send a full URL: `http://<address>.onion/`. |
| `denylist_hit` | The host is on the abuse denylist and `denylist = "block"`. |

All fields and rules: [allowlist reference](../reference/policy.md#allowlist).
