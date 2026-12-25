# Keys

Both keys are optional for reading pages.

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

| Key | You need it for |
|---|---|
| `state.key` | The watcher, `onion_monitor_findings`, the local index, subject ids that stay the same |
| `evidence.key` | Signed evidence records |

## Make them

These commands never replace a key you have.

```bash
mkdir -p "$CFG"
[ -e "$CFG/state.key" ]    || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CFG/state.key" )
[ -e "$CFG/evidence.key" ] || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CFG/evidence.key" )
```

## Let the container read them

The server runs as user 65532.

| Host | Do |
|---|---|
| macOS with Rancher Desktop | Nothing |
| Linux | `sudo chown "$(id -u)":65532 "$CFG/state.key" && chmod 0640 "$CFG/state.key"` (same for `evidence.key`). Not checked. |
| Rootless Docker | See [rootless Docker](gvisor-and-rootless.md#rootless-docker-and-podman) |
| Docker Desktop | Not checked |

Then start a new session.

## Check

- `state.key`: with an engagement loaded, `onion_status` has no warning `subject_ids_change_on_restart`.
- `evidence.key`: print the public key and keep it somewhere safe. This does not start Arti.

  ```bash
  docker compose run --rm -T --no-deps mcp < /dev/null
  ```

  Look for `evidence records are signed (ed25519 public key <hex>)`. If the stack is running, the command ends at once. If not, it ends after about half a minute with `self-check failed: socks_greeting`. Both are fine.

## Keep them safe

- Back up `state.key` away from the [state backup](lifecycle.md#back-up). Both together open your data.
- A lost `state.key` cannot be recovered. There is no key rotation.
- Never commit a key.

Details: [state key](../reference/monitors.md#create-the-root-key), [evidence records](../reference/verification.md#evidence-records).
