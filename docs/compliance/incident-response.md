# Incident response

Steps for the operator who runs the server, and for the maintainers. The software has no alerting and sends nothing to anyone. Fit these steps into your own incident process.

## Operator

### First steps, any incident

1. **Save the watcher audit trail first** ([how](../how-to/lifecycle.md#save-the-watcher-audit-trail)). Step 2 removes it. Sessions of `mcp` leave a trail only if you [saved it](../reference/audit-and-reports.md#save-the-audit-trail-to-a-file) or your client kept stderr.
2. Then stop the stack: `docker compose --profile watch down` in your clone. **Do not add `-v`**: it deletes the watcher data.
3. Copy the audit trail, `policy.toml`, `engagement.toml` and the release or commit you ran to a protected place.
4. Check the trail: `docker compose run --rm -T --no-deps mcp audit-verify - < trail.log` ([meaning of the exit codes](../reference/audit-and-reports.md#capture-and-verify)).

### By case

| Case | Do |
|---|---|
| A page seems to have steered the model | Stop the session. Check the trail for calls you did not ask for. Check what your agent did with its **other** tools: the server cannot see them. Use the [analyst agent](../explanation/analyst-agent.md) next time. |
| Someone else may have read your config folder | Treat `engagement.toml` (names, emails, honeytokens) as disclosed. Replace the keys. |
| `state.key` leaked or lost | There is no key rotation. [Delete the watcher data](../how-to/lifecycle.md#delete-all-watcher-data), make a new key, start again. A lost key means the state cannot be read. |
| `evidence.key` leaked | Make a new key. Tell people who check your records to stop trusting the old public key. Records already made cannot be re-signed. |
| The config folder or `policy.toml` changed unexpectedly | Compare `policy.file_sha256` in `onion_status` and the start line of the trail. An agent with shell access can edit the file. |
| You read content that is illegal where you are (for example child abuse material) | Stop. Do not save, copy or forward it. Report it to your national hotline ([INHOPE](https://www.inhope.org)) or the police. Get legal advice before you delete logs. Set `denylist = "block"` ([denylist](../reference/denylist.md#tag-mode)). |
| Personal data was exposed | Your duty as controller. GDPR sets a [72 hour limit](https://gdpr-info.eu/art-33-gdpr/) to notify the authority of some breaches. Ask your data protection officer. |
| A release or image looks tampered with | Do not run it. [Verify it](../how-to/verify-release.md). Report it privately. |

## Maintainers

A report comes in through [`SECURITY.md`](../../SECURITY.md).

| Step | Rule |
|---|---|
| 1. Keep it private | No detail in issues, pull requests, commit messages or tracked files |
| 2. Confirm | Write a small synthetic test that fails |
| 3. Fix | Smallest change, with the test. `make verify` passes. |
| 4. Release | New signed release. Old builds warn after 90 days and refuse after 180. |
| 5. Tell users | Release notes and a GitHub security advisory |
| 6. Secrets | If a secret was committed: rotate it, then clean the history |

No response time is promised.
