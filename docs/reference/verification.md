# Address checks and evidence

The checks of `onion_verify`, and the evidence records of `onion_fetch`.

## Check an address and its certificate

`onion_verify` takes an `address` and, if you ask, a `checks` list. With no list it makes no request. Three checks are built: `https_certificate` (next table), `omg_files` and `mirrors` (the two sections after it).

| Part | Behavior |
|---|---|
| What it does | Connects to the host on port 443 through Arti, completes the TLS handshake, reads the certificate chain, and closes. It sends no request and no byte of application data. One attempt, no retry. |
| Gates | The same as `onion_fetch` for `https://<host>/`: allowlist (in `strict` mode the host must be listed), denylist, Tor state, and the session budget (one request, one host). In `discover` mode a host that no person approved is `approval_required`: this tool asks nobody. |
| `https_certificate.status` | `reported` with the report, or the status of the failure (`refused_policy`, `approval_required`, `tor_bootstrapping`, `tor_unavailable`, `service_unreachable`, `descriptor_not_found`, `timeout`) with a `reason` code, or `not_run` for an invalid address. The offline answer is always there. |
| `trust` | `trusted` only when the chain verifies against the Mozilla root set for this host and the server proved it holds the key (the handshake finished). `chain_only`: the chain verifies, but the handshake did not finish, so the server did not prove the key. It is not a verdict of trust. Otherwise the first failure of the root set: `untrusted_issuer` (a self-signed certificate is this), `name_mismatch`, `expired`, `not_yet_valid`, `invalid`. A certificate that fails is still read and shown. |
| `handshake_complete` | `false` when the server did not prove it holds the key of its first certificate. Treat the names as unproven then. |
| `certificates` | Up to 8. Version, `self_issued`, `not_before` and `not_after` (Unix seconds), `validity` now, `names_total`, `covers_host` (one of all its DNS names is the host: exact, or one label by a wildcard over at least two more labels, so `*.onion` covers nothing), `ca`, key type and size, signature algorithm, SHA-256. A certificate that cannot be read has an `error` code and does not hide the others. |
| `warnings` | Fixed codes: `no_certificate`, `handshake_incomplete`, `chain_not_trusted`, `chain_cut`, `certificate_unreadable`, `leaf_expired`, `leaf_not_yet_valid`, `leaf_self_issued`, `host_not_in_names`, `leaf_is_ca`, `weak_signature`, `short_rsa_key`. |
| `text` | The subject, issuer and DNS names, in one untrusted block. They are the certificate's own words: sanitized, cut to 200 characters each, and never an instruction. |

The certificate report never raises the level. A report removes `https_certificate` from `checks_not_run`. The audit line has the status, the keyed host hash and no certificate text. Onion services rarely have a certificate from a public CA, so `untrusted_issuer` is the usual answer. A host with no service on 443 gives a SOCKS refusal (`service_unreachable`, or `descriptor_not_found` when the service is down). A service that answers with something other than TLS gives `service_unreachable` with reason `tls_failed`.

## Check the OMG files of a site

`onion_verify` with `checks: ["omg_files"]` reads the three files of the Onion Mirror Guidelines and checks their signatures. It does not say who runs the site.

| Part | Behavior |
|---|---|
| What it does | Three GETs on port 80, one after the other: `/pgp.txt` (keys), `/mirrors.txt` (signed list), `/canary.txt` (signed, renewed every 14 days). No retry. No redirect: a redirect fails the file (`redirect_refused`) and its target is never dialed. |
| Gates | The same as `onion_fetch` for `http://<host>/...`: allowlist and ports, denylist, Tor state, breaker and session budget (three requests, one host). A host that a gate refuses is not dialed. In `discover` mode a host no person approved is not asked, because this tool asks nobody (reason `no_elicitation`). |
| Limits | 128 KiB (`pgp.txt`), 64 KiB (`mirrors.txt`), 16 KiB (`canary.txt`). A file over its cap is `failed` with `too_large`. A file does not start when the call is more than 20 seconds old (`time_budget`). The clock is the clock of the call, so a slow `https_certificate` check before it counts. Each fetch writes its own audit line (keyed host hash, no path). |
| `omg_files` | `status`, `complete` (every file was read or is absent), `level`, `level_reason`, `files.pgp`, `files.mirrors`, `files.canary`, `key_continuity`, `note`, `warnings`. |
| `files.*` | `status` is `read`, `absent`, `failed` or `not_tried`, with a `reason` code. Keys: full fingerprint, algorithm, bits, `self_signed` (a self signature of the key verified), `state` (`ok`, `revoked`, `expired`, `cannot_sign`, `unverifiable_binding`). Signed files: `signature` (`verified` with the signer and the signature time, `refused` with a code, or `not_checked`). Mirrors: the onion addresses that parsed, and whether this address is listed. Canary: `date`, `age_days`, `phrases`, `block_hash_form`, `problem`, `fresh`. |
| `key_continuity` | `pin`: `unpinned` (no pin for this host: first sight), `pinned` (every signing key is pinned), `partial`, `mismatch` (pins exist and no signing key matches), `no_signer`. `signers`: the full fingerprints that signed. `pins`: how many you set. |
| Level | `self_consistent`: usable key, verified mirror list that names this address, verified fresh canary. `pinned_match`: the same, every signing key is in `pgp_fingerprints`, and each has a verified self signature that says it is not revoked, not expired and may sign (otherwise `self_consistent`, `key_binding_unproven`). `unverified`: pins exist and no signing key matches (`key_differs_from_pin`), some signing keys are pinned and some are not (`signer_not_pinned`), the address imitates a pinned one (`lookalike_address`), or a file is missing or refused. A key change or a partial pin is the reason named first. |

To pin a site: get its fingerprint from a source other than the site (a person, a signed announcement on another channel), then add `pgp_fingerprints = ["<40 hex digits>"]` to its `[[allow]]` entry. The fingerprint that a first sight shows is the one to compare. No tool writes this list.

**What `pinned_match` does not prove.** The site serves its own key file, so it can leave out a revocation of its key, and designated revokers are not read. The canary does not name the address and the mirror list has no age: a host that once appeared in a signed list can replay that list and a canary signed by the operator for up to 14 days and still reach `pinned_match`. The tool does not prevent this. A pin shows that the holder of that key signs for this address. It does not show who runs the site.

A complete check removes `omg` and `key_continuity` from `checks_not_run`. The result holds no text of any file. The Bitcoin block hash of the canary is only checked for form. No reference site is chosen (O-10), so no live OMG test exists. The limits are in `docs/limits.md`.

## Check the mirrors of a site

`onion_verify` with `checks: ["mirrors"]` fetches the mirrors that a site lists in its signed `/mirrors.txt` and compares them with the site. It runs `omg_files` first (the result has an `omg_files` object too), and it does nothing more unless that check reached `self_consistent` or `pinned_match`. Otherwise `mirrors` is `not_run` with reason `start_not_verified` and no mirror is fetched. The call is the explicit request: no tool follows a mirror on its own. To see the list without fetching any mirror, call `omg_files` alone: `files.mirrors.mirrors` is the list.

| Part | Behavior |
|---|---|
| Which mirrors | The valid onion addresses of the signed list, without the address you asked about and without repeats, in sorted order, at most 4. The rest are counted (`plan.not_selected`) and make the verdict `partial`. A mirror's own list is never followed. `plan.selected` names the mirrors the call chose. |
| Who allows them | You do. A mirror is dialed only when `policy.toml` lists it, as an `[[allow]]` entry or in the `mirrors` of an entry, or when a person approved it for this session (`discover` mode). This holds in every mode, `open` included, because the list is the site's own claim and it can name any address. Any other mirror has its files `not_tried` with reason `mirror_not_listed`. To check a site's mirrors, write them into the `mirrors` of its entry first. |
| Gates | The same as `onion_fetch` for `http://<mirror>/...`: ports, denylist (a listed mirror adds the warning `mirror_on_denylist`), Tor state, breaker, session budget (each request and each new host counts). Nobody is asked. |
| Requests | Per mirror: `/pgp.txt`, `/mirrors.txt`, `/canary.txt` and `/`, one after the other, each one a single attempt (a failure is final, so a dead mirror is dialed once and its other files are `not_tried`, unlike `onion_fetch`, which retries). The mirrors run at the same time, and the root page of the address you asked about is fetched with them (one more request). No retry, no redirect (`redirect_refused`). No fetch starts when the call is more than 20 seconds old (`time_budget`). A page over 2 MiB is not read. Each fetch writes its own audit line. A full check of 4 mirrors is 3 + 1 + 16 requests and 5 hosts at most. |
| `verdict` | `consistent`: every listed mirror was fetched and passed. `inconsistent`: a mirror broke a rule. `partial`: no rule was broken and something was not checked (a mirror not reached, mirrors over the cap, a list cut at 100 names, entries that are not a bare onion address). `no_mirrors`: the list names no other address. |
| `reasons` | `files_missing`, `no_key`, `signature_refused`, `key_differs`, `key_set_differs`, `list_differs` (with `list_newer_on_mirror` or `list_older_on_mirror`, by the time of the signature: an older list on a mirror can be a rollback, a newer one can mean that the start address is stale), `mirror_not_in_own_list`, `canary_not_fresh`, `lookalike_address`, `mirror_page_capped` (the root page of the mirror is over its size cap, cut by the extractor or at an indicator cap: a wallet may sit past the cut) (findings), and `not_reached`, `list_truncated`, `mirrors_not_selected`, `unchecked_entries` (gaps). |
| Per mirror | `verdict` (`consistent`, `unknown` or `inconsistent`), `reasons`, `files` (`status` and `reason` of each), `signers`, `list_digest` (SHA-256 of the canonical list), `list_created`, `canary_date`, `canary_fresh`, `page` (counts of wallets and contacts, `injection` verdict and signal names, or why it was not read) and `divergence`. |
| `divergence` | Wallets (bitcoin, monero, ethereum) and emails of the root page, against the root page of the address you asked about. State per class: `same`, `differs` (both pages show values and the sets are not equal), `one_sided` (one page shows values, the other none) or `no_data`. Overall: `differs`, `same`, `nothing_to_compare` or `inconclusive`. A page that was not read is `not_compared` with a reason, and so is a cut page of the address you asked about. A mirror page over 2 MiB (also compressed) or cut is not a gap: it is the finding `mirror_page_capped`, because the mirror chose it. A mirror can always make its page unreadable with an error status or a file that is not text, and the divergence is then `inconclusive`. `consistent` is about the files: it can sit next to a divergence of `differs` or `inconclusive`, so read the level and `divergence` too. The values only on the mirror are listed (wallets as extracted, emails masked `j***@example.com`, none at `redaction = "strict"`), at most 10 per class, with the totals. |
| `independence` | Whether the checked hosts now count as one source for grading. `status` `one_source`: the verdict is `consistent` and the divergence is `same` or `nothing_to_compare`. The start address and its mirrors become one group (`members` is its size) in memory for the rest of the session, and `onion_hunt` counts pages from these hosts as one independent source (`linked_by` has `mirror_group`, and the claim reasons have `signed_mirrors_counted_once`). `status` `separate`: no group, with `reason` `start_not_verified`, `mirrors_inconsistent`, `mirrors_partial`, `no_mirrors`, `mirrors_diverge` or `divergence_inconclusive`. A host that only says it is a mirror is never grouped. A group changes the count of independent sources and nothing else: no page is blocked and no call is refused. Call the check before the hunt: a hunt counts only the groups that were proven earlier in the same session. A later bad result does not remove a group. At most 64 groups are kept. |
| Level | `inconsistent`, or an overall `differs`, lowers the level to `unverified` (`level_cap`, `level_reason`: `mirrors_inconsistent` or `mirrors_diverge`). The `omg_files.level` stays what the start address earned alone. `partial`, `consistent`, `same` and `one_sided` never change the level. A finished check (`consistent`, `inconsistent`, `no_mirrors`) removes `mirrors` from `checks_not_run`. |

**What `consistent` shows.** Every listed mirror that was fetched served the same signing key and key file, the same signed list (compared as the sorted set of its valid onion addresses plus the count of its other entries, so order, comments, repeats and signature time do not count), a list that names itself and a fresh canary. **What it does not show.** That one operator runs them. A site that holds one key and lists addresses it also runs passes. A copy of all the files passes if its address is in the list. A list that names an address the site does not control is `inconsistent` (that address serves its own files) or `partial` (it did not answer). **What `differs` shows.** Two pages that should be one site show other wallets or emails: a clone signal. It is not proof: a site can show a new deposit address to each visitor, and a clone that copies the wallets of the original shows `same`. Contacts are emails only. Other handles are not read.

**Time.** Over Tor, 4 mirrors with 4 requests each may not finish in the 20 second window of the call, and the slow ones are `partial` (`not_reached`, `time_budget`). Run the check again. A tool call stays inside 90 seconds.

**Tests.** No live positive test exists: no lawful host with OMG files was found (`tests/live/O10_RESEARCH.md`). The live negative path and the lawful indexes are in `tests/live/o10_live.py`. Tests use a fake SOCKS proxy on loopback.

## Evidence records

`onion_fetch` with `evidence: true` adds a record of the fetch: URL, UTC time, status, a few headers, the SHA-256 of the raw body and of the shown text, the tool version and the image digests. The raw body is offered as a gzip resource only at redaction level `off`. The result names it with a `resource_link` block, and `resources/list` never holds it (a list must not change as a side effect of another request). What the record cannot show is in [limits](../limits.md#evidence).

| Option | Meaning |
|---|---|
| `evidence` | `true` adds the record and, with a key, a signature. The raw body resource comes only when the redaction level of the call is `off` (see below). |
| `second_fetch` | Needs `evidence`. Repeats the request on new circuits and compares the hashes. Costs one more request. |
| `if_changed_from` | `content_sha256` of an earlier call (64 lowercase hex). Same hash: status `not_modified` and no text. Otherwise the new text and a `change` object. Sends no cache headers. |

### Create the signing key

Optional. Without it records are unsigned and say so. The key is 32 random bytes as 64 lowercase hex characters, one trailing line feed allowed. Use a different key than the state key.

```bash
[ -e "$CFG/evidence.key" ] || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CFG/evidence.key" )
```

`$CFG` is [your config folder](../get-started.md#your-config-folder). The command never replaces a key.

The server reads `evidence.key` from the config folder, or the file in `ONION_EVIDENCE_KEY_FILE`. It refuses a link, a file that is not a plain file, and a file that every user can write. The container user (UID 65532) must be able to read it, as for [the state key](monitors.md#create-the-root-key).

| Case | Result |
|---|---|
| No default file, variable unset | Records are unsigned. |
| File present but bad, or named by the variable but missing | The server stops (exit 78) with `evidence_key_missing`, `evidence_key_not_regular_file`, `evidence_key_file_writable`, `evidence_key_bad` or `evidence_key_io`. It never runs unsigned by accident. |
| Key loaded | One line on stderr at start: `evidence records are signed (ed25519 public key <hex>)`. Write this key down. |

The public key is the only way to tell later that a record came from this install. Keep it in a place that an attacker of the record file cannot change.

### Check a record

The raw body is raw, unredacted and not sanitized. The server offers it as a resource only when the redaction level of the call is `off`, so it needs `allow_unredacted = true` in the `[output]` table of `policy.toml` and a call with `redact: "off"` (or `redaction = "off"` as the policy level). At every other level the record has no resource and says `resource_omitted: redaction_on`. With `output: sealed` it says `resource_omitted: sealed`, at any level. Every read of a body leaves an audit line with a keyed host hash and no URI, and costs no budget.

Save the `evidence` object (or the whole `onion_fetch` result) to a file. Save the body resource as `body.gz` with your client, if the call had level `off`. Then:

```bash
docker compose run --rm -T --no-deps -v "$PWD/body.gz:/body.gz:ro" mcp evidence-verify --key <public key hex> --body /body.gz - < record.json
```

The container sees no host file, so the record goes in on stdin and the body file is mounted. Without `--body` leave out the `-v` and `--body` parts. The live scenario `evidence` runs this call, with the body mounted, against a record from the canary.

| Exit | Meaning |
|---|---|
| 0 | Valid and signed (and, with `--key`, signed by that key). |
| 1 | A check failed: changed record, wrong key, bad signature, body hash mismatch, or a `comparison` that the record does not give. |
| 2 | Bad usage, or the input could not be read. |
| 3 | The record is valid but not signed. |

The signature covers the record only. The `resource`, `resource_omitted`, `headers_dropped` and `comparison` fields are not signed (`comparison` is recomputed from the record), and the output of `evidence-verify` says so. Without `--key` a pass only shows that the record fits the key it names. Anyone can sign a record with their own key. The body file is the page as the site sent it and is not sanitized: do not paste it into a model.

A charset or media type outside the fixed lists (for example `windows-1255` or `application/x+json`) is dropped from the evidence record and named in `headers_dropped`.
