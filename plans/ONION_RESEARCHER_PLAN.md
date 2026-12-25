# Onion Researcher MCP: build plan

A separate, Docker-only MCP server in Rust that searches, reads, verifies and monitors public `.onion` pages through Arti. It is an optional plugin, in its own repo, and shares no code or state with `web-researcher-mcp`.

Revision 3, 2026-12-07. This is the design. The ordered work list is `plans/IMPLEMENTATION.md`, and settled choices are in `plans/DECISIONS.md`.

## 1. Decisions already made

| Decision | Choice |
|---|---|
| Name | `onion-researcher-mcp`, display name "Onion Researcher", tool prefix `onion_`. "Tor" never appears in a project, crate, image or account name. |
| Shape | Sibling MCP server, own repo, installed as its own plugin |
| Language | Rust |
| Tor client | The `arti` binary in its own container. No Tor crates linked into our code. |
| Runtime | Docker is mandatory. No bare-metal mode. |
| Sibling project | `web-researcher-mcp` handles clearnet only and points onion URLs here (section 22) |
| Compliance stance | Build as if the tool sits inside a high-risk AI system. Ship controls and evidence. Claim no certification. |
| Hunts | Run only inside a declared engagement with named subjects (section 8) |
| Matching and reports | Done by deterministic server code, not by the model |
| Monitors | A headless `watch` container collects. No model in the collection loop (section 12). |
| `person_exposure` | Ships, with the gates in sections 8.2 and 11 |
| Unfiltered engines | Torch and the others ship as opt-in per engine |

## 2. Evidence base

Checked on 2026-12-07. Section 27 lists what was not checked.

### Tor, Arti, Docker

| Fact | Source |
|---|---|
| `arti` binary is 2.9.0, `arti-client` 0.49.0, MSRV Rust 1.92, both from the Tor Project repo | crates.io API |
| Arti default features: `dns-proxy`, `harden`, `compression`, `bridge-client`, `pt-client`, `onion-service-client`, `vanguards`, tokio, native-tls | `arti-2.9.0/Cargo.toml` |
| The crate ships its own `Cargo.lock` with 720 packages | crate tarball |
| SOCKS5 username and password set stream isolation | `src/proxy/socks.rs`, example config |
| `socks_listen` takes a specific address. `dns_listen` is off by default. HTTP CONNECT needs the non-default `http-connect` feature. | `arti-example-config.toml` |
| Arti refuses to run as root, blocks debugger attach with `harden`, and keeps hostnames out of logs at info level and above | same file, README |
| `allow_local_addrs = false` and `allow_onion_addrs = true` by default. No option to turn off exit traffic. | same file |
| `vanguards.mode`: `auto` means lite. `full` is available. | same file |
| Onion client: vanguards and restricted discovery implemented. Congestion control experimental. Conflux planned. | onionservices.torproject.org matrix, updated 2026-08-19 |
| Proof-of-work client: the matrix says implemented, the 2.9.0 crate keeps `hs-pow-full` under `experimental`, the FAQ says "being stabilized" | These conflict. Treat as experimental. |
| On Docker 27.3.1 (macOS dev machine), a container on an `internal: true` network has no default route, no direct egress, and gets `SERVFAIL` for external names | local test |
| Docker stopped forwarding DNS from internal-only containers in 26.0.0 (CVE-2024-29018) | Docker 26.0 release notes |
| `cap_drop: ALL` gives `CapEff = 0`, but `NoNewPrivs` stays 0 unless the compose file sets it | local test |
| Docker Desktop on the dev machine has only `runc`. Kernel 6.6. gVisor on Docker Desktop is an unofficial manual install. | `docker info`, gvisor.dev, dev.to walkthrough |

### Dark web sources

| Fact | Source |
|---|---|
| Ahmia publishes an abuse blocklist as MD5 hashes of onion domains, for others to filter with | ahmia.fi/blacklist |
| Ahmia's search form has a hidden token field. Its pages warn about fake clones. Its onion address is printed on ahmia.fi. | ahmia.fi raw HTML |
| Engines in current use: Ahmia (filtered, open source), Torch (unfiltered, partial v3, ad-heavy), Haystak, OnionLand, VormWeb, Tor66, Excavator. "Deep Search" is described as a known scam promoter. | SOCRadar, June 2026 |
| deepdarkCTI is an active, GPL-3.0 list of ransomware sites, forums, markets and channels | github.com/fastfire/deepdarkCTI |
| RansomLook and Ransomware.live track leak-site posts on the clearnet and offer APIs | their sites |
| Onion Mirror Guidelines: `/pgp.txt`, signed `/mirrors.txt`, `/canary.txt` renewed every 14 days | dark.fail/spec/omg.txt |
| In a 100-site sample, 20 onion services served both `mirrors.txt` and `pgp.txt` | Güldenring and Roth, arXiv:2408.07787 |
| `Onion-Location` is valid only from an HTTPS, non-onion page | community.torproject.org |
| The Tor Project lists its own onion addresses | onion.torproject.org |
| Tor Project trademark policy: "Tor" may not be used in a project name, software title, domain or account name without written permission. Word marks are "Tor", "The Tor Project" and "Tails". The onion logo is a mark. Truthful description such as "unofficial" is allowed. | torproject.org/about/trademark |
| No GitHub repo or crate is named `onion-researcher` or `onion-researcher-mcp` | GitHub search, crates.io |

### AI security and compliance

| Fact | Source |
|---|---|
| OWASP Top 10 for LLM Applications 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM08 Vector and Embedding Weaknesses, LLM09 Misinformation, LLM10 Unbounded Consumption | genai.owasp.org |
| OWASP Top 10 for Agentic Applications 2026: ASI01 Agent Goal Hijack, ASI02 Tool Misuse, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents | genai.owasp.org, 2025-12-09 |
| MCP's own guidance: a stdio server shares the client's trust domain. Every configured server shares one model context, so one server's content can steer another server's tools. Tool descriptions can be poisoned or changed after approval. Containment is the operator's job. | modelcontextprotocol.io, local server security |
| Six design patterns against prompt injection: action selector, plan then execute, map-reduce, dual LLM, code then execute, context minimization | Beurer-Kellner et al., arXiv:2506.08837 |
| EU AI Act, as amended by Regulation (EU) 2026/1744: prohibited practices, GPAI duties and Article 50 transparency already apply. Stand-alone high-risk (Annex III) duties apply from 2 December 2027. ISO/IEC 42001 gives no presumption of conformity. | Secondary source (Obligara, citing Gibson Dunn). Confirm on EUR-Lex. |
| `rmcp` 3.12.1 is the official Rust MCP SDK and documents elicitation | crates.io |
| A plugin can start an MCP server with `docker run -i --rm`, and can ship agents with a restricted tool list | Installed Claude Code plugins |

## 3. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Search broadly across public onion content | Login-gated forums, invite-only markets, Telegram, stealer-log shops |
| Read public onion pages as text, safely | Login, form posts, captcha solving, bot-wall bypass |
| Run security hunts and audits for a declared engagement | Hunts on people or organizations outside an engagement |
| Monitor for leaks and mentions over time | Downloading dumps, files, images or video |
| Verify and grade sources and content | Deciding truth. The tool gives evidence and grades. |
| Produce an audit trail and reports a human can check | Buying, messaging, or any write action on a site |
| Resist LLM attack vectors by design | Relying on the model to behave |
| Hide the user's IP and keep onion names off the local network | Blending in with Tor Browser users |

The first non-goal is a real coverage limit. Much criminal trade happens behind logins. Commercial threat-intelligence vendors reach it with human access. This tool sees only what a guest can see.

## 4. Threat model

### Infrastructure

| Adversary | What they try | Main controls |
|---|---|---|
| Hostile onion site | Exploit the parser, exhaust resources, phish with a clone | Rust, caps, no JS, address validation |
| Local network observer | See onion names or sites visited | No DNS in the fetcher. They still see Tor use. |
| Other host processes | Use the Tor proxy, read state | No published ports, internal network, non-root, read-only rootfs |
| Supply chain | Malicious crate, image or build step | Lockfiles, bans, digest pins, signatures |
| Misconfiguration | An edited compose file opens a leak | Startup self-check refuses to run |
| Compromised fetcher | Exfiltrate or pivot | No route except Arti, no capabilities, seccomp |

### LLM and agent

| Adversary | What they try | Main controls |
|---|---|---|
| Page author | Indirect prompt injection through page text, titles, search snippets | Section 9 |
| Page author | Steer the agent to misuse other tools in the same session | Quarantined agent, structured outputs |
| Hijacked agent | Leak conversation data or secrets through URLs and search queries | Outbound scanner, allowlist, approvals |
| Page author | Poison long-lived state so later runs are steered | State holds hashes and typed fields only |
| Page author | Plant false claims so the model reports them as fact | Grading, corroboration rules, deterministic reports |
| Anyone | Run the agent into unbounded work | Budgets, breakers, deadlines |

### Misuse

| Adversary | What they try | Main controls |
|---|---|---|
| The operator or a hijacked agent | Stalk, dox or profile a person | Engagement scope, person-mode gates, redaction, audit |
| The operator | Collect leaked credentials for use | Redaction on by default, no dump downloads |

Out of scope, and the docs must say so: a global traffic observer, a kernel or Docker escape, a compromised host, and compromise of Arti itself. For the highest-risk work, use a dedicated machine or a Whonix or Qubes setup.

## 5. Architecture

```text
host: MCP client. Recommended: the shipped quarantined agent (section 9.2)
  |  stdio: docker compose -p onion-researcher run --rm -T mcp
  v
[mcp]   Rust: policy, search, fetch, hunt, verify, redact, audit
  |     network tor-int (internal: true, static IPs, IPv4 only)
  v
[arti]  SOCKS5 bound to its tor-int address only, no published ports
  |     network tor-ext (outbound to Tor relays)
  v
Tor network

[watch] same binary, scheduler mode, opt-in. On tor-int. No MCP, no model.
        The only writer of the state volume.
```

| Component | Holds | Does not hold |
|---|---|---|
| `mcp` | Read-only mounts: policy, engagement, monitors, catalogs, trust keys, state. RAM cache. | Any route out, any secret, any writable disk |
| `watch` (opt-in) | Read-write mount of the state volume, the state key | Any MCP surface, any model contact |
| `arti` | Guard state and directory cache in a named volume | Any knowledge of the client or host |
| State volume (opt-in) | Encrypted monitor state, local index, audit log | Page text in monitor state |
| Host | Config files, the state key, an optional outbox folder | A proxy port |

Key rules:

1. `mcp` reaches `arti` by a literal IP. The binary contains no resolver.
2. Nothing in any container sees the Docker socket.
3. The proxy address is fixed in the compose file.
4. By default nothing is written to disk. Monitors, the local index and the audit file need the opt-in encrypted volume.
5. The server has no tool that changes policy, engagements, monitors or catalogs. A human edits those files.

## 6. Arti container

Build: `cargo install arti --version 2.9.0 --locked` with a pinned crate checksum and toolchain, copied into a distroless or scratch image.

| Setting | Value | Why |
|---|---|---|
| Features | `--no-default-features` plus `tokio`, `rustls`, `harden`, `compression`, `onion-service-client`, `vanguards`, `static-sqlite` | Drops the DNS proxy, bridges, pluggable transports and HTTP CONNECT |
| `proxy.socks_listen` | `"<tor-int static IP>:9150"` | Not reachable from the egress side |
| `proxy.dns_listen` | `0` | Stated explicitly |
| `vanguards.mode` | `"full"` | Stronger guard-discovery defense for a client that visits hostile services. Measure the cost in the spike. |
| `allow_local_addrs`, `log_sensitive_information`, `permit_debugging`, `allow_running_as_root` | `false` | Defaults, stated explicitly |
| `system.memory.max` | Explicit, below the container limit | Arti reclaims before the OOM killer fires |
| Storage | Named volume | Guards must persist |
| PoW | Off in v1 | Experimental in 2.9.0. Sites that demand it get status `queue_or_pow_page`. |

Arti has no "onion only" switch. The fetcher enforces it. The one narrow exception is clearnet attestation (section 13.6).

## 7. Fetcher

### 7.1 Dependencies

| Need | Crate | Note |
|---|---|---|
| MCP | `rmcp` | stdio only |
| HTTP | `hyper`, `hyper-util` | HTTP/1.1, custom connector. No `reqwest`. |
| TLS | `rustls`, `tokio-rustls` | Certificate checks stay on |
| SOCKS5 | Hand-written, about 60 lines | Always sends the hostname. Pinned by a test. |
| HTML | `html5ever`, `ammonia` | Body capped before parsing |
| Address checksum | `sha3`, `data-encoding` | Offline v3 check |
| PGP verify | `pgp` (rPGP) | Verify only |
| Local index | Embedded full-text index, candidate `tantivy` | Keyword only, no embeddings |

Banned by `cargo-deny`: `reqwest`, `hickory-*`, `trust-dns-*`, `native-tls`, `openssl`, any `arti-*` or `tor-*` crate.

### 7.2 Request rules

| Rule | Value |
|---|---|
| Host | v3 onion only: 56 base32 chars, valid checksum and version. Reject v2, IP literals, userinfo, IDN, percent-encoded hosts. |
| Scheme and port | `http` on 80, `https` on 443. Other ports only if the allowlist names them. |
| Method | `GET` and `HEAD` only |
| Redirects | Max 3. Same host or another allowed onion: follow. Anything else: stop and report. Never to clearnet. |
| URL | Max 512 bytes. Must pass the outbound scanner (section 9.3). |
| State | No cookies, no cache validators, no `Referer`. An `ETag` works as a tracking cookie. |
| Content types | HTML, plain text, JSON, XML and feeds. Others: report type and size only. |
| Size | 2 MB compressed, 5 MB decompressed, gzip only, ratio cap |
| Time | One total deadline per request (60 s) and per tool call (90 s) |
| Headers | Max 64, 16 KB total |

### 7.3 Circuit isolation

The SOCKS username carries `session nonce + target`. Each site and each search engine gets its own circuits. Each session gets fresh ones. `new_circuit: true` rotates the nonce for one host.

### 7.4 Text extraction

1. Decode with the declared charset, fall back to UTF-8 lossy.
2. Drop `script`, `style`, `noscript`, `template`, `svg`, comments, and elements with `hidden` or `aria-hidden`.
3. Apply the output sanitizer (section 9.4).
4. Emit plain text with headings and lists. Links go to a separate structured list.
5. Page with `offset` and `nextOffset`, and support `query` for passage matches, like `scrape_page`.

### 7.5 Fingerprint

Request headers are a small fixed set pinned per release. The docs say the goal is hiding the IP, and that a site can tell this is not Tor Browser.

## 8. Access policy and engagements

All files live on the host and are mounted read-only.

### 8.1 Access modes (`policy.toml`)

| Mode | Fetch allowed for | Search | Default |
|---|---|---|---|
| `strict` | Allowlisted hosts only | Off | Yes |
| `discover` | Allowlisted hosts, plus hosts a human approves one by one | On | No |
| `open` | Any valid v3 onion not on the denylist | On | No. Needs an explicit flag and warns at startup. |

In every mode:

- **Denylist.** No image holds it (owner decision, 2026-12-22). The operator downloads a snapshot of Ahmia's abuse hash list into `denylist/` in the config folder with `scripts/setup.sh`, over the clearnet, from the host. A release attaches the script, signed. The server reads it at start. By default (`tag`) a listed host is read and its results are tagged. With `denylist = "block"` a hit is refused with no network call and search results on the list are dropped. With no usable list, `discover` and `open` refuse unlisted hosts, and `block` refuses every tool call.
- **Budgets.** Per session: max requests, new hosts, bytes and search queries. Per host: 2 concurrent, minimum gap.
- **Approval.** Through MCP elicitation when the client supports it, so the question goes to the human and not to the model. The prompt shows the raw host and its validation results, never model-written text. Without elicitation, the tool returns `approval_required` with the line to add to `policy.toml`.

### 8.2 Engagements (`engagement.toml`)

Hunts, monitors and person searches run only inside an active engagement.

| Field | Content |
|---|---|
| `id`, `owner`, `approver` | Who runs it and who signed off |
| `purpose` | One of: own-organization threat intelligence, breach response, authorized security test, academic research, journalism, legal mandate |
| `basis` | Free text: the legal basis and any reference number |
| `starts`, `expires` | Enforced. An expired engagement refuses to run. |
| `subjects` | Organizations, domains, brands, products, suppliers, own onion addresses, indicators, honeytokens, and named persons. Each person needs a stated basis: self, staff with notice, consent, or legal mandate. |
| `modes` | Which hunt modes are allowed |
| `redaction`, `tlp`, `retention_days` | Data handling for this engagement |
| `allow_remote_sensitive_terms` | Default false (section 10.5) |
| `[agent_scope]` (optional) | The limits of subjects that the calling agent declares in a session: `enabled`, `kinds`, `modes`, `max_depth`, `max_subjects`, `max_per_24h`. Defaults are permissive. See below. |

The file is an accountability record. It is not proof that the work is authorized. The audit trail ties every hunt to an engagement ID and its file hash.

**Changed by P8 (agent-declared scope, owner decision of 2026-12-16, settled 2026-12-17).** `subjects` above are the operator's baseline. An agent may add a subject for one session with `declare` on `onion_hunt`. It runs at once, lives in `mcp` memory only (a restart clears it, and `watch` never sees it), and is tagged `agent_declared` in the result, `onion_status`, the audit trail, the report and STIX. `[agent_scope]` bounds it. `own_onion` and `honeytoken` are never declarable. A person may be declared unless `kinds` drops it. Design: `plans/AGENT_DECLARED_SCOPE.md`. Controls ENG-06 and ENG-07.

### 8.3 Fixed limits

These cannot be turned on by any setting:

- No search for a person's home address, family, location or daily routine.
- No scoring of a person's likelihood to commit a crime, and no social scoring.
- No images, so no face or biometric processing.
- No retrieval of full credential sets. Counts and masked samples only.

### 8.4 Known gap

An agent with shell access on the host can edit these files. The server cannot stop that. Mitigations: a deny rule for the config path in the client settings, the quarantined agent (which has no shell), and `onion_status` printing each file's hash.

**Changed by P8.** No tool edits these files. A declare changes memory only, and its limits are in the file the operator wrote. A hijacked agent can still declare, inside `[agent_scope]`. The bounds are the caps, the term rules, the fixed limits, the budget and the tags. The operator turns it off with `enabled = false`.

## 9. LLM attack guards

Principle: assume the model will be hijacked. Every control below sits in server code or in client configuration, not in instructions to the model.

### 9.1 Vector map

| Vector | OWASP | Guard | Proved by |
|---|---|---|---|
| Injection in page text, titles, snippets | LLM01, ASI01 | Nonce-delimited untrusted blocks, sanitizer, injection scanner, short excerpts, no auto-follow | Injection corpus |
| Cross-tool hijack: page text steers other tools in the session | ASI01, ASI02 | Quarantined agent with only `onion_*` tools. Schema-checked findings are all that leave it. | Agent scenario tests |
| Exfiltration through outbound URLs and queries | LLM02, ASI02 | Outbound scanner, allowlist, host approvals, length caps, subject-ID inputs. A declared value is scanned too, and a hunt never sends it to a site. | Unit tests with seeded secrets |
| Output rendering attacks | LLM05 | Sanitizer strips link and image markup, HTML, escape codes, invisible characters | Unit tests |
| Tool poisoning and rug pull | ASI04, LLM03 | Static compiled tool definitions, manifest hash in `onion_status` and release notes, no dynamic tools | Hash test in CI |
| Memory and context poisoning | ASI06, LLM04, LLM08 | No model memory. State stores hashes and typed fields. No embeddings. Index hits are returned as untrusted content. | State schema test |
| Excessive agency | LLM06, ASI03 | Read-only `GET`. No credentials anywhere. No config-changing tools. The one session change is a declared subject in memory (`[agent_scope]` caps, tags). | Tool annotation test, declare tests |
| Planted false claims | LLM09, ASI09 | Grades, independence rules, "unverified" labels, reports built from the audit trail | Fixture tests |
| Approval manipulation | ASI09 | Host approval prompts built by the server from raw facts. `person_exposure` has no prompt, so none to manipulate: every run is tagged `person_run`. | Elicitation test |
| Unbounded work, cascades | LLM10, ASI08 | Budgets, breakers, deadlines, crawl and batch caps, coverage reports | Hostile-server tests |
| System prompt leakage | LLM07 | The server holds no secrets and no hidden prompt | Review |
| Unexpected code execution | ASI05 | No eval, shell, templates or plugins. Scratch image. | Image scan |
| Inter-agent messages | ASI07 | One stdio client. Subagent output is schema-checked. | Schema test |
| Scope widening by a hijacked agent | ASI01, ASI03 | `declare` limits in `[agent_scope]`, term rules, fixed limits, the budget, the denylist, and tags in the trail, report and STIX. A declare never dials a declared address and never reaches `watch`. | Declare and report tests |
| Rogue or hijacked agent | ASI10 | Budgets, host approvals, audit trail, one-command kill switch | Drill |

### 9.2 Quarantined agent

The plugin ships an agent definition, `onion-analyst`, whose tool list is only the `onion_*` tools. It has no shell, no file tools, no web tools and no memory tools. The main agent delegates onion work to it and gets back structured findings.

This is the dual-LLM and context-minimization pattern. Raw onion text stays inside the quarantined context. If that context is hijacked, the only tools in reach are the ones this server already constrains.

The server cannot force a client to use it. `onion_status` and the docs say so. For clients without agent definitions, the fallback is `sealed` output mode.

### 9.3 Outbound scanner

Runs on every URL and every search query before any network call.

| Check | Action |
|---|---|
| Known secret formats: cloud keys, tokens, JWTs, private key headers | Refuse, status `refused_outbound_secret` |
| Long base64 or hex runs, high-entropy segments | Refuse |
| Query string on a non-allowlisted host | Drop the query string, or refuse in `strict` |
| Search query over 120 characters | Refuse |
| Person names, honeytokens, internal names from the engagement | Refuse unless `allow_remote_sensitive_terms` |

In hunt tools the model does not type a term in a field of its own. It passes a mode and a subject ID. The server reads the terms from the engagement file. This is the action-selector pattern.

**Changed by P8.** The one exception is `declare` on `onion_hunt`: a closed object (`kind`, `values`, `why`, optional `finding_id` and `note`) whose values pass the term rules of the file and this scanner (`declared_secret`). A hunt matches a declared value on pages. A hunt never sends it to a site or an engine, and no log line holds it. The agent can still type the same text into another tool, such as an `onion_search` query. Only a declared person's name is a protected term there, like a listed one (section 10.5): other declared values are not held.

### 9.4 Output sanitizer

Applied to every string that came from the network, including titles, snippets, headers and error details.

- Remove control characters, bidi overrides, zero-width characters and Unicode tag characters.
- Remove Markdown link and image syntax, HTML and terminal escape codes.
- Defang clearnet URLs. Return onion links only as structured records.
- Replace long encoded blobs with a placeholder and a hash.
- Flag mixed-script lookalike text.
- Network text never appears in tool names, descriptions, error codes, resource URIs or prompts.

### 9.5 Injection scanner

A rule-based scanner marks spans that look like instructions to a model: role markers, "ignore previous", tool names, requests to fetch or send, text hidden by markup. Marked spans are listed in `injection_signals`. In hunt output and `sealed` mode they are withheld and replaced by a hash.

It is a heuristic. It can be bypassed, more so in other languages. Its detection rate on the test corpus is published per release. No other control depends on it.

### 9.6 Output modes

| Mode | Returns | Use |
|---|---|---|
| `structured` (default for hunts and search) | Typed fields plus excerpts of at most 280 characters | Normal work |
| `text` (default for `onion_fetch`) | Full sanitized text inside untrusted markers | Reading a source |
| `sealed` | Typed fields only. No free text from the network. | Clients with no quarantined agent, or high-risk sessions |

### 9.7 Measuring it

- **Corpus tests.** Published injection sets plus an onion-specific set. Gate: framing never breaks, sanitizer never leaks markup.
- **Agent scenarios.** A real model runs hunts against planted pages. We record how often it tries an out-of-scope call. The server must refuse every one. The attempt rate is tracked per release.
- **Red team before 1.0.** Outside testers, with the vector map as scope.

## 10. Search

### 10.1 Federated search

`onion_search` fans a query out to several engines in parallel and merges the results.

| Engine | Filtering | Default |
|---|---|---|
| Ahmia | Abuse blocklist | On |
| Haystak, OnionLand, Tor66, VormWeb | Partial or none | Off, opt-in per engine |
| Torch, Excavator | None | Off, opt-in per engine, with a warning |
| Deep Search | Reported scam promoter | Not included |

Unfiltered engines return harmful listings next to useful ones. They are opt-in for that reason. Every result still passes the denylist and the sanitizer.

| Step | Detail |
|---|---|
| Fan-out | One circuit and one deadline per engine. A slow or dead engine does not block the rest. |
| Health | Per-engine breaker. `onion_status` shows which engines answered. |
| Parse | One compiled adapter per engine. A layout change is reported as `parser_degraded`, never as "no results". |
| Clean | Drop ads and sponsored links. Validate every address. Drop denylisted hosts. |
| Merge | Reciprocal rank fusion. Dedupe by host and normalized path. Collapse mirrors. |
| Return | Title, URL, snippet up to 200 characters, engines that returned it, address validity, allowlist status, catalog tags, source grade if known |

Engine addresses come from a pinned catalog in each release, with a note of where each address was confirmed.

### 10.2 Query features

Phrases, required and excluded terms, language, catalog category, and `site:`. Where an engine lacks an operator, the server applies it to the merged results.

### 10.3 Catalogs

A catalog is a list of onion sites with tags, imported by the user as a file. Each import records source, date and SHA-256.

| Catalog | Use |
|---|---|
| Tor Project onion list | Canary and trusted examples |
| Ahmia's list of known onions | Broad discovery |
| deepdarkCTI lists | Ransomware leak sites, forums, markets |
| The user's own lists | Engagement-specific sources |

Third-party lists are not bundled. Their licenses differ, and the image should stay neutral. Catalog entries feed hunts and monitors directly, so many hunts need no search engine at all.

### 10.4 Local index

Pages fetched by hunts, monitors and crawls go into an embedded keyword index. It lives in RAM by default, or in the encrypted state volume when enabled. `onion_search` checks it first. It supports date filters and `site:` for content the tool has already seen.

### 10.5 Query privacy ladder

A search engine sees every query. A hunt for a person or a secret would tell the engine operator what you are looking for. The server takes the first step that can answer:

1. Match locally on pages fetched from catalog sources.
2. Search the local index.
3. Query remote engines with generic terms, then match locally on the result pages.
4. Send the sensitive term to a remote engine. Needs `allow_remote_sensitive_terms` in the engagement.

Person names, honeytokens and internal names stop at step 3 by default.

### 10.6 Clearnet intelligence

Leak-site trackers and breach databases on the clearnet are reached with `web-researcher-mcp` or the user's own tools. Hunt results include a handoff list of plain claims to check there, with no onion URLs in it.

## 11. Hunt and audit modes

`onion_hunt` takes a mode and a subject ID from the engagement, or from a subject that the agent declared in this session (section 8.2). Matching is deterministic code: exact, normalized, word-boundary and bounded fuzzy. Each page is processed alone, so one hostile page cannot affect how another is read.

| Mode | Looks for | Main sources | Extra gate |
|---|---|---|---|
| `brand_exposure` | Organization, brand and product mentions | Search, catalogs, index | |
| `credential_exposure` | Mentions of the subject's email domains in public leak posts and samples | Leak forums, paste sites | Passwords never returned |
| `leak_site_watch` | The subject on ransomware and extortion leak sites | Catalog of leak sites | |
| `supplier_watch` | The same, for listed suppliers | Catalog of leak sites | |
| `person_exposure` | A listed person's name with the subject organization | Local match first | Person listed with a basis, or declared by the agent. No prompt: every run is tagged `person_run`. A match needs an organization term of the file nearby. |
| `secret_leak` | Honeytokens, internal hostnames, project code names | Local match only | Terms never sent remotely |
| `clone_hunt` | Lookalike addresses and copies of the subject's own onion or brand | Search, catalogs | |
| `vuln_chatter` | CVE IDs, product names with exploit or sale terms | Forums, markets, search | |
| `access_broker_watch` | Access-for-sale posts that fit the subject's sector, country, size or domain | Forums, markets | |
| `actor_profile` | One actor handle across sites: aliases, keys, wallets, contacts | Search, index | Handles only, not real identities |
| `ioc_pivot` | Where else a wallet, email, PGP fingerprint or onion address appears | Index, search | |
| `payment_fraud` | Card BIN prefixes owned by the subject | Markets, forums | Prefix only, never full numbers |
| `own_onion_audit` | Leaks in the subject's own onion service | The subject's onion | Address listed as own |
| `source_health` | Seizure banners, stale canaries, changed mirrors or keys on sources in use | Catalog sources | |

### 11.1 `own_onion_audit` checks

Passive, `GET` only, at most 20 fixed well-known paths:

- Clearnet resources referenced by the page, which leak visitor traffic
- Server banners, headers and error pages that reveal software, hostnames or IPs
- Exposed status pages and directory listings
- Analytics IDs and other identifiers shared with clearnet sites
- OMG files, `Onion-Location` reciprocity, and the HTTPS certificate

No exploitation, no brute force.

### 11.2 Finding record

| Field | Content |
|---|---|
| `id`, `mode`, `engagement_id`, `subject_id` | The term itself is not repeated |
| `source` | Host hash, source grade, catalog tags |
| `match` | Type, matcher used, confidence with reasons |
| `excerpt` | Redacted, at most 280 characters |
| `first_seen`, `content_hash` | For later comparison |
| `checks` | What was verified and what was not |
| `claim_assessment` | See section 13.3 |
| `tlp`, `suggested_severity`, `next_check` | Handling and follow-up |

### 11.3 Coverage report

Every hunt and monitor run returns: sources tried, sources that answered, sources that failed and why, engines used, and parser warnings. "Nothing found" and "could not look" are never the same output.

## 12. Monitors

Collection runs without a model. A third container, `watch`, runs the same binary in scheduler mode and writes findings to an encrypted store. The MCP server only reads them, and the model does triage.

```text
[watch]  scheduler, no MCP, no model      -> writes encrypted state
   |  tor-int -> [arti]
[mcp]    reads findings (read-only mount) -> client and model triage
host     optional outbox folder for a SIEM or notifier
```

Why not the alternatives: client-held cursors make a model carry an ever-growing opaque blob, and agent-triggered runs stop when no session is open and put a model next to fresh hostile content on every run.

| Aspect | Design |
|---|---|
| Definition | `monitors.toml` on the host: engagement, mode, subject, sources, interval. Written by a human. |
| One code path | A run takes a definition and the previous state, and returns new state, findings and a coverage report. `watch --once <id>` ships first. The scheduler is added on top of it. |
| One writer | Only `watch` mounts the state volume read-write. `mcp` mounts it read-only. |
| Reading | `onion_monitor_findings(since)` returns findings with a sequence number above `since`. The cursor is one integer. |
| Store | Append-only, hash-chained event log with per-record authenticated encryption, plus a compact seen-set of keyed hashes. No page text. |
| Keys | A root key from a Docker secret. One derived key per engagement. Purging an engagement destroys its key. |
| Diff | Source level: an unchanged content hash skips the source. Item level: new, changed and removed items are all events. |
| Schedule | Jittered intervals, a minimum gap per source, a daily budget, and no burst catch-up after downtime. Fixed polling times are a fingerprint. |
| Scope | Off by default. Needs an active engagement and expires with it. Fetches only the hosts in a monitor's source list. Never adds hosts. |
| Alerts | The container has no route except Tor. It writes redacted JSON or STIX to a host outbox folder, or the client pulls through MCP. |
| Silent-failure guard | `onion_status` shows last run, next run and failures per monitor, and warns when a run is overdue |
| Noise control | Dedupe by content hash. Suppress up-down flapping. Group mirror hits. |
| Source drift | A layout change raises `parser_degraded` for that source |
| Retention and purge | TTL from the engagement. One command purges an engagement. |

Costs: unattended Tor traffic, data at rest, and a daemon to supervise.

On a laptop the watcher runs only while the machine is awake. For continuous monitoring, run the same compose file on an always-on Linux host and point the MCP client at it with `ssh <host> docker compose run ...` as its command. That keeps the stdio-only rule. This path is untested.

## 13. Verification and auditing of sources and content

### 13.1 Address and site checks (`onion_verify`)

| Check | Network | What it tells you |
|---|---|---|
| Syntax, version, checksum | No | A real v3 address, not a typo |
| Denylist, allowlist, catalogs | No | Policy status and who lists it |
| Lookalike | No | Shares a long prefix or suffix with a pinned address but differs |
| OMG files | Yes | Signed mirrors and a canary under 14 days old |
| Key continuity | Yes | Signing key matches the pinned fingerprint. First sight is `unpinned`. |
| Mirror consistency | Yes | Every signed mirror serves the same key and mirror list |
| Mirror divergence | Yes | Wallets and contacts differ between mirrors: a strong clone signal |
| HTTPS certificate | Yes | Issuer, subject and names for `https://` onions |
| Clearnet attestation | Yes | An organization's HTTPS site names this onion (section 13.6) |

Summary levels: `invalid`, `unverified`, `self_consistent`, `pinned_match`, `attested`.

### 13.2 Source grading

Each source gets a two-part grade in the style of the Admiralty system used in intelligence work: reliability A to F for the source, credibility 1 to 6 for the item.

| Input to reliability | Input to credibility |
|---|---|
| Address verification level | Confirmed by independent sources |
| Catalogs that list it | Internally consistent |
| Age and uptime, from catalogs and local history | Checkable details confirmed |
| Key continuity, OMG compliance | Not recycled from older material |
| Past claims that held up | Honeytoken hit |

The server proposes a grade with its reasons. An analyst can override it in policy. An unknown source starts at F6, "cannot be judged". The tool never assigns A or 1 on its own.

### 13.3 Claim assessment

For leak, breach and sale claims, without downloading any dump:

| Check | Method |
|---|---|
| Sample structure | Do the sample records shown on the page match the claimed data type |
| Subject match | Do domains and names in the sample match the claimed victim |
| Date plausibility | Claimed date against first-seen date and dates on the page |
| Recycled content | Compare sample record hashes with a hash set of known old breaches, supplied by the user |
| Honeytoken | A listed honeytoken in the sample |
| Actor record | Grades of this actor's earlier claims |
| Clearnet cross-check | Handoff to `web-researcher-mcp` |

Result: `unsubstantiated`, `plausible`, `corroborated`, or `confirmed_by_honeytoken`, each with its evidence.

### 13.4 Independence

Two sources count as one when they are signed mirrors, near-duplicate text, or share an operator key, wallet or contact. Corroboration needs sources that are independent by this rule. This stops one post, copied across forums, from looking like many confirmations.

### 13.5 Content integrity and evidence

- SHA-256 of the raw body and of the extracted text, on every fetch.
- Optional second fetch on a separate circuit, with a comparison.
- Evidence record: URL, UTC time, status, selected headers, hashes, tool version, image digests. The raw body is offered as a compressed resource.
- Optional Ed25519 signature with a local key. It shows the record came from this install.
- Change detection: `if_changed_from` returns `not_modified` or the new text with a diff summary.
- With monitors on: first seen, last seen and change history per source.

### 13.6 Clearnet attestation (off by default)

The only exit-traffic path. With `clearnet_attestation = true`, the server fetches one `https://` URL through a Tor exit with full certificate checks, and returns only the `Onion-Location` value. No body. Plain `http://` is refused, and so are private and internal names.

### 13.7 Reports (`onion_report`)

Built by server code from the audit trail, not written by the model, so page content cannot alter it.

| Section | Content |
|---|---|
| Scope | Engagement, purpose, subjects by ID, period |
| Sources | Each source with grade, verification level and catalogs |
| Findings | Records from section 11.2 with claim assessments |
| Checks | What was run, and what was not run and why |
| Coverage | Sources and engines tried, failures, parser warnings |
| Policy events | Approvals, refusals, redactions, injection signals |
| Integrity | Audit chain head, config hashes, image digests |

Formats: Markdown, JSON, and a STIX 2.1 bundle with TLP 2.0 markings.

## 14. Audit trail

| Aspect | Design |
|---|---|
| Form | JSON lines, each carrying the hash of the line before it |
| Events | Tool calls, policy decisions, approvals, refusals, redaction counts, injection signals, budget use, breaker changes |
| Per event | Time, session, engagement ID, tool, mode, host hash, status, bytes, content hash |
| Left out | Page content, URLs, paths, plain watch terms. Terms appear as keyed hashes. |
| Config binding | At start: hashes of policy, engagement, monitors and catalogs, both image digests, and the tool manifest hash |
| Sink | Standard error by default, for the host's log collector. Optional append-only file in the state volume. |
| Checks | `onion_status` and the end of each session print the chain head. A bundled verifier checks a log file. Optional signed checkpoints. |
| Retention | Set by the operator. The docs give a default and the reasoning. |

## 15. Data protection and redaction

Dark web content holds other people's personal data. The default is to return the least that still answers the question.

| Class | `strict` | `standard` (default) | `off` |
|---|---|---|---|
| Passwords, hashes, tokens, private keys | Removed | Masked | Needs a policy flag and is logged |
| Payment card numbers | Removed | First 6 and last 4 | Same |
| Government IDs, phone numbers, street addresses | Removed | Masked | Same |
| Emails of people outside the engagement | Removed | Local part masked | Same |
| Health, religion and other special categories near a name | Withheld | Flagged and withheld | Same |

- Redaction is pattern-based and will miss some items. Its miss rate on a test set is published per release.
- Everything returned goes to the model provider. The operator guide recommends a zero-retention, no-training endpoint in a chosen region.
- State is scoped to an engagement, has a TTL, is encrypted, and can be purged with one command.
- The docs include a data protection impact assessment template and a record-of-processing template.
- No media is ever fetched. Combined with the denylist, this keeps abuse imagery out. If text points to such material, the tool stops that source and the guide tells the operator to follow local law and their counsel.

## 16. Compliance mapping

The server contains no model. It is a component of the operator's AI system, and compliance is assessed on that system and on the operator's organization. What this project can do is ship the controls, the evidence and the documents, built to the strictest reading.

| Framework | What it asks | Control here | Evidence |
|---|---|---|---|
| EU AI Act, prohibited practices | No social scoring, no crime prediction from profiling, no face scraping | Section 8.3 fixed limits | Tests that these inputs are refused |
| EU AI Act, AI literacy | Staff understand the system | Operator guide, limits page | Docs |
| EU AI Act, high-risk duties: records, human oversight, robustness and cybersecurity | Logs, a human who can step in, resistance to attack | Audit trail, approvals, kill switch, sections 9 and 18 | Logs, test reports |
| EU AI Act, transparency | People know when output is machine-made | Every output is labeled as machine-collected, with source grades | Output schema |
| EU AI Act, deployer duties | Use within purpose, monitor, assess impact on rights | Engagement file, coverage reports, impact assessment inputs | Engagement record |
| NIST AI RMF and its generative AI profile | Govern, map, measure, manage | Engagements, threat model, published metrics, incident steps | Metrics per release |
| ISO/IEC 42001 | An AI management system | System description, risk register, control matrix | Docs folder |
| OWASP LLM Top 10 2025, Agentic Top 10 2026 | Address each listed risk | Section 9.1 | Tests named in that table |
| MITRE ATLAS | Know the attack techniques | Threat model mapped to techniques | Mapping file |
| MCP security guidance | Contain local servers, pin versions, distrust tool definitions | Docker isolation, digests, static manifest | Compose file, hash test |
| GDPR and similar laws | Lawful basis, purpose limits, minimization, storage limits, security, records | Engagement basis, subject scope, redaction, TTL, encryption, audit | Templates, logs |
| Container and build baselines: CIS Docker Benchmark, NIST SP 800-190, SLSA | Hardened runtime, traceable builds | Sections 18 and 19 | Benchmark run, provenance |
| Intelligence handling: TLP 2.0, STIX 2.1, Admiralty grading | Share and grade in standard forms | Report formats, grades | Reports |

Deliverable: a control matrix in the repo that maps each control to its code, its test and its evidence. A CI test fails when a control has no test.

Deployers must decide for themselves whether their use is high-risk. Law enforcement and employment uses are likely to be.

## 17. Tools

| Tool | Purpose | Annotations |
|---|---|---|
| `onion_search` | Federated search plus the local index | read-only, open world |
| `onion_fetch` | Read one URL, or up to 5. Options: `max_length`, `offset`, `query`, `new_circuit`, `extract`, `evidence`, `if_changed_from`, `output`. | read-only, open world |
| `onion_verify` | Section 13.1 | read-only |
| `onion_hunt` | Section 11. Optional `declare` adds a session subject in memory (section 8.2). | read-only, open world |
| `onion_monitor_findings` | Section 12. Reads findings the watcher stored. | read-only, idempotent |
| `onion_report` | Section 13.7 | read-only, idempotent |
| `onion_status` | Tor health, self-check, engine health, file hashes, manifest hash, chain head, budgets | read-only, idempotent |
| `onion_crawl` (later) | Bounded same-host crawl into the index | read-only, open world |

The plugin also ships one static prompt per hunt mode and the `onion-analyst` agent.

**Changed by P8.** The tool list stays seven fixed tools. A declare is an optional argument of `onion_hunt`, not a new tool: a new tool does not fit the `tools/list` byte budget (`the_tool_list_fits_its_byte_budget`), and declaring then hunting is one call. The annotations do not change. A declare changes server memory for the session and no file, so `onion_hunt` stays read-only (owner answer Q3 of 2026-12-17).

`extract` returns validated onion addresses, crypto addresses, emails, PGP fingerprints, CVE IDs, hashes, handles, defanged clearnet URLs, language and dates.

Status values, exactly one per request: `fetched`, `not_modified`, `bot_wall`, `login_wall`, `queue_or_pow_page`, `service_unreachable`, `descriptor_not_found`, `timeout`, `http_error`, `refused_policy`, `refused_denylist`, `refused_outbound_secret`, `refused_scope`, `approval_required`, `unsupported_content`, `too_large`, `parser_degraded`, `tor_bootstrapping`, `tor_unavailable`.

## 18. Hardening layers

| Layer | Control | Check |
|---|---|---|
| Network | `tor-int` internal, IPv4 only, static IPs, two members | From `mcp`: egress and DNS fail, only Arti answers |
| Network | No `ports:` anywhere | CI greps the rendered config |
| Container | Non-root, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs` with `noexec,nosuid,nodev` | Startup self-check |
| Container | Custom seccomp allowlist per image, default AppArmor on Linux | E2E suite passes under the profile |
| Container | Memory, PID, CPU and file limits | Bomb fixtures |
| Container | No shell or package manager in either image | Image scan |
| Runtime option | `runsc` compose profile on Linux. Rootless Docker or Podman preferred. | E2E under both |
| Process | `#![forbid(unsafe_code)]`, overflow checks in release, `panic = "abort"` | CI |
| Process | No core dumps. Landlock and in-process seccomp where the kernel has them. | Reported in `onion_status` |
| State | Opt-in volume, encrypted, key from a Docker secret, engagement-scoped | Tamper and wrong-key tests |
| Logs | No URL, path or term in any log | Log test |
| Staleness | Warn after 90 days, refuse after 180 unless overridden | Fake-clock test |

### Startup self-check (fail closed)

`mcp` serves no tools unless:

1. UID is not 0. `CapEff` is 0. `NoNewPrivs` is 1. Seccomp is in filter mode.
2. Root filesystem is read-only.
3. The routing table has no default route. The server makes no connect attempt, because Arti is the only address it may dial. The connect test is in the container leak tests.
4. The Arti port answers a SOCKS5 greeting.
5. A pinned Tor Project onion answers, and its `Date` header is within 5 minutes of the local clock.
6. Policy parses. Any engagement in use is inside its dates.

Item 5 runs in the background. Until it passes, tools return `tor_bootstrapping`. The self-check catches mistakes. A compromised process could lie about it.

### Later option: split fetcher

Split `mcp` in two. `net` owns SOCKS, HTTP framing and URL policy. `mcp` gets `network_mode: none` and does parsing, matching and MCP. A parser bug then has no network at all.

## 19. Supply chain

| Control | Detail |
|---|---|
| Lockfiles and toolchain | `--locked` everywhere, pinned compiler, Arti's own lockfile used as shipped |
| Dependency policy | `cargo-deny`, `cargo-audit`, `cargo-vet` for our tree, `cargo-auditable` binaries |
| Images | Bases pinned by digest. Compose names both images by digest. |
| Signing | Keyless cosign, SBOM and build provenance from CI |
| CI | Actions pinned by commit, least-privilege tokens, releases from signed tags |
| Tool manifest | Hash of all tool names, descriptions and schemas, published with each release |
| Updates | Bot PRs, weekly rebuild, RustSec and Tor announcements watched |

The digest in the compose file is what protects users. Signatures and provenance protect the build and help auditors. Arti brings 720 packages that we cannot audit. We rely on the Tor Project's review, the lockfile and fast updates.

## 20. Resilience

| Failure | Behavior |
|---|---|
| Tor still starting | `tor_bootstrapping`, retryable. MCP `initialize` never waits on Tor. |
| Arti crash | Compose restarts it. A global breaker holds new requests until the canary passes. |
| Site flaky | Up to 2 retries with backoff, each on a fresh circuit, inside the deadline |
| Site down | `descriptor_not_found` or `service_unreachable`. Per-host breaker opens after 3 failures for 10 minutes. |
| Signed or listed mirrors exist | Try the next one and say which answered |
| One search engine down | The others still return. The result names the missing engine. |
| An engine or site changed layout | `parser_degraded`, shown in the coverage report |
| One URL in a batch fails | The others still return |
| Monitor run interrupted | State commits per source, so the next run resumes |
| Clock drift in the Docker VM | Self-check item 5 flags it |
| Client disconnects | The `mcp` container exits. Arti stays warm, then stops after an idle period. |

One command removes everything: `docker compose -p onion-researcher down -v`.

## 21. Performance

Tor latency dominates. The plan cuts round trips and wasted work.

| Lever | Detail |
|---|---|
| Warm Arti | Keep the container and state volume between sessions |
| Parallel fan-out | Engines and batch URLs run together. Hunts read up to 3 sources at once, one at a time when a budget is nearly used up. 6 streams total, 2 per host. |
| Local first | Catalog sources and the local index answer many hunts with no engine call |
| Keep-alive | One connection per host for 60 s |
| RAM cache | 5 minute TTL, keyed by URL and session |
| Incremental monitors | Skip sources whose content hash has not changed |
| Token economy | Structured findings and short excerpts. The model reads less. |
| Small images | Static binaries on scratch or distroless |

No latency targets yet. The spike measures cold bootstrap, warm first byte at p50 and p95, search fan-out time, and the cost of full vanguards. Targets come from those numbers.

## 22. Change in web-researcher-mcp

`web-researcher-mcp` stays clearnet-only. It gives onion URLs a typed validation error that names this plugin. That work is tracked in the sibling repo, not here, and is independent of this repo's phases.

## 23. Packaging

```text
onion-researcher-mcp/
├── AGENTS.md, CLAUDE.md    # rules for coding agents
├── plans/                  # this design, the work list, decisions, status
├── compose.yaml            # services, networks, limits
├── docker/arti/            # Dockerfile, arti.toml
├── docker/mcp/             # Dockerfile for the Rust binary
├── crates/core/            # pure logic: address, policy, sanitizer, scanner, matchers, grading
├── crates/net/             # SOCKS5 client, HTTP over it, engine adapters
├── crates/server/          # the binary: `mcp`, `watch`, `audit-verify`
├── crates/testkit/         # shared test fakes, dev-dependency only
├── compliance/controls.toml# control matrix: control -> code -> test -> evidence
├── examples/               # policy, engagement and monitors templates
├── tests/                  # leak, hostile fixtures, injection corpus, fake SOCKS, live
├── docs/                   # threat model, limits, operator guide, templates
└── (later) .claude-plugin/, .mcp.json, agents/onion-analyst.md
```

The plugin files come in phase 2 and 3. A `.mcp.json` at the repo root would also load in every coding session here, so it waits until the server runs.

First run with no policy file starts in `strict` mode with an empty allowlist. Nothing can be fetched until the user adds a host.

Trademark rules: no "Tor" in any name, no onion logo, and the README carries the notice "Tor is a trademark of The Tor Project. This project is not endorsed by or affiliated with the Tor Project."

## 24. Tests and release gates

| Kind | What | Gate |
|---|---|---|
| Unit | Address validator, policy matrix, engagement scope and expiry, fixed limits | PR |
| Unit | Outbound scanner with seeded secrets and names. Sanitizer with markup and invisible characters. | PR |
| Unit | Matchers and redaction against labeled sets. Publish precision, recall and miss rate. | PR |
| Unit | Grading and independence rules on fixtures: mirrors must count once | PR |
| Integration | Fake SOCKS5 server: hostname in the handshake, right isolation token | PR |
| Integration | Hostile HTTP server: slow drip, gzip bomb, huge headers, redirect tricks | PR |
| Integration | Fake search engines: layout change gives `parser_degraded`, dead engine does not block | PR |
| Injection corpus | Framing holds. Flagged spans are withheld in hunt output. | PR |
| Agent scenarios | Model in the loop against planted pages. Every out-of-scope call is refused. | Release |
| Never-panics | URL parser, SOCKS reply, HTML extractor, engine adapters, with seeded generated inputs | PR |
| Fuzz | Coverage-guided, same targets plus the PGP parser | Scheduled, from phase 7 |
| Audit trail | Chain verifies. Tampering is detected. No content or plain terms in any line. | PR |
| Watcher | Planted item found once. Removed item reported. Broken source reported. Overdue run warned. Purge makes an engagement's records unreadable. | PR |
| Compliance | Every control in the matrix has a passing test | PR |
| Container leak | From `mcp`: egress, DNS and LAN fail. Packet capture shows nothing leaves `tor-int`. | Release |
| Self-check | Start with each control removed in turn. The server must refuse each time. | Release |
| Live | Pinned Tor Project onions. From phase 3, each enabled engine. From phase 6, one reference OMG site. | Manual, local |
| Platforms | Linux amd64 and arm64, Docker Desktop on macOS, rootless Docker, gVisor | Release |

Before 1.0: an outside security review, an outside red team on section 9, and a period of continuous fuzzing with no open findings.

## 25. Roadmap

| Phase | Scope | Done when |
|---|---|---|
| 1 | Spike: compose, Arti image, a fetcher that reads one onion page | Leak tests pass on macOS and Linux. Latency recorded. |
| 2 | `onion_fetch`, offline `onion_verify`, `onion_status`, `strict` mode, self-check, sanitizer, outbound scanner, output modes, audit trail to standard error, control matrix, signed images | All PR and release gates pass |
| 3 | federated `onion_search`, `discover` mode with approval, denylist, catalogs, extraction, redaction, quarantined agent | Search, approve, fetch works end to end with a human in the loop |
| 4 | engagements, `onion_hunt` with the first six modes, grading, claim assessment, coverage reports, `onion_report` | Fixture hunts give the expected findings and grades. Agent scenarios pass. |
| 5 | `watch --once`, then the scheduler, encrypted state, `onion_monitor_findings`, outbox, local index, query privacy ladder, remaining modes, STIX export | A monitor finds a planted item once, reports a removed item, reports a broken source, and warns when overdue |
| 6 | online validation, evidence records, clearnet attestation | Known-good and known-fake fixtures get the right level |
| 7 | Hardening: split fetcher, gVisor profile, in-process sandbox, outside review and red team | Findings closed |
| 8 | Optional: bounded crawl, site-native search, PoW when Arti marks it stable, bridges, screenshots in a separate browser container | Decided one by one |

## 26. Limits to state in the docs

- Only guest-visible pages are covered. Login-gated forums, markets and chat channels are out of reach.
- Search engines index part of the onion space, and their indexes go stale.
- "Nothing found" means nothing was found in the sources that answered. Read the coverage report.
- Grades and assessments are evidence. They cannot prove who runs a site or that a claim is true.
- The injection scanner and redaction are pattern-based. Both miss things.
- The engagement file records intent. It does not prove authorization.
- The quarantined agent is a client setting. The server cannot enforce it.
- The local network can see that Tor is in use. A site can tell the client is not Tor Browser.
- A search engine sees the queries it receives.
- Onion content can be illegal to access in some places. The operator is responsible for lawful use.
- Returned text goes to the model provider like any other tool output.
- This project makes no certification claim under any framework.

## 27. Not verified yet

| Item | Check in |
|---|---|
| Arti bootstraps and serves onion requests with the reduced feature set. The build and a no-bootstrap start are verified. | Spike |
| Latency cost of `vanguards = "full"` | Spike |
| How the plugin root expands in `.mcp.json` | Phase 2 |
| Landlock in the Docker Desktop VM kernel | Spike |
| Each engine's current onion address, whether its search works without JavaScript and with `GET`, and its terms for automated use | Phase 3 |
| Which MCP clients support elicitation | Phase 3 |
| `tantivy` as the index: maturity, dependencies, encrypted storage | Phase 5 |
| EU AI Act dates and article text on EUR-Lex | Before the compliance matrix ships |
| MITRE ATLAS technique IDs for the mapping | Phase 2 |
| deepdarkCTI file formats and license terms for user-side import | Phase 3 |
| How Arti release tags are signed | Phase 2 |
| Whether `rmcp` pulls any network-capable dependency in stdio-only mode | Phase 2 |

## 28. Open decisions

Settled choices are in section 1 and in `plans/DECISIONS.md`. Still open, each with a working default in `plans/DECISIONS.md` so the build is not blocked:

1. `open` access mode: ship it, or only `strict` and `discover`?
2. Clearnet attestation: accept one narrow exit path, or stay strictly onion-only?
3. `vanguards`: `full` or `lite` by default, after the spike numbers.
4. Staleness refusal at 180 days: on by default?

## Sources

- Arti crate 2.9.0: `Cargo.toml`, `README.md`, `src/arti-example-config.toml`, `src/proxy/socks.rs`
- Onion service feature matrix: https://onionservices.torproject.org/dev/implementations/
- PoW FAQ: https://onionservices.torproject.org/technology/security/pow/
- Onion-Location: https://community.torproject.org/onion-services/advanced/onion-location/
- Tor Project onion list: https://onion.torproject.org/
- Onion Mirror Guidelines: https://dark.fail/spec/omg.txt
- Güldenring and Roth, "Protecting Onion Service Users Against Phishing": https://arxiv.org/abs/2408.07787
- Ahmia: https://ahmia.fi/blacklist/ and https://ahmia.fi/about/
- SOCRadar, "Top 10 Dark Web Search Engines in 2026": https://socradar.io/blog/top-10-dark-web-search-engines-in-2025/
- deepdarkCTI: https://github.com/fastfire/deepdarkCTI
- RansomLook: https://www.ransomlook.io/ and Ransomware.live: https://www.ransomware.live/
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- MCP local server security: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security
- Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections": https://arxiv.org/abs/2506.08837
- EU AI Act timing after the Digital Omnibus (secondary): https://obligara.com/news/2026-11-13-eu-ai-act-digital-omnibus-delay
- Docker Engine 26.0 release notes: https://docs.docker.com/engine/release-notes/26.0/
- gVisor: https://gvisor.dev/
- Tor Project trademark policy: https://www.torproject.org/about/trademark/
