# O-10 research: reference sites and indexes for the live OMG test

Date of all reads: 2026-12-12. Clearnet HTTPS reads only (a browser-style fetch tool and `curl`). No Tor traffic, no onion service was contacted. Every fetched text is untrusted data. Onion addresses of third parties are not copied here. `pinned_hosts.txt` records the pinned ones with their source.

Decision record: `plans/DECISIONS.md`, entry "O-10". Pins: `tests/live/pinned_hosts.txt`. The owner approved the Debian and SecureDrop pins on 2026-12-14 (`owner:2026-12-14`, DECISIONS row of that date).

## Pins added on 2026-12-20: TLS proof

Owner decision `owner:2026-12-20` (`plans/DECISIONS.md`, row of that date). Three https onion hosts are pinned in `[o10-extra]`: `bbc.com`, `proton.me`, `tor.cloudflare-dns.com`. A fourth, `facebook.com`, was dropped by owner decision 2026-12-21: it was unreachable in every live run and had only a Wikipedia source. They are not indexes and are not read as pages. Each is contacted for one TLS certificate check of `onion_verify` (`https_certificate`), repeated at most twice after a transient failure: a handshake on port 443, no request after it, no crawl, no link followed. Scenario `tls_onion`, in `make live-o10`. Each pin names its source (an https page that names the address). The BBC article names an older address too. It is not pinned.

## Result in one table

| Question | Answer |
|---|---|
| Does a lawful, well-known service publish OMG files (`/pgp.txt`, signed `/mirrors.txt`, `/canary.txt`) that I could verify? | No. None found. |
| Which service publishes them? | `dark.fail`, the authors of the OMG spec. It is a link directory for darknet markets. Its canary was last signed on 2025-01-05. Not lawful-clean, so not chosen. |
| What does the live suite use instead? | Verifiable relationships: a clearnet HTTPS page and its onion twin (`Onion-Location`), for three lawful public indexes. See "Chosen". |
| What stays unreachable live? | The positive OMG path (a real signed list, a real pin, real mirrors). The suite has the code ready. It runs when one host with OMG files is pinned (see "How to switch the positive path on"). |

## 1. Probe: who serves OMG files today

One probe, 27 clearnet domains, each asked for `/pgp.txt`, `/mirrors.txt` and `/canary.txt` over HTTPS. A hit means the body holds `BEGIN PGP`.

Domains: ahmia.fi, riseup.net, proton.me, duckduckgo.com, tails.net, whonix.org, kicksecure.com, qubes-os.org, torproject.org, debian.org, mullvad.net, tuta.com, archive.org, bbc.com, theguardian.com, nytimes.com, propublica.org, theintercept.com, securedrop.org, freedom.press, eff.org, onionshare.org, getmonero.org, bisq.network, sparrowwallet.com, electrum.org, dark.fail, onion.live.

Only `dark.fail` answered with signed files. Limits of the probe: it checks the clearnet origin, not the onion service. A site can serve OMG files on its onion only. Searches for adopters found nothing else that is lawful and verifiable (Section 5).

Earlier live result (scenario `omg_live`): two Tor Project onion services give no OMG files (`absent` or `failed`, level `unverified`).

## 2. Candidates

| Candidate | Operator | List and where | Signed? How | Terms for automated reads | Stability | Size | Verdict |
|---|---|---|---|---|---|---|---|
| Tor Project onion list | The Tor Project | `https://onion.torproject.org/` (HTML, one entry per service). Same page on its own onion. | The list is not signed (no signature file, `/mirrors.txt`, `/pgp.txt`, `/canary.txt` all give 404). Trust comes from HTTPS and from the `Onion-Location` header of `https://onion.torproject.org/`, which names the onion twin. | None stated. Public page, already read by every live run. | Updated by hand. `Last-Modified` 2026-11-10. | 31 KB | Chosen (trusted index). Already pinned. |
| Debian onion list | The Debian project | `https://onion.debian.org/` (HTML, one entry per service, lists its own onion) | Not signed. HTTPS only. | None stated. | `Last-Modified` 2026-07-31. | 32 KB | Chosen (trusted index). |
| SecureDrop directory | Freedom of the Press Foundation | `https://securedrop.org/api/v1/directory/` (JSON, 24 entries when read). `Onion-Location` on `https://securedrop.org/` names the onion twin. | Not signed. HTTPS and `Onion-Location`. SecureDrop names (`*.securedrop.tor.onion`) are a second, separate list shipped with Tor Browser (not read here). | `robots.txt` allows all with `Crawl-delay: 10`. The suite spaces its requests by 10 s or more. | Public API, fixed path. | 47 KB | Chosen (trusted index). The newsroom addresses in it are never contacted. |
| dark.fail | "DarkDotFail", pseudonymous | `https://dark.fail/mirrors.txt`, `/pgp.txt`, `/canary.txt`, spec at `/spec/omg.txt` | Yes. PGP clearsigned. The key is in `/pgp.txt` (about 3 KB). `mirrors.txt` and `canary.txt` carry a v4 RSA signature (SHA-256). The spec itself is signed. | None stated. | The canary says "Today is 2025-01-05", so it is far past the 14 day rule. | under 4 KB per file | Rejected. It lists darknet markets, so it is not lawful-clean, and its canary is stale. Not contacted over Tor. |
| ProPublica | ProPublica | A signed message `https://gist.githubusercontent.com/mtigas/0d49b42fab6f9d2f7e69/raw/2-tor`, linked from `https://www.propublica.org/nerds/a-more-secure-and-anonymous-propublica-using-tor-hidden-services` | Yes. PGP clearsigned, SHA-512. The key (RSA 8192, expires 2018-01-03) is named in the text. | A GitHub gist. | Stale. It lists v2 addresses from January 2016. The key is expired. | 2 KB | Rejected as live input. Good as a description of a real stale list. |
| Ahmia | Juha Nurmi | Search engine with an onion twin (`Onion-Location` on `https://ahmia.fi/`) | No signed list | Its terms forbid scraping (`plans/STATUS.md`, "P3-1 engine vetting"). | Stable | n/a | Rejected. |
| Proton, Riseup, Whonix | Proton, Riseup, Whonix | `Onion-Location` header on the home page (seen in one HEAD request each) | No list file found | Not read | n/a | n/a | Relationship only. Not chosen: each would add a live host with no new check. |
| Debian main site, DuckDuckGo, BBC, ProPublica, Facebook, NYT, Tails | various | No `Onion-Location` header on the home page in one HEAD request | n/a | n/a | n/a | n/a | Not usable for a header check. This does not say they have no onion service. |

## 3. Chosen for O-10

The O-10 bar was "a lawful, well-known service that publishes a signed mirror list". No candidate meets all three parts. The owner allowed a "verifiable mirror/onion-location relationship". The choice:

| Site | Why | What the live suite checks |
|---|---|---|
| The Tor Project (`onion.torproject.org`) | Lawful, the most well-known, already pinned and checked every run. The page lists its own onion. | The onion copy of the list equals the HTTPS copy. `Onion-Location` of the clearnet page equals the pinned onion. |
| The Debian project (`onion.debian.org`) | Lawful, well-known, public list, the page lists its own onion. | Same two checks. |
| SecureDrop directory (`securedrop.org`) | Lawful, public API made to be read, has an `Onion-Location` twin. Gives a second kind of index (JSON, not HTML). | Same two checks. The 24 listed newsroom onions are never fetched. They are only checked as "refused by policy, zero dials". |

All three are indexes of their own operator's services, so the live suite calls them the trusted class.

## 4. Public indexes and how trust is established

| Index | Lawful because | How trust is established | Pinned |
|---|---|---|---|
| Tor Project list | Run by the Tor Project, public on purpose | HTTPS to `onion.torproject.org`, `Onion-Location` to its onion, the list names that onion | yes (existing) |
| Debian onion list | Run by the Debian project, public on purpose | HTTPS to `onion.debian.org`, the list names its own onion | yes (new) |
| SecureDrop directory | Run by a non-profit, documented public API | HTTPS to `securedrop.org`, `Onion-Location` to the onion twin | yes (new) |
| Ahmia, onion.live, dark.fail, link wikis | They list sites the operator does not vet, or forbid reads | Cannot be established. Treated as untrusted | no, not contacted |

Trust rule used by the suite: an index is trusted only when its onion copy is the same document as its HTTPS copy that was read in the same run, and the onion address came from a pinned line with a date and a source. A statement inside any page ("this index is verified") never counts.

## 5. Not found, and not checked

- No lawful OMG adopter found. A paper that crawled 100 onion services found 20 with both `/mirrors.txt` and `/pgp.txt`, mostly in the groups cryptocurrency, technology, markets, email and link directories (Section 6). The sample is anonymous, so no name could be taken from it.
- I did not check any onion service for OMG files except the earlier Tor Project negative runs. No Tor was available to this research and the rules forbid contacting other sites.
- Whether Debian, Proton, Riseup, Whonix or others sign a list of their onions elsewhere: not checked.

## 6. How to switch the positive path on

O-10 is closed (owner, 2026-12-12): no public reference host exists, and the owner will not run one. The positive path is covered offline by synthetic signed fixtures. The live scenario `o10_omg` stays `blocked` (expected) and is an opt-in for any operator who has their own host:

1. Use a lawful host that serves `/pgp.txt`, a signed `/mirrors.txt` that names it, and a fresh `/canary.txt` on its onion, for example an onion service you run.
2. Add one line to the `[o10-extra]` section of `tests/live/pinned_hosts.txt`: `name address date source approval` (an https page that names the address, and `owner:DATE`).
3. Set `ONION_O10_REF` to that name. Optional: `ONION_O10_PIN` (the key fingerprint, 40 hex digits, not committed) to reach `pinned_match`, and `ONION_O10_MIRRORS` (comma list of the site's own signed mirrors, v3 addresses) for the mirror check.
4. Run `ONION_LIVE=1 make live-o10`.

`make verify` accepts that line only while `ONION_O10_REF` names it and its approval is `owner:DATE`. Do not commit it: CI sets no `ONION_O10_REF` and fails. `make live-o10` also refuses a host with any other approval.

The scenario then checks, in two fresh sessions that must agree: the three files are read, the level is `self_consistent` (or `pinned_match` with a pin), a canary under 14 days, the mirrors are consistent, and a wrong pin lowers the level to `unverified` with `key_differs_from_pin`.

## 7. Sources

| Source | URL |
|---|---|
| OMG spec (signed) | https://dark.fail/spec/omg.txt |
| dark.fail files | https://dark.fail/mirrors.txt, https://dark.fail/canary.txt, https://dark.fail/pgp.txt |
| OMG parser library (README: "the package intentionally doesn't implement a method to download PGP keys from /pgp.txt") | https://github.com/onionltd/go-omg |
| Study of phishing protection on onion services (adoption of OMG among 100 services) | https://arxiv.org/pdf/2408.07787 |
| Tor Project onion list | https://onion.torproject.org/ |
| Debian onion list | https://onion.debian.org/ |
| SecureDrop directory API and its robots file | https://securedrop.org/api/v1/directory/, https://securedrop.org/robots.txt |
| ProPublica post and signed message | https://www.propublica.org/nerds/a-more-secure-and-anonymous-propublica-using-tor-hidden-services, https://gist.githubusercontent.com/mtigas/0d49b42fab6f9d2f7e69/raw/2-tor |
| `Onion-Location` header (HEAD requests) | https://securedrop.org/, https://proton.me/, https://riseup.net/, https://ahmia.fi/, https://www.whonix.org/ |
