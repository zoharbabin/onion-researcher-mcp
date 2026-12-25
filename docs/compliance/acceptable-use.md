# Acceptable use and legal notes

Not legal advice. You are responsible for lawful use.

## Intended use

Defensive research on public onion pages, inside a scope that someone with authority approved. The engagement file names the purpose:

| `purpose` | Example |
|---|---|
| `own_org_threat_intel` | Look for your organization's names on leak sites |
| `breach_response` | Check whether data of an incident is listed |
| `authorized_security_test` | A test the owner of the target agreed to |
| `academic_research` | Approved research |
| `journalism` | Reporting |
| `legal_mandate` | A lawful order |

The file records intent. It does not prove authorization.

## Do not use it to

- Find a person's home address, family, location or routine, or score a person. The server refuses these hunt intents, and no setting turns them on.
- Search for or match faces or images. No image or file is fetched.
- Collect full credentials. The `credential_exposure` hunt returns counts and a masked address. `onion_fetch` and other hunts return page text after redaction, and redaction can miss ([miss rates](../measurements.md)).
- Look for people without a lawful basis.
- Reach content that is illegal to access where you are.
- Buy, sell, log in or post. The server only sends `GET` and `HEAD`, without cookies.

`onion_search` and the `query` of `onion_fetch` accept any words. The limits above do not filter them: your policy does.

## Legal points to check

| Topic | Note |
|---|---|
| Illegal content | Reading some content, such as child abuse material, is an offence in many countries. By default a host on the abuse list is read and tagged, not refused. To refuse it, set `denylist = "block"` ([denylist](../reference/denylist.md)). |
| Tor | Some countries, employers and networks forbid it. Your network can see that you use Tor. |
| Personal data | Pages can hold other people's data. You are the controller. See [data handling](data-handling.md). |
| AI rules | The project holds no model. It is a part of your AI system. You decide its risk class. See [framework mapping](framework-mapping.md). |
| Model provider | Every tool result goes to your model provider, under their terms. |
| Third-party sites and engines | Their terms apply. |
| Ahmia search, on by default | Ahmia's terms forbid scraping without permission and its `robots.txt` disallows `/search/`. No permission was asked: this is a recorded owner decision ([`plans/DECISIONS.md`](../../plans/DECISIONS.md), 2026-12-24). Decide for yourself. To turn it off: `[search] disabled = ["ahmia"]`. |

The project makes no certification or compliance claim under any framework.
