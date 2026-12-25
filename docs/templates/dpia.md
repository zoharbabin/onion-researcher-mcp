# Data protection impact assessment: template

Copy this file, keep your copy outside the repository, and replace every `<...>`.

The four parts follow [GDPR Art. 35(7)](https://gdpr-info.eu/art-35-gdpr/). The template is a start, not legal advice. Ask your data protection officer. Facts about the software are in [data handling](../compliance/data-handling.md), and you should check them against your setup.

| Field | Value |
|---|---|
| Controller | `<organization and contact>` |
| Data protection officer | `<name and contact, or "none">` |
| Author and date | `<name, date>` |
| Engagement ids covered | `<ids>` |
| Review date | `<date>` |

## 1. Processing and purposes

| Question | Answer |
|---|---|
| What do you do? | `<for example: watch public onion pages for leaks of our data>` |
| Purpose | `<purpose>` |
| Legitimate interest or legal basis | `<basis and reference>` |
| Hunt modes and monitors used | `<list>` |
| Categories of people | `<for example: staff, customers, people named on pages>` |
| Categories of personal data | `<list, and any special categories>` |
| Source of the data | Public onion pages, read with `GET` and `HEAD` |
| Recipients | `<teams>`, `<model provider>`, `<search engine operators: Ahmia is on by default, or "none, turned off">`, `<others>` |
| Transfers outside your country or region | `<model provider region and safeguard, or "none">` |
| Retention | `retention_days = <days>`, plus `<how you delete transcripts, reports and backups>` |

## 2. Necessity and proportionality

| Question | Answer |
|---|---|
| Why is this processing needed for the purpose? | `<answer>` |
| Is there a less intrusive way? | `<answer>` |
| Which subjects and terms are listed, and why each one? | `<answer>` |
| Person searches: which basis (`person_basis`)? | `<self, staff_with_notice, consent, legal_mandate, or "no person searches">` |
| May the agent declare subjects (`[agent_scope]`)? | `<yes with which limits, or "enabled = false">` |
| How do people learn about it and use their rights? | `<answer>` |

## 3. Risks to the people concerned

Rate each as low, medium or high.

| Risk | Likelihood | Severity |
|---|---|---|
| Page data about other people is collected | `<rating>` | `<rating>` |
| Redaction misses personal data | `<rating>` | `<rating>` |
| The model provider keeps or reuses results | `<rating>` | `<rating>` |
| The plain-text outbox, config or a backup is read by the wrong person | `<rating>` | `<rating>` |
| A finding is wrong and harms a person | `<rating>` | `<rating>` |
| The tool is used outside its purpose | `<rating>` | `<rating>` |
| `<your risk>` | `<rating>` | `<rating>` |

## 4. Measures

| Measure | What the software does | What you do |
|---|---|---|
| Scope | Hunts run only on listed or declared subjects, monitors only on listed ones, inside the engagement dates | `<who reviews engagement.toml>` |
| Minimization | Redaction at `standard` by default, no media or file downloads | `<strict or standard, and why>` |
| Fixed limits | No hunt for a home address, family, location, routine or full credentials, and no scoring or images. `onion_search` accepts any words. | `<rules for people who search>` |
| Storage security | Monitor log and index encrypted, containers read-only and non-root | `<disk encryption, access to config and volume>` |
| Retention and deletion | `watch` deletes by `retention_days`, and `watch purge` removes an engagement | `<schedule, backups, transcripts>` |
| Accountability | Hash-chained audit trail and `onion_report` | `<where the trail is kept, and for how long>` |
| Model provider | | `<zero retention, no training, region, contract>` |
| Human oversight | Allowlist, host approval in `discover` mode | `<who reads findings before action>` |

What the software does not cover: [limits](../limits.md).

## Outcome

| Field | Value |
|---|---|
| Risk left after the measures | `<low, medium or high, and why>` |
| Data protection officer advice | `<advice>` |
| Prior consultation with the authority needed? | `<yes or no, and why>` |
| Approved by | `<name, role, date>` |
