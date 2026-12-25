# Record of processing activities: template

Copy this file, keep your copy outside the repository, and replace every `<...>`.

The rows follow [GDPR Art. 30(1)](https://gdpr-info.eu/art-30-gdpr/), the record of a controller. A processor has its own list in Art. 30(2). The template is a start, not legal advice. Facts about the software are in [data handling](../compliance/data-handling.md), and you should check them against your setup.

| Item | Entry |
|---|---|
| Name of the activity | `<for example: onion page monitoring>` |
| Controller, joint controller, representative | `<names and contact details>` |
| Data protection officer | `<name and contact, or "none">` |
| Purposes | `<purposes>` |
| Categories of data subjects | `<for example: staff, customers, people named on pages>` |
| Categories of personal data | `<for example: names, emails, handles, page text>` |
| Categories of recipients | `<teams>`, `<model provider>`, `<search engine operators: Ahmia is on by default, or "none, turned off">`, `<others>` |
| Transfers to a third country | `<country, recipient and safeguard, or "none">` |
| Time limits for erasure: watcher data | `retention_days = <days>` (outbox and index by age, all state after `expires` plus that) |
| Time limits for erasure: audit trail and reports | `<period and who deletes>` |
| Time limits for erasure: config files and backups | `<period and who deletes>` |
| Time limits for erasure: client transcripts and model provider | `<period and setting>` |
| Security measures | `<your measures>`, and the software measures: redaction by default, encrypted monitor log and index, read-only non-root containers, no published ports, hash-chained audit trail |
| Stored in clear | `outbox.jsonl` in the state volume holds sanitized, redacted page text of changed items, not encrypted. `<how you protect the volume and its backups>`, or "no watcher" |
| Engagement ids covered | `<ids>` |
| Last updated | `<date, name>` |
