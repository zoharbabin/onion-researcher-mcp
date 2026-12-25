# Compliance support

This page maps frameworks to controls in this repo, to support your own assessment. It is not a claim of compliance or certification, and none is made.

## Summary

- The project contains no model. It is a component of your AI system. You decide whether your use is high-risk. Law enforcement and employment uses are likely to be.
- Control ids, titles, status and checks live in [`compliance/controls.toml`](../../compliance/controls.toml). That file wins if this page differs.
- "Enforced" means the control lists checks that run in `make verify` or CI. "Planned" means not built, with no evidence.
- For personal data: [data handling](data-handling.md), the [impact assessment template](../templates/dpia.md) and the [record of processing template](../templates/record-of-processing.md).
- Also see the [threat model](../explanation/threat-model.md) and [limits](../limits.md).

EU AI Act: Regulation (EU) 2024/1689 ([original](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202401689)), amended by the Digital Omnibus on AI, Regulation (EU) 2026/1744 ([amending act](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng), signed 2026-07-08, in force 2026-07-27).

| Applies from | Provisions |
|---|---|
| 2025-02-02 | Art 5 (prohibited practices), Art 4 (AI literacy) |
| 2025-08-02 | General-purpose AI obligations |
| 2026-08-02 | Art 50 (transparency). Generative systems already on the market have until 2026-12-02 for Art 50(2). |
| 2026-12-02 | New Art 5 points (ba), (bb), (1a), (1b) |
| 2027-12-02 | High-risk obligations, Annex III |
| 2028-08-02 | High-risk obligations, Annex I products |

Dates and ids come from the linked sources. Check them again before you rely on them.

## Mapping

Sources: [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data) release 2026.11, [OWASP LLM Top 10 2025](https://genai.owasp.org/llm-top-10/) (the 2026 edition is not mapped), OWASP Agentic Top 10 2026, [SLSA v1.2](https://slsa.dev/spec/v1.2/build-track-basics), [TLP 2.0](https://www.first.org/tlp/), [GDPR Art. 30](https://gdpr-info.eu/art-30-gdpr/) and [Art. 35](https://gdpr-info.eu/art-35-gdpr/).

| Framework and item | What the repo does | Controls |
|---|---|---|
| EU AI Act 4, AI literacy | Docs for operators. No control. | None |
| EU AI Act 5(1)(c), social scoring | No tool scores people, and scoring intents are refused. | ENG-03 |
| EU AI Act 5(1)(d), crime prediction from profiling | Same fixed limits | ENG-03 |
| EU AI Act 5(1)(e), scraping facial images | No image or file is fetched. | REQ-05, ENG-03 |
| EU AI Act 12, record-keeping | Hash-chained audit trail and report. You keep and delete the trail. Watcher data expires. | AUD-01, AUD-02, DAT-03, DAT-06, LLM-09 |
| EU AI Act 14, human oversight | You set the allowlist and `[agent_scope]`. A person approves hosts in `discover` mode. A `declare` or person run asks nobody and is tagged. | POL-01, POL-04, POL-05, ENG-01, ENG-02, ENG-06, ENG-07 |
| EU AI Act 15, accuracy, robustness, cybersecurity | Network isolation, caps, sanitizer, outbound scanner, static tools, start-up self-check, seccomp, Landlock, opt-in gVisor | NET-01 to NET-06, CTR-01 to CTR-08, DAT-01, REQ-01 to REQ-06, LLM-01 to LLM-04, MON-01 (compose file only) |
| EU AI Act 26, deployer duties | Your duty. The repo gives an audit trail, budgets, an engagement check and coverage reports. | AUD-01, AUD-03, AUD-05, AUD-06, POL-03, ENG-01 |
| EU AI Act 50, transparency | Page text is inside untrusted markers, and hunts grade sources. No control claims to meet Art 50. | LLM-02, VER-01 |
| ATLAS AML.T0051, LLM Prompt Injection | Page text is sanitized, framed and scanned. Direct prompts are the client's concern. | LLM-01, LLM-02, LLM-05 |
| ATLAS AML.T0054, LLM Jailbreak | Model behavior is outside this server. Only the framing relates. | LLM-02 |
| ATLAS AML.T0086, Exfiltration via AI Agent Tool Invocation | Outbound secret scanner and allowlist | LLM-03, POL-01 |
| ATLAS AML.T0070, RAG Poisoning | The state log holds typed fields only. The local index returns hosts only. | LLM-08, DAT-05 |
| ATLAS AML.T0099, AI Agent Tool Data Poisoning | Tool output is sanitized and framed. | LLM-01, LLM-02 |
| ATLAS AML.T0010, Supply Chain Compromise (.005 AI Agent Tool) | Banned crates, `cargo-deny`, pinned base images, signed releases with SBOM and provenance | SUP-01 to SUP-05 |
| ATLAS AML.T0053, AI Agent Tool Invocation | Tools are read-only for the world. No tool changes config. `declare` is bounded and tagged. | POL-05, LLM-06, REQ-02, ENG-06, ENG-07 |
| ATLAS AML.T0110, AI Agent Tool Poisoning | Compiled-in tool names and descriptions, pinned manifest hash | LLM-04, SUP-05 |
| OWASP LLM01, Prompt Injection | Sanitizer, framed text, no auto-follow | LLM-01, LLM-02, LLM-05, LLM-06 |
| OWASP LLM02, Sensitive Information Disclosure | Outbound scanner, redaction by default, no URL or host in logs | LLM-03, DAT-02, DAT-03 |
| OWASP LLM03, Supply Chain | As AML.T0010 | SUP-01 to SUP-05 |
| OWASP LLM04, Data and Model Poisoning | No page text in the state log. No tool reads the outbox. | LLM-08, MON-05 |
| OWASP LLM05, Improper Output Handling | Markup and hidden characters are removed. | LLM-01 |
| OWASP LLM06, Excessive Agency | `GET` and `HEAD` only, no config tool, bounded `declare` | POL-05, REQ-02, ENG-06 |
| OWASP LLM07, System Prompt Leakage | No hidden prompt. Prompts and resources are static and hold no secret. | LLM-04 |
| OWASP LLM08, Vector and Embedding Weaknesses | No embeddings. The index keeps words and returns hosts. | LLM-08, DAT-05 |
| OWASP LLM09, Misinformation | Source grades, and verify levels that never claim identity | VER-01 to VER-09 |
| OWASP LLM10, Unbounded Consumption | Budgets, size and time caps | POL-03, REQ-04 |
| OWASP ASI01, Agent Goal Hijack | Framed page data, a quarantined agent that a client can skip, bounded `declare` | LLM-01, LLM-02, LLM-10, ENG-06, ENG-07 |
| OWASP ASI02, Tool Misuse (full title not verified) | Read-only tools, outbound scanner, allowlist | POL-05, LLM-03, POL-01 |
| OWASP ASI03, Identity & Privilege Abuse | No credentials, cookies or config tool | POL-05, REQ-02 |
| OWASP ASI04, Agentic Supply Chain Vulnerabilities | Static manifest, build and dependency checks | LLM-04, SUP-01 to SUP-05 |
| OWASP ASI05, Unexpected Code Execution | Images built from `scratch` with no shell, seccomp on every service | CTR-02, CTR-03 |
| OWASP ASI06, Memory & Context Poisoning | No model memory. The state log holds typed fields only. | LLM-08 |
| OWASP ASI07, Insecure Inter-Agent Communication | MCP over stdio. No listener or published port. | NET-02 |
| OWASP ASI08, Cascading Failures | Budgets, deadlines, per-host breaker | POL-03, REQ-04 |
| OWASP ASI09, Human-Agent Trust Exploitation | Grades with reasons, not verdicts. Server-built approval text. | POL-04, VER-01 |
| OWASP ASI10, Rogue Agents | Budgets, audit trail, approvals, declare caps and tags | POL-03, AUD-01, POL-04, ENG-06, ENG-07 |
| SLSA v1.2 build levels | Builds with provenance, checked after release. **No level is claimed.** | SUP-04 |
| NIST SP 800-190 (Sept 2017, no link checked) | Non-root, read-only, no capabilities, internal network. No scan or benchmark run is recorded. | CTR-01, NET-01, NET-02 |
| CIS Docker Benchmark v1.9.1 (not verified as the latest) | No benchmark run is recorded. | CTR-01 (container settings in `compose.yaml` only) |
| TLP 2.0 | The STIX report marks findings with TLP, and the JSON report shows TLP codes. Markdown does not. | LLM-09 |
| STIX 2.1 | `onion_report` returns a bundle. `stix2-validator` accepts it with two warnings. `watch` writes no STIX. | LLM-09 |
| Admiralty grading | Hunt findings carry a source grade. An unknown source is F6, and A or 1 is never given. Credibility code 2 is not verified from a primary source. | VER-01 |
| GDPR Art. 30, record of processing | [Template](../templates/record-of-processing.md). You fill it in. | None |
| GDPR Art. 35, impact assessment | [Template](../templates/dpia.md). Redaction, retention, encryption and audit are inputs to it. | DAT-02, DAT-04, DAT-06, AUD-01 |

## Not mapped

The plan (section 16) also lists NIST AI RMF and its generative AI profile, ISO/IEC 42001 and MCP security guidance. No source for them was verified for this page. GDPR is mapped only for Art. 30 and 35, and other data protection laws are not mapped.
