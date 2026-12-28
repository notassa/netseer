# NetSeer — Concepts (single source of truth)

**Decisions:** FastAPI backend · Ollama local LLM (llama3.2:3b) · offline mode **and** real-time mode, with real-time built after offline · the code follows the existing `netseer/` skeleton · risk model from Elastic entity risk scoring (A5; approved 2026-12-26, build pending).

Source of requirements: `dump.md`. When this file and other docs disagree, this file wins.

---

### A0. Glossary
| Term | Meaning |
|---|---|
| **Alert** | One Suricata alert event from eve.json. |
| **Alert group** | Alerts in one case with the same (src_ip, dest_ip, SID, proto, dest_port). Reduces volume; removes nothing. |
| **Aggregation gap** | The longest silence inside one alert group (default 300 s). |
| **Case** | Alerts between the same source and destination address within 5 hours (A4). Called a **case** (renamed from "possible incident" on 2026-12-03, owner decision): NetSeer correlates alerts and never confirms an incident in the NIST SP 800-61 sense, so a set of related alerts to review is a case, as in SOC case management. |
| **Finding** | A link between cases that show the same kind of activity on one internal host (A4). It never merges cases and does not claim one attack. *Built 2026-12-27.* |
| **Correlation window** | The longest quiet gap inside one case (default 30 min). It does not cap a case's length. |
| **Multi-tactic host** | One internal host with medium or higher alerts from at least 2 rules and 3 ATT&CK tactics within 8 hours (A4). |
| **Band** | Case ranking: Note / Low / Medium / High, from the highest alert severity in the case (A5.3). Devices use the levels in A5.4. |
| **Score R** | 10 · (L/9) · (I/9), 0–10. Sorts cases inside a band and feeds the roll-up. |
| **Device risk** | P(d), the rank-damped union of the decayed case probabilities involving a device, as a %. Coloured by the device's worst band. |

### A1. What NetSeer is and is not (fixed)
- **Is:** Suricata eve.json → **ACP** (deterministic, 7 stages) → evidence package → **RAG** → LLM explanation → **verifier** → web dashboard on a LAN-only mini PC.
- **Is not:** a detector, an ML model, an IPS or a SIEM. The LLM never detects, scores or confirms a compromise. It only *explains* evidence that ACP has already prepared.

### A2. Module map: dump.md names ↔ ACP stages ↔ code paths
All paths are relative to `netseer/`. Folders marked *new* are added to the existing skeleton.

| Module | ACP stage(s) | Path | Responsibility |
|---|---|---|---|
| ingest | — | `src/engine/ingest.py` *(new folder)* | Validate one or more pcaps, merge them (mergecap), run Suricata offline, register the analysis |
| live | — | `src/engine/live.py` | Real-time: NIC detection and stall states, start/stop the Suricata live unit, tail eve.json |
| logger | 1 Normalise, 2 Preliminary enrich | `src/engine/logger.py`, `src/engine/oui.py` | eve.json → common schema (raw JSON kept); network, device, application and TI context; missing values stored as **unknown**, never guessed |
| contextor | 3 Aggregate, 4 Correlate, 5 Case enrich | `src/engine/contextor.py` | Alerts → alert groups → cases; ATT&CK, device type and TI at case level |
| linker | 4 Correlate, run after stage 5 and before stage 6 | `src/engine/linker.py` | Cases → findings (A4); needs the finished cases to link them, but not their scores. Scoring stamps the model version last, so a failed link step is retried |
| scorer | 6 Risk prioritisation | `src/engine/scorer.py` | Case factors, band and score; device and network roll-up (A5) |
| prompt maker + RAG | 7 Evidence package | `ai/prompt_maker.py`, `ai/rag.py`, `ai/kb/` | Evidence package with IDs, knowledge retrieval, prompt rendering |
| LLM caller | — | `ai/llm_caller.py` | Ollama (local) or user-key cloud adapter; structured JSON output |
| verifier | — | `ai/verifier.py`, `ai/schemas.py` | Hallucination and faithfulness checks before display |
| API / web | — | `src/api/`, `web/templates/`, `web/static/` | FastAPI routes, Jinja2 pages, Chart.js |
| storage | — | `src/database/schema.sql`, `src/database/db.py`, `src/database/pcaps/`, `src/database/eves/` | SQLite DB; uploaded pcaps and per-analysis eve.json |
| config | — | `config/netseer.toml`, `config/suricata/netseer.yaml` | Defaults (overridden by the `settings` table), Suricata config |

> Rename `ai/llm-caller.py` → `ai/llm_caller.py` and `ai/prompt-maker.py` → `ai/prompt_maker.py`. Python cannot import module names that contain hyphens.

### A3. Data sources: Suricata's own protocol logs instead of a custom pcap scraper
Enable the eve.json types `alert, anomaly, flow, dns, http, tls, dhcp, smb, ssh, fileinfo` and `ethernet: yes` (MAC addresses). These give "metadata from the pcap" with no extra parser. Exception: **Linux cooked (SLL) captures** (e.g. UNSW-NB15) have no Ethernet header, so eve.json has no MACs; NetSeer then reads the sender MAC that SLL keeps per packet (`tcpdump -e`, most common MAC per source IP, first 2 M packets; a MAC shared by 3 or more source IPs is a router's and is not given to them):
- **Device context:** NetSeer's own machine is named **NetSeer** in every analysis (a device with one of its NIC MACs, or, in a capture without MACs, one of its IPs); this name comes before DHCP/mDNS names. MAC → vendor (Wireshark `manuf` list with 24/28/36-bit blocks, updatable from Settings; the offline IEEE OUI file until it is downloaded; when both have no entry and the setting `mac_lookup_online` is on (default), maclookup.app is asked with the OUI only, never for randomised MACs, and the answer, found or not, is cached in `ti_cache` (`maclookup:<OUI>`) until Detonate), DHCP hostname, mDNS names (Suricata `mdns` responses: A/AAAA and SRV names, random UUID/hex privacy names skipped; SRV ports added as advertised services), DNS names (a name from any source, HTTP host and TLS SNI included, is ignored when it is unprintable, holds a `\x` escape or exceeds 253 characters; DHCP events with an all-zero client MAC are ignored), observed services, and a **software profile** (`devices.profile_json`, shown read-only in the device pop-up, not scored and not sent to the LLM): as a client, HTTP user-agents (`http.http_user_agent`), TLS JA3 (`tls.ja3.hash`) and JA4 (`tls.ja4`) and SSH client software (`ssh.client.software_version`); as a server, SSH server software (`ssh.server.software_version`) and TLS certificate subject and issuer (`tls.subject`, `tls.issuerdn`). At most 5 distinct values per field; `ja3-fingerprints` and `ja4-fingerprints` are on in `netseer.yaml`.
- **Packets/hour graph:** sum `flow.pkts_toserver + pkts_toclient` per hour. Alerts alone carry no packet counts.
- **Rulesets:** ET Open plus the abuse.ch Suricata sets (SSLBL, URLhaus, Feodo Tracker), managed with `suricata-update`. Many ET rules carry `metadata: mitre_tactic_id, mitre_technique_id, signature_severity, attack_target`; use them directly.
- **Detect attacks from inside the LAN** (setting `inside_rules`, default on): Suricata runs with **EXTERNAL_NET = any** (HOME_NET stays the analysis's LAN). Many ET rules are written `$EXTERNAL_NET → $HOME_NET`; with the default `!$HOME_NET` an attacker inside the LAN never matches them (the "realnetwork" capture: an nmap scan from 192.168.100.139 raised no ET SCAN alert). The cost is LAN policy alerts: on UNSW-NB15 ("big") it adds about 65,000 (BitTorrent, portmap, ICQ between the testbed hosts), so turn it off for testbed captures.
- **Ignore NetSeer and Tailscale alerts** (setting `ignore_own_traffic`, default off, development only): live sessions do not store alerts on flows the NetSeer LAN NIC started, or on UDP 41641 to or from it. Flows, traffic, devices and eve.json are kept; offline analysis is unaffected. Keep it off for evaluation results.
- **ET SCAN signatures are read as `attempted-recon`.** ET files many of them under `bad-unknown` or `misc-activity`; the rule's own category stays in the alert's category and raw JSON.
- **IP names and threat intelligence are global** and kept until Detonate: every name seen for an IP (DNS answers, TLS SNI, HTTP host, DHCP) goes into `ip_names` and fills the names an analysis lacks; AbuseIPDB/VirusTotal results stay in `ti_cache`, so each IP is looked up once.
- **NetSeer port-scan check (the one thing NetSeer detects itself; revised rule built 2026-12-26).** Suricata has no port-scan tracker. From `flow` events, an internal source that contacts **≥ 50 different ports, or ≥ 5 sensitive ports, on one host within the same clock minute** over one transport (TCP or UDP) raises an alert: SID 9000001 "NETSEER Port scan: N ports probed", classtype attempted-recon, priority 3 (low), ATT&CK TA0007/T1046. Sensitive ports: 21, 22, 23, 53, 88, 139, 389, 445, 3389, 5900, 5985, 5986, 9389. There is no packet limit. Source: Elastic rule `discovery_potential_port_scan_detected` [E5].
- **Capture placement matters.** On a switch, a capture sees only the traffic that reaches its port. In "realnetwork" the vulnerability scan of 192.168.100.142 never reached the capture (zero packets to .142), so nothing can detect it; use the switch's mirror port (C4).

### A4. Aggregation & correlation: deterministic rules, each one recorded
> **Status: approved and built 2026-12-26 (model A5-2.0).** Findings (L1) added 2026-12-27 as A5-2.1; case bands and scores did not change. The previous rules (A5-1.2): `git show 065aa4a:docs/CONCEPTS.md`. Sources with quotes: `~/netseer-data/evidence/acp-accuracy/proposal-sourced-rules.md`; [E1]–[M3] below are its source IDs.

- **Case:** alerts with the same source and destination address, within **5 hours of the case's first alert**. A later alert starts a new case. The signature does not matter. [M2: group when all entities match, Microsoft's recommended setting. 5 h is Sentinel's documented default: "by default, alerts created up to 5 hours after the first alert" join the incident. M4]
- **Alert group:** alerts in one case with the same `(src_ip, dest_ip, signature_id, proto, dest_port)`. There is no separate time gap. A group stores first_seen, last_seen, count, a representative alert and every raw alert ID. Report this as *volume reduction*, never as *false-positive removal*.
- **Multi-tactic host:** one internal host with alerts of medium severity or higher from **at least 2 rules** covering **at least 3 ATT&CK tactics** within **8 hours**. Tactic order does not matter. It adds one score of 73 (high) to the device (A5.4) and a flag on the host's cases. It does not merge cases or change their band. [E4]
  - **Tactic progression on the case** *(built 2026-12-27)*: a flagged case lists the flag's tactics by the time each was first seen, with the time and first alert of each. This is display only: when the flag fires, scores and the evidence package stay the same. Order is what was observed, not a rule, and is never called escalation. [Elastic's guide for the E4 rule: examine the timeline to determine "if there is a pattern or progression in the tactics used"]
- **Finding: shared host (L1)** *(built 2026-12-27)*: links cases that have priority 1–2 alerts with the same internal address, in the same role (source or destination), and the same Suricata category, within **5 hours of the first such alert**, when they involve at least two different peer addresses. [D1 §5.3, Situations 2-2 and 2-3; V1 §4.9; 5 h: M4]
  - A finding never merges cases or changes their band, score or ID. A case can be in several findings. A finding's band is the highest severity among **its own alerts**, not among everything in the linked cases, so it can be lower than a linked case's band. [Only the group's own alerts count: D1 §5.3, "the aggregated severity of the situation alerts"; taking the highest: M1. D1 itself adds severities up.]
  - It means "related alerts on this host". It does not claim one attack, one attacker or an incident.
  - **NetSeer's design choices:** Suricata's category as the alert class, internal addresses and priority 1–2 only, using this key with a 5-hour window, and at least two different peer addresses. The last is close to V1 §4.9, which used a minimum of two *alerts* per meta-alert in its experiments.
  - **Order:** findings sort by band, then by how many different signatures they contain. The count has no threshold and changes no score. [U1: rule variety within an hour separated true from false alerts better than severity did; preprint, and weaker on past-only windows, as in live mode]
  - **Limits:** Low cases are not linked. Unrelated internet sources hitting one host can share a finding. Whether the links are correct has not been measured.
  - **Related Suricata work, with different keys and windows of minutes:** SAGE groups by victim and objective [N1]; TalTech groups by external address and signature [T1].
- **Title:** the case's most frequent signature. A single-group case for ET Open SID 2019102 on UDP destination port 1900 is titled "SSDP discovery requests observed"; that signature identifies a discovery pattern, and intent and service impact require further evidence.
- Each case stores the rule, time range and exact alert-group IDs that formed it, and any multi-tactic flag with the alerts behind it.
- **Checksum alerts are left out of ACP.** Suricata's seven "invalid checksum" alerts (SIDs 2200073–2200079) are stored and stay visible as raw alerts, but they do not form groups or cases, set titles or change any score. The analysis shows how many were left out. Reason: checksum offloading makes valid outgoing packets look invalid at the capture point [W1, S2]; leaving them out of ACP is NetSeer's design choice. Limit: a real checksum error, from faulty hardware or an evasion attempt, does not raise a case.
- **Sources added 2026-12-27:** D1 Debar & Wespi, RAID 2001, doi:10.1007/3-540-45474-8_6 · V1 Valeur et al., IEEE TDSC 1(3), 2004, doi:10.1109/TDSC.2004.21 · M4 Microsoft Sentinel, [scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview) · N1 Nadeem et al., IEEE TDSC 19(2), 2022, doi:10.1109/TDSC.2021.3117348 · T1 Vaarandi & Guerra-Manzanares, FGCS 155, 2024, doi:10.1016/j.future.2024.01.032 (only its dataset description was read) · U1 Uetz et al., 2026, arXiv:2609.02465 (preprint).
- **Rejected 2026-12-27:** H1, a separate rule for several malware signatures on one host. It adapted an Elastic rule's numbers and largely duplicated L1 (`docs/history/decisions.md`).
- **Removed, no source for the numbers:** R1–R4, the 300 s and 30 min gaps, the 5-host thresholds, the recon-only linking and its "Preceded by recon" link.

### A5. Risk scoring: Elastic entity risk scoring
> **Status: approved and built 2026-12-26.** See the note in A4.

#### A5.1 Basis
- **Model:** Elastic entity risk scoring [E1, E2]. It publishes its scores, rank weights, bands, look-back and a worked example.
- Elastic scores devices, not cases, so the case band follows Microsoft Defender [M1]. The mapping from Suricata priority to severity follows Security Onion [S1].
- **Every rule and number here has an opened source.** A number without one is not used (owner, 2026-12-26).
- **Replaced:** the OWASP-style factors (L1–L5, I1–I3) and the roll-up from Munir (2014). Munir Ch.5 remains only as the descriptive alert mix (A5.5). Earlier reviews: `docs/history/risk-scoring-redesign.md`.

#### A5.2 Alert score
| Suricata priority | Severity [S1] | Score [E3] |
|---|---|---|
| 1 | High | 73 |
| 2 | Medium | 47 |
| 3 | Low | 21 |
| 4 or missing | Unscored | none |

Threat intelligence, device type, direction, port, classtype and ET `signature_severity` are shown as evidence. They do not change a score.

#### A5.3 Case band and score
- **Band** = the highest alert severity in the case; **score** = that alert's score. [M1]
- A case with only unscored alerts has the band **Note** and no score.
- **No case is Critical**, because Suricata's top priority maps to High. Only a device can reach Critical.
- Cases sort by score, then first_seen and id, so ties always come out in the same order.
- **Breakdown** (`factors_json`): the deciding alert (ID, SID, priority), its severity and score, the rules that fired and the model version. The UI and the LLM both read it.

#### A5.4 Device risk
- `risk(d) = Σ_k (s_k / k^1.5) ÷ Σ_(k=1..10,000) (1 / k^1.5)`, over the scores of the device's alerts sorted highest first, at most 10,000 alerts. A multi-tactic flag counts as one more score of 73. [E1, E2]
- **Look-back:** the last 30 days, ending at the analysis end (offline) or now (live). There is no half-life. [E1]
- **Level:** Unknown < 20 · Low 20–40 · Moderate 40–70 · High 70–90 · Critical > 90. It sets the device's label and colour. Elastic's ranges share their end points; NetSeer puts 20, 40 and 70 in the higher level and 90 in High. [E1]
- One high alert alone gives about 28 (Low). A device can therefore be Low while one of its cases is High; show both.
- **Not modelled:** asset criticality. Elastic has weights (0.5, 1, 1.5, 2), but NetSeer's device types have no published mapping to them.

#### A5.5 Alert mix (Munir Ch.5, descriptive only)
On the Alerts page, show nᵢ / N by classtype and by severity (the Suricata priority shown as High, Medium, Low, Info) as a scrollable horizontal bar chart titled **"Detected Alert Classes"** (with the note that shares are not risk). It never feeds any score.

#### A5.6 Worked example (use as a unit-test fixture)
Alert scores 70, 45, 21, 21, 21 give a device risk of **36.44** (Low). The scores are Elastic's published example [E1], which prints 36.16: that value matches dividing by the infinite sum (about 2.612). NetSeer divides by the 10,000-term sum (2.592), as Elastic's current code does [E2], so a device whose alerts all score 100 gets exactly 100 (owner, 2026-12-26).

### A6. RAG: what is retrieved, and how
The knowledge base lives in SQLite (`ai/kb/build_kb.py`), **built offline** once and rebuildable from Settings:
1. `kb_rules`: parsed rule text and metadata (msg, classtype, MITRE IDs, CVE, attack_target) for every loaded SID.
2. `kb_attack`: MITRE ATT&CK Enterprise via `mitreattack-python` from a locally stored STIX bundle.
3. `kb_classtype`: Suricata `classification.config`, rewritten in plain language.
4. `kb_playbooks`: short guidance for non-experts per category (scan, brute force, malware/C2, exploit attempt, policy, DoS), aligned with NIST SP 800-61 Rev.3.

Retrieval is hybrid and deterministic first: keyed lookup (SID → rule → technique → mitigations), then SQLite **FTS5/BM25** over playbooks. Embeddings are out of scope.

**Operational retrieval (offline cases).** For a case's first 5 alert groups, NetSeer retrieves up to 5 related flow, DNS or HTTP records from the same capture's `eve.json`. Each gets an `E#` ID, traces to its EVE line, and is part of the cache key. They are kept separate from `K#` knowledge and never change the ACP score. Reading runs only in the background explanation job, never for a page view. The records are saved with the explanation and reused by the case's other questions until `eve.json` or the case's alert groups change. Missing records are listed in `unknowns[]`. If the prompt passes 8,500 characters, records are left out from the end and the number is stated. Live cases are unchanged.

**Retrieval methods (C5, for evaluation).** `exact` = keyed lookup only (rules, techniques, mitigations, classtypes); `bm25` = playbooks only, queried with the classtypes, techniques and signature words; `both` = exact then BM25 (what the app uses). Every retrieved item records its `method`, `rank` (1-based within its method), raw FTS5 `bm25` value (playbooks only; lower is better in SQLite) and `source` table; the bundle records `kb_version` (the KB file's modification time, UTC). Items are deduplicated by (kind, key).

**Retrieved-evidence confidence (0–3, before generation).** Each Prompt Maker intent names the knowledge kinds it needs:

| Intent | Required kinds |
|---|---|
| Explain simply | classtype |
| What should I do now? | playbook, mitigation |
| Is this serious? | classtype, technique |
| Explain technically | rule, technique |
| Summarise this analysis | classtype |

Score: **0** no knowledge retrieved · **1** knowledge retrieved, but none of the required kinds (related but weak) · **2** some required kinds present · **3** all required kinds present and every looked-up SID (the case's first 3, as for rules above) found in `kb_rules` (no known gap; the BM25-only method does not look SIDs up). Each missing kind and each unknown SID becomes one plain-language **evidence gap** in `unknowns[]`, and the score with its reasons goes into the evidence package (`retrieval`). The score rates the retrieved context, not the explanation; the verifier (A8) checks the explanation separately. The required kinds and cut-offs are a NetSeer design proposal, not yet validated against independently labelled bundles. Raw BM25 and the 0–3 score serve different purposes: BM25 orders playbooks, the score says whether the bundle covers the intent.

**K1 offline retrieval candidate.** The evaluator can add a separate branch of operational observations from a pinned, single-run EVE snapshot paired with an offline database copy. It checks case-member alert anchors against the snapshot, requires direct flow or transaction ties, and uses the case's last alert as the interpretation cutoff. The observations are typed capture measurements with source locators. Reference items keep their exact or BM25 match method and the current KB version. A SID match carries a revision gap because the KB has no revision field. The existing 0–3 score in these exports describes reference coverage only. A human must review applicability and intent sufficiency before evaluating guidance.

### A7. Evidence package & LLM output contract
- **Evidence package (JSON):** every fact gets an ID. `E#` for alert groups, hosts and their device types, TI, each risk factor, band and timeline; `K#` for retrieved knowledge. An explicit `unknowns[]` list says what is missing.
- **LLM output (Ollama JSON-schema `format`):** `summary`, `what_happened`, `why_it_matters`, `risk_explanation`, `uncertainty`, `recommended_actions[{action, reason, refs[]}]`, `claims[{text, refs[]}]`.
- **Case reply limits (local Ollama only):** summary 120 characters, other top-level texts 200, action 100, reason and claim 160; at most 3 actions and 3 claims; `refs` only from the IDs in the evidence package. Cloud models use the schema without these limits. Case prompts for every model ask for one short sentence per field and at most 3 actions. The SSDP rule is sent only for SSDP discovery cases.
- **Case Prompt Maker buttons:** "Explain simply", "What should I do now?", "Is this serious?", "Explain technically". They share case facts and use intent-specific instructions and required-evidence checks (A6).
- **Analysis overview (Home, no LLM):** code writes every number, table and step for the header-selected analysis (`netseer/ai/summary.py`). It replaced the LLM Overall Summary on 2026-12-28.
  - **What was found:** every case, Note included, counted once under its most common alert class (Suricata classtype). SSDP discovery cases form their own class.
  - **Devices at risk:** up to 10 devices in a Medium, High or Critical case, each with its main case.
  - **Cases Need Review** (replaces **Do first**, owner 2026-12-28): a case needs review when its review status is New, or when alerts joined it after it was marked Reviewed or Closed. The card takes the highest band that still has such cases (Note excluded) and names it with their count: "7 High Cases Need Review", "1 High Case Needs Review". It lists up to 10 of them in the summary case order and links to the rest. When a band is done, the next one shows; when none is left it says "No Cases Need Review". Reviewed or Closed means a person marked the case, not that it is safe.
  - **Steps under the list:** (1) triage the listed cases together, (2) look for related activity on the first listed case's riskiest device, (3) decide: expected, not sure or confirmed. The reader is the small office's IT administrator, so no text says to ask IT.
  - **Sources:** the steps are adapted from [NIST SP 800-61r3](https://doi.org/10.6028/NIST.SP.800-61r3) (RS.MA-02, RS.MA-03, RS.AN-06, RS.AN-07, RS.MI-01, RS.MI-02, RC.RP-05) and [Kersten et al., 2023](https://www.usenix.org/conference/soups2023/presentation/kersten) §5.2–5.3. The three outcomes, the limits of 10 devices and 10 cases, the needs-review rule and the wording are project choices.
  - Overall Summaries saved before the change stay in the database but are no longer shown.
- **Summary case order:** score, then the highest device risk in the case, ATT&CK tactics, distinct signatures (stored up to 10), most recent activity, id. Used by Home's **Cases Need Review** and the PDF's first check only; the PDF ignores review status; the Cases page keeps the A5.3 order. The signals come from [Elastic's triage guide](https://www.elastic.co/docs/solutions/security/ai/attack-discovery/triage-attack-discovery-findings) (entity risk, alert diversity); their order is a project choice. It separates ties; it does not detect false positives.
- **What was seen (Case Detail, no LLM):** one or two sentences written by code from the case's stored alerts: number of alerts, source and destination (device name, or "outside the LAN"), and number of different signatures. With several sources or destinations it gives their number instead of listing them. It is followed by "The capture observations alone cannot establish intent or outcome." It never names an attack, a cause or a result.
- **Explanation cache key:** case, intent, evidence package, system prompt, intent template, model and verifier version; changing any of them gives a new explanation.
- **G1 offline guidance candidate:** a separate reply contract lets a model select a scoped operational observation and a read-only step. NetSeer renders the observation, case band, first check, escalation condition and uncertainty from case evidence and fixed wording. The request carries observation IDs and types. The private export keeps the typed observations and their locators. The request identifier binds the reply to its evidence and policy. A missing or rejected reply yields deterministic guidance.

### A8. Hallucination check (verifier)
1. Schema check (pydantic; retry once).
2. Citation check: every claim and action cites an existing `E#`/`K#`. An IP address named in a claim or action must appear in what it cites, when the cited facts name any address (catches evidence swapped between two devices).
3. Entity check: IPs, ports, SIDs, CVEs, ATT&CK IDs, counts and timestamps must exist in the evidence package.
4. Overclaim check: assertions of compromise or success are flagged unless the evidence confirms them.
   For the SSDP discovery case in A4, the prompt asks for read-only checks. The verifier flags unsupported attack claims and disruptive advice that match its wording checks. Saved case explanations are checked when reopened and in the history badge.
5. Risk consistency for case explanations: the stated band equals ACP's band.
6. Faithfulness score (RAGAS-style, Es et al. 2024), run in evaluation only.

The UI shows "Verified" or "N flagged claims" and highlights flagged sentences.

G1 checks the selected observation against the items admitted to that request and tests prerequisites for the selected step. Reference matches alone cannot authorize guidance. Candidate sufficiency is 1 with case facts alone and 2 with eligible operational context after the item cap. The current reference KB cannot establish the applicability required for level 3. The candidate records checks for evaluation in private export files.

### A9. Security of NetSeer itself
- **Auth:** Argon2id. Password policy per **NIST SP 800-63B-4**: at least 15 characters, checked against a common/breached-password blocklist, not equal to the username, no composition rules. Lockout: 5 failures → 5-minute lock, with a generic error message.
- **Sessions:** random token, HttpOnly + SameSite (+ Secure behind TLS) cookie, server-side row, **10-minute session** from sign-in with a countdown in the top bar and an **Extend (+10 min)** button (browsing does not extend it; at most 60 min ahead). Logout deletes the row and redirects to `/login`. **Auto-logout toggle** (Settings > Accounts, admin, both accounts, audited): off = no countdown, and a session still ends **12 h** after sign-in.
- **RBAC:** Admin (view and manage) vs User (view only), enforced server-side on every route.
- **Further controls:** audit log (logins, logouts, failed logins and session expiry with client **IP and MAC**, setup, uploads, analysis success/failure, live start/stop, setting and API-key changes). The MAC comes from the server's neighbour (ARP) table, so it is known only for clients on the same LAN; otherwise it is stored as unknown; pcap validation (magic bytes, size cap); unprivileged services; API keys encrypted at rest (Fernet); Nginx TLS, bound to the LAN, rate-limited.
- **Live-mode privilege:** the web app never runs as root. Packet capture runs in a systemd unit with only `CAP_NET_RAW`/`CAP_NET_ADMIN`, started through a narrow sudoers/polkit rule (A13). The live **discovery scan** runs in a second unit `netseer-scan@<LAN NIC>` with only `CAP_NET_RAW`/`CAP_NET_ADMIN`, started through the same narrow sudoers rule.
- **Mapping:** ISO/IEC 27001:2022 Annex A (A.5.15, A.5.17, A.8.2, A.8.5, A.8.15, A.8.20, A.8.24, A.8.26, A.8.28) and OWASP ASVS 5.0.
- **Privacy:** VirusTotal, AbuseIPDB and the cloud LLM are opt-in, use the user's own key, look up external IPs only, and are cached. TI lookups run after an offline analysis, a live stop or a live Reprocess, for at most 20 uncached IPs per run, never during capture; and **on demand** when any signed-in user opens an External source pop-up on Devices: that one IP, only its uncached sources, also during a live capture (the capture is not touched), one VirusTotal call at a time with the 15 s gap shared with the batch run. The MAC vendor fallback (maclookup.app, no key, on by default, can be switched off) sends only the 6-hex-digit OUI of a non-randomised MAC, which names the maker, not the device.

### A10. Dashboard pages (fills "Home: ?")
| Page | Content |
|---|---|
| Login | Username and password. On first launch (no admin yet) it shows **Create administrator** instead (A12) |
| Home | Current analysis card (name, status, events, alerts, total traffic in the Data Representation unit, cases, devices; the alerts, cases and devices counts link to their pages, and a **Cases by band** bar beside them links each band count to the filtered Cases page) on top, then **Cases Need Review** and its steps (A7) beside **Case status** and **Top 10 Devices at Risk** (up to 10 eligible devices ordered by P(d) as specified in A5.4), then the **Traffic Volume** line chart (amount per bin in the Data Representation unit; time-axis bin set in a pop-up from a small gear button at the bottom left of the chart: whole number 1–1000 plus seconds/minutes/hours, Apply/Reset; y-axis fixed; traffic is stored in 5 s steps, so a bin is rounded up to a multiple of 5 s (up to 1000 h) and the pop-up says so; at most 2,500 points; when the bins need more than 8 px each the chart scrolls sideways: the canvas stays at card width, so the y-axis stays in view, and the scrollbar moves the visible time window. Every analysis opens at the newest data (right); a running live session also follows it unless scrolled back. Live sessions default to 1-minute bins. Legend and gear stay fixed; x-axis time in UTC as HH:MM for whole-minute bins, else HH:MM:SS; one view, stacked lines: INT>INT purple, INT>EXT blue, EXT>INT orange; split by packet direction, flows spread evenly over their duration so small bins are estimates, link-local/multicast/broadcast counts as LAN, EXT>EXT not shown), and **What was found** (cases per alert class). **Case status** shows how many of the analysis's cases are New, Reviewed and Closed; each number links to the Cases page filtered to that status. All of it is written by code, without the LLM |
| Network | Order: **Traffic Source** and Analyses first, then **Protocols** and **Traffic Volume** for the selected analysis. **Traffic Source** card: two tabs, **Offline** and **Live** (opens on Live while a live session is open, else Offline). Offline: the Session list offers New session (required Session Name, field flashes red if empty) or Add to: <session>. Live: **Mirror port** and **LAN port** pickers listing the detected network cards; Open live session with a wrong choice shows a pop-up and opens nothing: same card for both, or LAN port without an IPv4 address; a Mirror port with an IPv4 address gives a warning with **Continue** or **Cancel**; a missing link is not wrong, the session waits for it. Offline also has one-file-at-a-time upload (file picker or drag and drop; Upload on a file over the size limit shows a "File too large" pop-up and sends nothing) into a **session**, live NIC status and stall messages, **analyses browser** beside Traffic Source on wide screens and stacked on narrow screens. The table frame scrolls vertically up to a responsive 200–320 px cap and keeps its header visible. The columns are ID, Name, Mode and Created (UTC). Clicking a row opens a pop-up with its details (also status with live message or progress, files with size, Process time (start to finish without the queue wait; counts up every second while an offline run is in progress; "–" for live sessions, queued runs and runs that did not finish), events and alerts) and actions (open, rename, files, Info, re-analyse or live **Reprocess** (if another analysis is already queued or running, a pop-up names it and offers **Queue** or **Cancel**; runs go one at a time), admin **note** (fixed-size box that scrolls), admin **Export eve.json** (finished analyses only; written to the audit log), delete as admin; while a session or file is being deleted, a pop-up without a Cancel button asks the user not to refresh or close the page), **Stop** a queued/running analysis (admin; kills Suricata, clears its results, keeps the capture; status `stopped`, can be re-analysed). Traffic Volume uses the same chart as Home. The Protocols card holds three horizontal bar charts side by side (stacked on narrow screens), **Protocol** (transport: TCP, UDP, ICMP…), **App protocol** (Suricata app_proto; missing or failed = unknown) and **Destination port** (protocol + port, e.g. TCP 6881; sessions analysed before 2026-12-27 need a re-analysis to show it), for the whole network (each flow with a LAN end counted once), in the Data Representation unit (bits/bytes/packets), the 7 largest + Other (on Destination port labelled "Other (N ports)", the number of ports grouped in it), each bar labelled with its name and share %, tooltip with share and flows |
| Alerts | Two tabs: **Alerts** (opens first: filters, then the paginated alert table) and **Overview**. The **Overview** tab contains **Packets per *x* minutes** and **alerts per *x* minutes** charts side by side, each with its own gear pop-up for the time-axis bin (1–1000 s/min/h, rounded up to whole minutes because both are stored per minute; up to 1000 h); like Traffic Volume, a chart whose bins need more than 8 px each scrolls sideways on its own, with the y-axis and gear fixed and the same opening position and live default, **top 5 devices by alerts** (sent, received, total), **alert mix** chart (A5.5), **Top targeted ports** (bars of the 10 protocol + destination port pairs with the most alerts; alerts without a port are skipped), **Rarest signatures** (the 10 signatures with the fewest alerts, each SID linking to its alerts; rare does not mean dangerous). The alert table shows Alert ID, Time (UTC), **Signature**, Source (:port), Destination (:port), Proto, Class, Severity (**Severity** = Suricata priority as a colored chip High, Medium, Low, Info, which is not a risk band; ET `signature_severity` is kept as evidence and in the raw JSON, not shown as a column). The **Filters** frame is open by default and can be collapsed. It supports (search, source and destination as exact IP, prefix or CIDR, SID, port on either side, UTC time range, and tick boxes for severity, direction, proto and class; ticked values in one group are OR-ed, groups are AND-ed; active filters show as removable chips and invalid typed values are ignored with a note); clicking a row opens a **pop-up** with structured alert details (signature, SID, direction, connection, MITRE when present) and the raw eve.json record with a Copy button. Slow in-app GET navigation to any page shows **Loading page**. **Cancel** or Escape stops the pending browser navigation and keeps the current page and its state |
| Cases | **Case status** (the same three counts as Home, always for the whole analysis, not the active filters) beside the page title. Two tabs: **Cases** (opens first) and **Findings**. **Findings** tab: band, host, role, category, signatures (number of different ones), peers, cases, span; sorted by band, then signatures, then newest first; a row expands to its reason and its linked cases; at most 10 rows per page, with **Previous** / **Next** only when there are more than 10; the tab is hidden when there are none. **Cases** tab: the case table (Case ID, band, score, title, rule, hosts, span, alerts, status) beside a **preview** of the selected case: band, score, source, destination, first and last alert, rule, First check, **Open case** and **Explain with AI**. Clicking a row selects it; its title opens the case. On narrow screens there is no preview and a row opens the case. Case detail starts with **What was seen** (A7), First check and the timeline, above the evidence tables; the AI explanation, score breakdown and review status sit beside them, or below them on narrow screens. Jump links lead to Timeline, Why this score, Alert groups, and Raw alerts. **How this works** (this page only) opens a dialog with the rules that fired, how they work, this case's values, and a link and quote per source. The page intro shows how many "invalid checksum" alerts were left out. A case with a multi-tactic flag also shows **ATT&CK tactic progression (order observed)** after the timeline (A4), and says so when the case is outside the flag's time window. **Attack → Victim** pairs (source → destination IPs as Suricata saw them, with device name/type or "outside the LAN", alerts, main signature; top 10), timeline, alert groups, score breakdown (A5.3), linked raw alerts. **Review status** (2026-12-28): any signed-in user marks a case New (default), Reviewed or Closed on its page, with an optional note of up to 1000 characters (fixed-size box that scrolls); the Cases table shows and filters it. Alerts that join a Reviewed or Closed case later show as "+n new". Status never changes score, band or order; it only decides which cases Home lists under **Cases Need Review** (A7). It survives live rebuilds and re-analysis, because it is stored by analysis, source, destination and first alert time (`case_reviews`), not by case id |
| Devices | Four tabs: **Devices** (opens first), **Map**, **Networks** and **External sources**. A link to a section (`#inventory`, `#map`, `#networks`, `#external`) opens its tab. The map (arrows on red alert links point from the alert's sender to its receiver, and a host's details say whether it sent alerts, received them or both; the sender is only where the packet came from, not necessarily the attacker) has its own tab. The **Devices** tab is the internal inventory, **one row per MAC**: internal IPs sharing a MAC (a router on two subnets, a host's IPv4 + IPv6, a new DHCP lease) are listed in one row, unless the MAC carries 3 or more IPv4 addresses (a router forwarding other hosts' traffic, A3); risk is the highest, Data the sum, and a type change in the row applies to all its addresses; data stays per IP (schema, A14) (IP, MAC/vendor, hostname, services (at most 50 listed per device, then a count of the rest; a longer list puts identified services first; a row shows them on one line, with "+n more" opening the rest), **Data** (the device's traffic volume in the Data Representation unit, sortable), type (with a **Randomized MAC** note when the MAC is locally administered; the type itself is unchanged), risk %), device-type editor; clicking a device row opens a pop-up for its highest-risk IP (details, the other IPs with the **Same MAC**, data volume, type change for the Admin, risk, first/last seen, Protocol and App protocol pies for that device, the cases that involve it, links to its alerts from/to and cases); the attribution prompt appears after each offline analysis and for new devices in live mode (it opens by itself on the **Devices** tab only; its button is on every tab). **External sources** table: every IP outside the LAN CIDRs seen in the analysis (hostname from DNS/TLS SNI/HTTP host, direction, first/last seen, flows, bytes, alerts, ports, internal peers); clicking a row opens a pop-up with the same fields, a link to its alerts and its **Reputation** (AbuseIPDB confidence/reports/country, VirusTotal malicious of engines): read from the TI cache, else looked up there and then (A9). Clicking a **Networks** row opens a pop-up with its confidence, VLAN, gateway and MAC, host count with up to 10 sample hosts, and every evidence line |
| AI | Case picker, Prompt Maker buttons, and a jump link to the saved explanations when available. The explanation is on the left; **First check** and **Prompt** are on the right, or below it on narrow screens. The page includes a toggleable **Prompt** section (exact prompt for the selected button, read-only text box, Copy button; does not run the LLM), verifier badge, regenerate, **progress %** while generating (an estimate from the last 10 timed runs, held at 95% until done), **Stop** (the stream to Ollama is closed, nothing is saved), **Clear saved explanations** of the analysis (admin, confirm, audited) |
| Information | **Admin only.** Opens on the **NetSeer details** tab (first button; hostname, OS, CPU, up since, Suricata/Ollama versions, database size, CPU %, load, memory and disk as used of total with %, the highest temperature from hwmon, which expands to every sensor, refreshed every 5 s, and the network cards with link state (shown once: "link up" or "no link"), MAC and addresses) and system logs in two tabs: **Account activity** (login, logout, failed login, lockout, session expiry, account changes, with time, IP and MAC) and **Process log** (upload, analysis succeeded/failed with reason, attribution, rename, delete). The tabs look like those on Cases. Each log tab has a **Clear log** button (confirm); one entry recording who cleared how many is kept. Not scoped to the selected analysis |
| Evaluation | **Admin only**, read-only, for the FYP. Two sections. **Saved AI explanations** (live): every case explanation saved in the database, scored when the page loads, with its case link, question, model, keyword score, missing facts, target result, verifier flags and time; above it, the mean score per model. Unusable replies score 0; a row that cannot be scored is shown as such and left out of the means. It covers different cases and questions and always uses retrieval, so it does not compare models or show the effect of retrieval. **Controlled comparison:** compares AI explanations with retrieval (RAG-R3) and without it (RAG-R0) on the same cases. One row per model and version: mean and median keyword score (0.00–1.00), replies at or above the 0.80 target, median response time, verifier flags and unusable replies; then the mean per severity band, and better / same / worse per case with the no-degradation rate. Shows the number of cases, the question asked and the scoring date. States that the score measures completeness, not correctness, always visible; the rest of **How to read this**, including that 0.80 is a project target set after the first run, is collapsed by default. Reads `evaluation.json` beside the database, written by `python -m netseer.eval.scoring_cases compare`. Empty state: "No evaluation yet" with that command. Never starts a model run and shows no explanation text. Per-case scores appear only for saved explanations, not for the controlled comparison, whose cases are rated blind. |
| Settings | Four tabs for the administrator, on the server (`/settings?tab=`, default General): **General** (left: NetSeer configuration, A15, under Capture and Detection; right: Display with the traffic unit, and Theme, **White** default / **Black**), **Accounts** (create/reset/delete the one User, auto-logout), **AI & keys** (left: local or cloud LLM; right: API keys), **Maintenance** (Suricata rules and knowledge base, MAC vendor list, then **Detonate**, A12, last). Saving returns to the same tab. The User sees only Theme, without tabs. Choosing the cloud LLM without a model or that provider's key keeps the local LLM and says so |

Card padding and spacing are 16 px. Adjacent cards align at the top and use their content height. Line and protocol charts use a responsive 180–240 px chart area. The Devices map uses a 320–440 px desktop range and a 240–320 px narrow-screen range, with an Expand control. Preview tables use bounded scrolling and primary paginated tables keep their controls adjacent. See [dashboard layout standards](UI-STANDARDS.md).

Every table column head shows what it holds as a tooltip. The account name and **Log out** are in the top bar. The left panel is fixed to the screen height (only its links scroll on short screens) and is a narrow icon rail by default on every screen size. It opens over the page, without moving it, when the pointer rests on it or keyboard focus enters it. Clicking or tapping **NetSeer** keeps it open until it is clicked again, the user clicks outside it, presses Escape or opens another page; this is not remembered. Every page except Login, Information and Settings is scoped to the **selected analysis** (selector in the header). Frontend: Jinja2 + vanilla JS + Chart.js (+ Cytoscape.js for the network map), served locally. No build step. Every table shows 20 rows with **Show all / Hide** (the Findings table shows 10 with Previous / Next, owner 2026-12-27), sorts by clicking a column head and has a **Reset** button; every search box is a type-or-pick list of values from the data.

Home offers **Generate PDF Report** when an analysis is selected. The one-page A4 download follows the network report sample layout and uses a snapshot of the selected analysis at export time. It shows the UTC reporting period, counts, recorded traffic and capture warnings, up to five at-risk devices ranked by device risk, up to five cases ranked by band then score, and transport and application protocol shares by observed bytes. Live results are current through the latest committed update. The export uses existing case scores and device risk and requires no model call.

Case Detail and AI show a **First check** based on the case's linked alerts. Home shows **Cases Need Review** instead. The PDF uses the first case in the summary case order. When there is no eligible case, the analysis-level check points to its recorded alerts when available. The check explains what to compare and what to check on the device if the activity cannot be explained. Saved model explanations, flags and evidence remain available from the AI page. An open raw alert drawer or model details panel pauses live refresh.

### A11. Report alignment
Done in report revision 2 (`report/REVISION-NOTES.md`):
- hybrid risk model (§2.3.4, §4.4.6, Tables 4.4–4.7)
- hardware (256 GB SATA, 16–24 GB RAM)
- 15-character passwords
- first-launch setup and two-account cap
- real-time mode in scope
- network selection, analyses browser and alert mix
- the sources of each rule, in the case page's How this works dialog (A10)

Still open: fill Table 4.12 statuses and the Table 4.13 numbers after building; add the screenshots (including `12-setup.png` and `13-network-live.png`).

### A12. Accounts & first launch
- **First launch:** if no admin exists, every route redirects to `/setup`, which creates the administrator (same password policy). Once an admin exists, `/setup` returns 404.
- **Two accounts maximum:** exactly one Admin and at most one User. Enforce it in code and with a `UNIQUE` index on `users.role`.
- Only the Admin can create, reset or delete the User. The Admin account can't be deleted from the UI.
- **Logout** invalidates the session and redirects to `/login`.
- Theme preference is stored per account.
- **Detonate (factory reset):** the Admin can wipe every analysis with its stored pcap/eve files, both accounts, settings, API keys and logs, returning NetSeer to first launch. Needs the Admin password and the typed word DETONATE; refused while an analysis runs. One audit entry (`netseer_detonated`, with IP/MAC) is kept.

### A13. Analyses & network selection
- **Analysis** = one stored unit of work with: id, name, mode (`offline` | `live`), status, timestamps, files or interfaces, and counts.
  - Auto names: `Offline — <first file> (+N) — <YYYY-MM-DD HH:MM>`, `Live — <mirror NIC> — <start time>`. Users can rename; the admin can delete.
- **Network selection:** if no analysis is selected, the Network page asks for the mode.
- **Offline flow:**
  1. Upload **one** pcap/pcapng at a time, picked or dropped on the upload form (a drop only selects the file; several files or a folder are refused) (validated: a real pcap/pcapng file header, not only the magic bytes, and a **SHA-256 not already stored** in any analysis, so each capture is kept once) into a **session**: a new one or an existing offline session. "Analyse after upload" keeps its last state in the browser. The admin can **delete any file** of a session: its results are cleared and it waits as `pending` for Analyse; deleting the last file deletes the session.
  2. All files of a session are **merged into one analysis** in time order (`mergecap`), so adding files makes a longer analysis. "Analyse after upload" can be turned off to collect several files first (status `pending`), then **Analyse**. One session holds at most **52 GB** of pcap in total; an upload that would go over is refused before any data is sent, and the earlier files stay.
  3. Files stream straight to disk (status `uploading`), then run Suricata offline, then ACP 1–7. A progress bar shows each stage (upload %, merging, loading rules, reading capture %, processing %).
  4. Show the **Device Attribution** prompt.
  5. Results are stored locally under `src/database/pcaps/<id>/` and `src/database/eves/<id>/` and stay browsable. The merged capture is deleted after a successful run; the original files are kept. A capture that ends mid-packet (recording cut off) is analysed up to the cut and flagged with a note; a capture Suricata cannot open fails the analysis. The Admin can **Re-analyse** a stored analysis without uploading again.
- **eve.json import (offline):** instead of a capture, the admin can upload **one** Suricata `eve.json` (a `.json` file) as its own **new** session; it is never mixed with captures or a second eve.json. The first line must be a JSON object with `event_type` and `timestamp`; the size cap and SHA-256 duplicate check apply. Merge and Suricata are skipped, then ACP 1–7 run as usual. The original is kept in `pcaps/<id>/` and hard-linked into `eves/<id>/`, so Stop and Re-analyse never remove it. Unreadable lines are skipped and counted in a note; a record with the wrong structure fails the run. The alerts depend on the rules and HOME_NET of the sensor that wrote the file. Imported sessions are not used for the report's evaluation numbers unless the owner decides so.
- **Real-time flow:**
  1. The user picks the **mirror NIC** (connected to the switch's SPAN port, no IP, promiscuous) and the **LAN NIC** (dashboard access). Interfaces are listed from `/sys/class/net` with their carrier state.
  2. The session **stalls** through states `waiting_interfaces` (both links must be up) → `waiting_traffic` (the mirror's rx packet counter must increase) → `ready` (user confirms) → `running` → `stopped`.
  3. In `running`: the systemd unit `netseer-live@<mirror>` runs Suricata in af-packet mode, writing to `src/database/eves/<id>/`. A tailer reads eve.json from a checkpointed byte offset (half-written lines wait; a new inode or shorter file restarts at 0). Every *live processing interval* the new lines go through ACP 1–2, network discovery and alert links (A17) are refreshed, and ACP 3–6 is rebuilt for the session; a case keeps its id while its first alert stays the same, so its saved explanations survive. Newly seen devices raise the attribution banner and modal. While the selected analysis is a running live session, every page shows **Update in N s** in the top bar and updates in place after each live processing interval (no page reload: counts, tables, charts and the network map change where they are; a failed update is skipped and tried again at the next interval; the AI page reloads once when its case, result or job state changes, and any page reloads once when the session has stopped); the count pauses while a pop-up is open, a field has focus, text is selected, an explanation is generating or the tab is hidden. If links drop while running and come back, capture carries on without a new confirm. When a session first reaches `running`, NetSeer runs one **discovery scan** from the LAN NIC (setting `live_discovery_scan`, default on): `arp-scan` over the NIC's subnet, then `nmap -sS --top-ports 100` on the hosts found. Found hosts become devices (MAC, vendor, open ports as services). Alerts on flows NetSeer started during the scan (plus 30 s) are dropped. This is NetSeer's only active traffic; everything else stays passive. A scan that cannot start is logged (`live_scan_error`) and the session carries on.
  4. **Every live session (start → stop) is its own analysis record**, even on the same network.
  5. **Reprocess** (admin, stopped or failed session): rebuilds alerts, devices, groups, cases and scores from the stored eve.json and keeps device types. Suricata does not run, so no new detections appear; saved AI explanations are replaced. It cannot be stopped; a failed or interrupted run can be retried.
- If a link drops while running, the session returns to `waiting_interfaces` and shows a banner. Data collected so far is kept.
- **Stopping NetSeer stops everything it started.** On shutdown (`./stopnetseer.sh`, Ctrl-C) every open live session is stopped as if Stop was pressed (unit stopped, remaining eve.json read, status `stopped`). A session left open by a crash is closed the same way at the next start; it never resumes silently. Offline tools (Suricata, mergecap, tcpdump) run under `setpriv --pdeathsig TERM`, so they end even when the app is killed.

### A14. Device attribution
Seven types, shown as evidence. The values are not used in any score (A5.2):

| Type | Value |
|---|---|
| Server/NAS | 9 |
| Network device (router/switch/AP) | 8 |
| Workstation/Laptop | 6 |
| Phone/Tablet | 5 |
| IoT (printer/CCTV/smart device) | 5 |
| Guest device | 3 |
| Unknown (default) | 5 |

Attribution is asked after each offline analysis and for each new device in live mode. It can be changed any time on the Devices page. A change does not alter any score (A5.2).

### A15. NetSeer configuration (Settings, admin only)
Stored in the `settings` table, with defaults from `config/netseer.toml`:

| Setting | Default |
|---|---|
| Live processing interval | 30 s |
| LAN CIDRs | RFC1918 + IPv6 ULA `fc00::/7` (no CGNAT 100.64.0.0/10: Tailscale uses it; no `fe80::/10`: every IPv6 host has one, so devices would double). A **live** session uses its LAN adapter's subnet automatically unless the admin changed this list; offline captures use this list (and may adopt looks-local networks, A17) |
| Detect attacks from inside the LAN | on (EXTERNAL_NET = any, A3); applies to the next analysis or Re-analyse |
| Scan the LAN when a live session starts | on (`live_discovery_scan`, A13: one arp-scan + nmap top 100 TCP ports from the LAN NIC) |
| Ignore NetSeer and Tailscale alerts | off; development only, live sessions (A3); applies to new live events or Reprocess, and shows a "Dev filter on" badge |
| Max pcap upload size | 2048 MB **per file** (any number of files; at most 52 GB per session, fixed in `netseer.toml`; an upload is refused if free disk < 2.5 × its size, or < the new file plus the merged copy of all the session's files) |
| LLM backend and model | local `llama3.2:3b` / cloud: **LLM provider** OpenAI, Claude or DeepSeek (OpenAI-compatible `/chat/completions`), model picked from the provider's list (live `/models` with its key, else built-in: Claude `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`; DeepSeek `deepseek-flash`, `deepseek-v4-pro`); each provider has its own encrypted, write-only key |
| Rules update | "Update Suricata rules" button (`sudo suricata-update`, no arguments allowed by sudoers), then the KB is rebuilt |
| KB rebuild | button |
| MAC vendor list | Wireshark `manuf`, "Update to the latest version" button; shows the list's version date |
| Look up unknown MAC vendors online | on (maclookup.app, OUI only, cached until Detonate, A3) |
| Data Representation | byte; or bit, packet (unit of the Home Traffic Volume chart) |
| Data retention | keep all, or delete analyses older than N days |

The case window (5 h) and every scoring number are fixed by their sources in `src/engine/rules.py`; they are not settings.

### A16. Capture checks (shown as Info under each analysis)
The captures are checked so that gaps in the evidence are visible next to the results. Each finding is stored in `analysis_info` (`kind = 'capture'`, level `info` or `warning`) and listed under the analysis on the Network page.

| Check | Source | Finding |
|---|---|---|
| File facts | `capinfos` per file: link type, snaplen, packets, first/last packet, strict time order | Listed per file |
| Gap between files | First/last packet of the files, sorted by start | Silence > 60 s between two files → "a capture file may be missing" |
| Overlap | Same | Files overlap > 1 s → interleaved in the merge (a duplicate or a second capture point) |
| Duplicate file | SHA-256 in `analysis_files` | The same file uploaded twice |
| Mixed formats | Link type / snaplen differ | Merged as classic pcap; a smaller snaplen cuts packets |
| Time order | `capinfos -o` | Packets out of order inside a file |
| Silent stretch | `packet_stats` | ≥ 5 consecutive minutes inside the capture span with no active flow. Conservative: a minute that no flow spans had no IP packets |
| Capture loss | Suricata's final `stats` event | `tcp.reassembly_gap` > 0 (TCP segments missing: loss or one-sided mirroring); `decoder.invalid` |
| Truncated file | `suricata.log` | Last packet cut off (analysed up to the cut) |
| Imported eve.json | File name ends in `.json` | The `capinfos` checks are skipped and an Info row says so; no flow records → a warning. Silent stretch and capture loss still run |

### A17. Network discovery and network map (Devices page)
**Probable subnets and VLANs.** Each network found is stored in `analysis_info` (`kind = 'network'`) with its evidence and a confidence:
1. **Certain:** 802.1Q VLAN IDs on events (eve `vlan`); a DHCP `subnet_mask` with `routers`.
2. **Strong:** a directed broadcast (an internal destination whose host bits are all 1 for a /16–/30 prefix; special addresses such as 255.255.255.255, multicast, reserved 240/4, loopback and link-local never mark a network); the gateway MAC, meaning the destination MAC of internal→external traffic, whose internal IP is the gateway; an IPv6 **router advertisement** (ICMPv6 type 134) whose source MAC is an IPv4 device: that device is the gateway and the fe80:: source its IPv6 gateway.
3. **Probable:** **ARP**: an address that 3 or more internal hosts ask for ("who has") is the gateway of its /24 (.1 or .254 first, then most askers); Suricata's ARP log is on for this. Then the remaining internal hosts grouped by /24. Adjacent /24s that share a gateway MAC or DHCP mask are merged into the covering prefix.
4. **Looks local, outside the LAN CIDRs:** external /24s with DHCP or broadcast traffic, or with 3 or more hosts offering services to others. These are shown with a hint to add them to the LAN CIDRs (Settings).
   **Auto-adopt:** when the networks outside the LAN CIDRs whose hosts talk among outside networks (looks local, even if DHCP or VLAN evidence also marks them) hold more hosts than the analysis's internal devices (a testbed on public addresses such as UNSW-NB15), NetSeer adopts them as that analysis's LAN (stored per analysis, key `lan_cidrs:<id>`), logs `lan_adopted` and runs the analysis once more with the wider HOME_NET. Adoption happens at most once per analysis; the global LAN CIDRs do not change.

**Network map.** A movable and zoomable graph built with Cytoscape.js (vendored):
- **Nodes:** networks as groups, internal devices coloured by the worst band among their cases (A5.4), the top 40 external sources by alerts then bytes (the rest collapsed into one node), and an Internet node. Broadcast (directed or 255.255.255.255), multicast and unspecified addresses are not hosts and are left out unless they are devices.
- **Gateway order** when signals disagree: DHCP router, gateway MAC, router advertisement, ARP.
- **Edges:** observed communication from `host_links` (flows, bytes, alerts; red when alerts > 0), drawn curved. Outside sources are **hidden by default**; clicking the Internet node shows or hides them. While hidden, a host's links to outside sources merge into one link to the Internet node.
- Layout: **Tree** only (Internet → network → **gateway → its clients**; hosts go straight under the network when no gateway is known; outside sources under Internet). Traffic links are hidden; clicking a host shows its links that carried alerts, clicking empty space hides them. **Hold the right button and drag to pan**; left click selects and shows details; left-dragging a node moves everything under it.

