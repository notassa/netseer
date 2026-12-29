# NetSeer: report rewrite brief

Date: 2026-12-29. System described: NetSeer as built, risk model **A5-2.2**, with the live port-scan fix, CSV export and data retention of 2026-12-29.

This file is the only input an agent needs to rewrite the FYP2 report. It holds the whole NetSeer concept, the current numbers, the sources, and the changes each chapter needs. If the current report text disagrees with this file, **this file is right**.

| Part | Content |
|---|---|
| 1 | Task and rules for the agent |
| 2 | NetSeer in one page |
| 3 | The system as built, in detail |
| 4 | Where each design choice comes from |
| 5 | Limitations to state |
| 6 | Results: what may be reported, and with what context |
| 7 | Changes, chapter by chapter |
| 8 | Figures and screenshots |
| 9 | References |
| 10 | Final checks |
| 11 | Decisions for the owner |

---

# 1. Task and rules

**Task.** Rewrite the report in `report/src/` so it describes the system in Part 3. Most of the work is in Chapter 4 and §2.3.3–2.3.5. The other chapters need smaller changes (Part 7).

## 1.1 Files

| File | Content |
|---|---|
| `report/src/01_front_ch1.txt` | Abstrak, Abstract, Chapter 1 |
| `report/src/02_ch2.txt` | Chapter 2, Literature Review |
| `report/src/03_ch3.txt` | Chapter 3, Methodology |
| `report/src/04_ch4.txt` | Chapter 4, Design and Development |
| `report/src/05_ch5.txt` | Chapter 5, Testing and Evaluation Results |
| `report/src/06_ch6.txt` | Chapter 6, Conclusions |
| `report/src/07_refs.txt` | References (APA 7, alphabetical, one per line) |
| `report/tools/build_report.py` | Builds the .docx from the files above |
| `report/tools/make_assets.py` | Old figure script. It still draws the old model; see Part 8 |

Edit only the `.txt` files, never the `.docx`. Do not change application code.

**Markup** (one item per line; keep it exactly):

```
@front TITLE            front-matter heading
@chapter TITLE          chapter heading
@h2 / @h3               section / subsection
@list … @endlist        numbered or lettered list
@bullets … @endbullets  bullets, each line starts with "- "
@table Caption | 20,30,50      column widths in %, sum 100
Header A | Header B | Header C
cell | cell | cell
@endtable
@matrix Caption         Y/N comparison table (ends with @endtable)
@figure path | Caption | width in inches
@source (Source: …)     line under a figure
@eq formula             equation
```

The character `|` separates cells, so never use it inside a cell.

**Build.** `python report/tools/build_report.py`. Then, on Windows with Word closed on the report: `powershell -NoProfile -ExecutionPolicy Bypass -File report/tools/finalize.ps1`.

## 1.2 Rules that must not be broken

1. **Do not invent anything.** No number, result, quote, source, DOI, feature or test that is not in this file or already verified in the report. If something is missing, write `[TO CONFIRM: …]` and list it at the end of your work.
2. **Every number keeps its run context**: dataset, date, model version, and whether it is a design-day or held-out result (Part 6).
3. **Blank result cells stay blank** until measured. Do not fill them with estimates. Part 6.6 lists what has not been measured.
4. **Keep the label of each design choice** (Part 4): backed, adapted or own choice. Never present an own choice as if a source prescribed it.
5. **Most scoring sources are vendor documentation and rule code**, not peer-reviewed research. Say so once, in §4.4.
6. **Do not describe the old model as current.** Part 7.0 lists the terms that must disappear.
7. Keep chapter numbers, the aim and the three objectives. Section numbers inside a chapter may change; update cross-references if they do.
8. Table and figure numbers must be consecutive and every one must be mentioned in the text.

## 1.3 Wording rules

| Write | Do not write |
|---|---|
| alert volume reduction | false-positive removal |
| possible case; related alerts | confirmed attack, incident (unless quoting a source) |
| the rule matched; the alert indicates | the attacker did |
| checks passed | verified, hallucination-free, hallucination-proof |
| flags unsupported statements that match its rules | prevents hallucination |
| source of the packet | attacker |
| little alert evidence (level Info) | safe |
| retrieved knowledge improves grounding | retrieval guarantees correctness |

Use British spelling, past tense for work done, present tense for how the system works. Use "case", not "incident", for NetSeer's own output. Use short sentences and explain a technical term at first use. Do not use "AI" for ACP: ACP is deterministic and contains no machine learning.

---

# 2. NetSeer in one page

**Problem.** An open-source intrusion detection system such as Suricata is affordable for a small office, but its alerts are written for analysts. A non-expert administrator sees a rule name, two addresses and a number, and cannot tell what happened, how serious it is or what to check first.

**Idea.** NetSeer sits after detection. It does not try to detect better. It organises the alerts Suricata already raised, ranks them by published rules, and explains them in plain language with every statement tied to evidence.

**Pipeline.**

```
capture file ─┐                                  ┌─ knowledge base (rules, ATT&CK, classes, playbooks)
              ├→ Suricata → eve.json → ACP → evidence package → RAG → local LLM → verifier → dashboard
mirror port ──┘                         │
                                        └→ case band, device risk, findings  (no LLM involved)
```

**Four principles.**
1. **Suricata detects.** NetSeer adds one small check of its own, a port-scan check, because Suricata has no port-scan tracker.
2. **ACP decides.** Alert-Context Processing (ACP) is a fixed seven-stage set of rules. The same input always gives the same cases and scores.
3. **The language model only explains.** It never detects, scores, groups or confirms a compromise. The numbers on the dashboard are written by code.
4. **A verifier checks the explanation** against the evidence before it is shown, and shows its flags to the user.

**Users.** Non-expert administrators of small flat networks: small offices, home offices, educational laboratories.

**Where it runs.** One mini PC (Dell OptiPlex 5070 Micro, Intel Core i5-9600T, no GPU) on the local network. Analysis, scoring and the default language model run locally.

**What NetSeer is not.** Not an intrusion detection system, not an intrusion prevention system, not a SIEM and not a machine-learning model.

**Contribution to claim.** The *combination*: deterministic alert processing with traceable, sourced rules, evidence-cited explanations from a small local model, and rule-based checking of those explanations, in one lightweight tool for non-experts. The individual parts are known methods. No source tested this exact combination.

---

# 3. The system as built

## 3.1 Modules

| Module | ACP stage | Path under `netseer/` | Responsibility |
|---|---|---|---|
| Ingest | Input, offline | `src/engine/ingest.py` | Validates captures, merges the files of a session, runs Suricata, tracks progress |
| Live | Input, real-time | `src/engine/live.py` | Interface states, starts and stops the capture service, reads new eve.json lines at each interval |
| Logger | 1, 2 | `src/engine/logger.py`, `oui.py` | Common alert schema, raw record kept, device and network context, port-scan check |
| Contextor | 3, 4, 5 | `src/engine/contextor.py` | Alert groups, cases, multi-tactic flag, case context |
| Linker | 4 (runs after 5, before 6) | `src/engine/linker.py` | Findings: links related cases on one host |
| Rules | – | `src/engine/rules.py` | Every ACP and scoring number with its source |
| Scorer | 6 | `src/engine/scorer.py` | Case band and score, device risk |
| Prompt Maker and RAG | 7 | `ai/prompt_maker.py`, `ai/rag.py`, `ai/confidence.py`, `ai/kb/` | Evidence package, retrieval, coverage score, prompt |
| LLM caller | Interpretation | `ai/llm_caller.py` | Ollama locally, or an optional cloud model with the user's key |
| Verifier | Validation | `ai/verifier.py`, `ai/schemas.py` | Five rule-based checks |
| Web | Presentation | `src/api/`, `web/` | FastAPI, Jinja2, vanilla JavaScript, Chart.js, Cytoscape.js |
| Storage | – | `src/database/` | One SQLite database in WAL mode, capture files, eve.json files |

Software in use: Suricata 8.0.7, Python 3.12, FastAPI 0.156, Jinja2 3.1, Pydantic 2, SQLite 3.45 with FTS5, Ollama 0.40.6, Wireshark tools 4.2 (`mergecap`, `capinfos`), `tcpdump`, `arp-scan`, `nmap`, `mitreattack-python` 6.3, `argon2-cffi`, `cryptography`. **NetSeer does not use tshark or p0f.** Nginx with TLS is planned for deployment, not installed.

## 3.2 Data acquisition

**Two modes, one pipeline.** Each analysis is one stored record with its own name, status, files and results.

**Offline.**
- The administrator uploads PCAP or PCAPNG files one at a time into a session. The file header is validated, and a SHA-256 hash prevents storing the same capture twice. Limits: 2,048 MB per file by default, 52 GB per session.
- The files of a session are merged in time order with `mergecap` and analysed together, so activity that spans files stays connected.
- Alternatively, one Suricata `eve.json` can be imported as its own session. Suricata is then skipped.
- Capture checks are shown beside the results: gaps between files over 60 s, overlaps over 1 s, five or more silent minutes, cut-off files, packets lost in reassembly. They tell the user what the evidence may be missing.

**Real-time.**
- Two network interfaces: the **mirror** interface (switch SPAN port, no IP address, receives copies of the traffic) and the **LAN** interface (dashboard).
- States: waiting for interfaces → waiting for traffic → ready → running → stopped. A dropped link returns the session to waiting and keeps its data.
- Suricata runs in AF_PACKET mode in a separate system service that holds only the packet-capture capabilities. The web application never runs as root.
- Every 30 s (default) NetSeer reads the new eve.json lines from a saved position and rebuilds groups, cases and scores for the session. A case keeps its identifier while its first alert stays the same.
- An optional discovery scan at the start of a session (`arp-scan`, then `nmap` on the 100 most common TCP ports) finds quiet devices. This is the one active step; everything else is passive.
- **Reprocess** rebuilds a stopped session from its stored eve.json without running Suricata again.

**Suricata configuration.**
- Rules: Emerging Threats Open and abuse.ch, updated with `suricata-update`.
- Records used: alert, anomaly, flow, dns, http, tls, dhcp, smb, ssh, fileinfo, mdns, arp, stats, with MAC addresses.
- **Detect attacks from inside the LAN** (default on): `EXTERNAL_NET` is set to `any`. Many rules are written "external → internal", so by default an attacker already inside the LAN never matches them. The cost is more policy alerts.
- Checksum validation is turned off so that captures from hosts with checksum offloading are still inspected.

## 3.3 ACP stage 1: normalisation

Each alert becomes one row with the same fields: time (UTC, ISO 8601), flow ID, source and destination address and port, protocol, application protocol, rule ID (SID), signature, category, class type, priority, rule metadata (signature severity, ATT&CK tactic and technique) and direction. The original JSON record is stored unchanged beside it. Missing values are stored as unknown and never guessed.

Rules in the ET SCAN family are read as class `attempted-recon`, because Emerging Threats files many of them under general classes. The rule's own category stays in the record.

## 3.4 ACP stage 2: preliminary enrichment

- **Network:** direction (internal/external on each side), from the configured local ranges or, in live mode, the LAN interface's subnet.
- **Device:** MAC address, vendor (Wireshark `manuf` list; optional online lookup that sends only the vendor prefix), host name (DHCP, mDNS, DNS), services seen, client and server software from HTTP, TLS and SSH records.
- **Threat intelligence (optional):** AbuseIPDB and VirusTotal for external addresses only, with the user's own keys, cached.
- **Device type:** seven types that the administrator assigns: server/NAS, network device, workstation/laptop, phone/tablet, IoT, guest device, unknown.

All of this is **evidence shown to the user and the model. None of it changes a score.**

**NetSeer's port-scan check.** From flow records: an internal source that contacts **at least 50 different ports, or at least 5 sensitive ports, on one host within one clock minute** over one transport raises an alert.
- SID 9000001, "NETSEER Port scan: N ports probed", class `attempted-recon`, priority 3 (Low), ATT&CK TA0007 / T1046.
- Sensitive ports: 21, 22, 23, 53, 88, 139, 389, 445, 3389, 5900, 5985, 5986, 9389.
- One alert per source, host, transport and minute.
- In live mode the counts carry over between intervals, so a scan that is split across two 30-second intervals is still found (fixed 2026-12-29; before that, live mode could miss it). In live mode N is the number of ports seen when the alert was raised.
- Limit: a scan slower than the threshold is missed. On the CTU design day two sources each reached over 700 UDP ports on one host across the day without raising it.

**Checksum alerts.** Suricata's seven "invalid checksum" alerts (SIDs 2200073–2200079) are stored and visible but left out of groups, cases and scores. Checksum offloading makes valid outgoing packets look invalid at the capture point. The number left out is shown. Limit: a real checksum problem does not raise a case.

## 3.5 ACP stage 3: aggregation

Alerts inside one case with the same **source address, destination address, SID, protocol and destination port** form one alert group. There is no separate time gap. A group stores first and last time, count, a representative alert and every member alert ID.

## 3.6 ACP stage 4: correlation

**Case.** Alerts with the same source and destination address, within **5 hours of the case's first alert**. A later alert starts a new case. The signature does not matter. A case is directional: A→B and B→A are two cases.

**Multi-tactic flag.** One internal host with alerts of Medium severity or higher from **at least 2 rules** covering **at least 3 ATT&CK tactics** within **8 hours**. The order of tactics does not matter. It adds one score of 73 to the device and marks the host's cases. It never merges cases or changes their band. A flagged case also lists its tactics by the time each was first seen, for display only.

**Finding (shared host).** Links cases that have priority 1–2 alerts with:
- the same internal address,
- in the same role (source or destination),
- and the same Suricata category,
- within 5 hours of the first such alert,
- involving at least 2 different peer addresses.

A finding never merges cases and never changes a band, score or case ID. Its band is the highest severity among its own alerts. It means "related alerts on this host", not one attack or one attacker.

**Case title.** The most frequent signature plus the two addresses. One exception: a single-group SSDP case (SID 2019102, UDP 1900) is titled "SSDP discovery requests observed", because that signature shows a discovery pattern and does not prove abuse.

## 3.7 ACP stage 5: case-level enrichment

The case receives its class types, tactics, techniques, device types, host names and threat-intelligence results. Again this is evidence only.

## 3.8 ACP stage 6: risk prioritisation (model A5-2.2)

**Step 1, alert score.**

| Suricata priority | Severity | Score |
|---|---|---|
| 1 | High | 73 |
| 2 | Medium | 47 |
| 3 | Low | 21 |
| 4 or missing | Unscored | none |

The scores are the top of Elastic's ranges for low (0–21), medium (22–47) and high (48–73) severity.

**Step 2, case band and score.** The band is the severity of the most severe alert in the case, and the score is that alert's score. A case with only unscored alerts has the band Note and no score. **No case can be Critical**, because Suricata's highest priority maps to High. Cases are sorted by score, then first time, then ID.

The case stores its breakdown: the deciding alert (ID, SID, priority), its severity and score, the rules that formed the case, and the model version.

**Step 3, device risk.** For one device, take each Suricata rule once, with the highest score that rule produced in the last 30 days. Add one score of 73 if the device has the multi-tactic flag. Sort the scores from highest to lowest and call them s₁, s₂, …:

```
risk(d) = Σₖ ( sₖ / k^1.5 )  ÷  Σₖ₌₁..₁₀₀₀₀ ( 1 / k^1.5 )
```

The divisor is 2.5924. The first score counts fully and each next one counts less, so one noisy device cannot reach the top by volume alone.

| Device level | Range |
|---|---|
| Info | below 20 |
| Low | 20 to below 40 |
| Medium | 40 to below 70 |
| High | 70 to 90 |
| Critical | above 90 |

- The 30 days end at the end of the analysis (offline) or now (live). There is no half-life or time decay.
- Critical is unreachable for a device too, because no input is above 73.
- **Info means little alert evidence, not safe.** A device without a stored score shows Unknown.
- The device table is coloured by this level. The network map is coloured by the worst band among the device's cases. The dashboard shows both values, because a device can be Low while one of its cases is High.

**Worked example (also a unit test).** Scores 70, 45, 21, 21, 21 from five different rules:

| k | sₖ | k^1.5 | sₖ / k^1.5 |
|---|---|---|---|
| 1 | 70 | 1.0000 | 70.0000 |
| 2 | 45 | 2.8284 | 15.9099 |
| 3 | 21 | 5.1962 | 4.0415 |
| 4 | 21 | 8.0000 | 2.6250 |
| 5 | 21 | 11.1803 | 1.8783 |
| Sum | | | 94.4547 |

94.4547 ÷ 2.5924 = **36.44**, level Low. These are Elastic's published example scores. Elastic prints 36.16, which matches dividing by the infinite sum (about 2.612). NetSeer divides by the 10,000-term sum, as Kibana 9.0.0 does (constant 2.5924).

**More values, for a second table or a figure:**

| Rules on the device | Risk | Level |
|---|---|---|
| One High rule (one alert or 1,000 alerts) | 28.16 | Low |
| One Medium rule | 18.13 | Info |
| One Low rule | 8.10 | Info |
| Two High rules | 38.12 | Low |
| Three High rules | 43.53 | Medium |
| One High, two Medium, one Low | 39.07 | Low |

**Example pair of cases, to replace the old Table 4.7:**

| Item | Case A | Case B |
|---|---|---|
| Alerts | 60 alerts of one priority 2 scan rule | 12 alerts: one priority 1 malware rule and eleven priority 3 alerts |
| Deciding alert | priority 2 | priority 1 |
| Band and score | Medium, 47 | High, 73 |
| Why | Volume does not raise the band | One High alert decides |

This pair is an illustration made for this brief, not measured data. Label it "illustrative".

## 3.9 ACP stage 7: evidence package

One JSON object per case. Each fact has an identifier:
- **E1, E2, …** observed facts: alert groups with rule, count, times, addresses and port; hosts with type and name; the deciding alert; band and score; the multi-tactic flag; threat intelligence.
- **K1, K2, …** retrieved knowledge.
- **unknowns[]** an explicit list of what is missing.

Offline cases also receive up to five related network records (flow, HTTP, DNS) from the same capture, each with an E identifier and its eve.json line number. Live cases do not. Limits: 5 hosts, 5 alert groups, 250 characters per knowledge item, 8,500 characters per prompt; network records are dropped first when the prompt is too long.

## 3.10 Retrieval (RAG)

**Knowledge base**, in SQLite, built offline:

| Table | Content | Rows (2026-12-29) |
|---|---|---|
| `kb_rules` | Suricata rule text and metadata | 109,263 |
| `kb_attack` | MITRE ATT&CK Enterprise objects | 765 |
| `kb_mitigates` | Technique → mitigation links | 1,477 |
| `kb_classtype` | Alert classes in plain language | 43 |
| `kb_playbooks` | Short guides for non-experts | 8 |

28,040 rules (26%) carry an ATT&CK tactic or technique. The eight playbooks are PB-SCAN, PB-BRUTE, PB-C2, PB-EXPLOIT, PB-POLICY, PB-DOS, PB-SUSPICIOUS and PB-EXFIL. They are written for this project; no step has its own source.

**Two steps, in order.**
1. **Exact lookup:** SID → rule → ATT&CK technique → mitigation, and class type → plain-language description. No ranking is involved.
2. **BM25** (SQLite FTS5) over the playbooks, using the class types, techniques and signature words as the query. Column weights: tags 5, category 2, title 1, body 1.

At most 3 rules, 3 techniques, 1 mitigation, 2 classes and 2 playbooks. Modes `exact`, `bm25` and `both` exist for evaluation; the application uses `both`. There are no embeddings and no vector database.

**Coverage score, 0–3, before generation.** Each question needs certain kinds of knowledge:

| Question | Needs |
|---|---|
| Explain simply | class description |
| What should I do now? | playbook, mitigation |
| Is this serious? | class description, technique |
| Explain technically | rule, technique |

0 = nothing retrieved; 1 = something, but no needed kind; 2 = some needed kinds; 3 = all needed kinds and every looked-up SID found. Missing kinds become entries in `unknowns[]`. The score says whether the right *kinds* of knowledge are present. It does not say they are relevant or that the explanation is correct.

## 3.11 Prompt and language model

- **Model:** Llama 3.2 3B Instruct (Q4_K_M) through Ollama, CPU only. An optional cloud model (OpenAI, Claude or DeepSeek) needs the user's own key.
- **Settings:** temperature 0.2, context 4,096 tokens, 4 threads, at most 900 output tokens, 300 s limit.
- **Output:** fixed JSON schema: `summary`, `what_happened`, `why_it_matters`, `risk_explanation`, `uncertainty`, `recommended_actions[{action, reason, refs}]`, `claims[{text, refs}]`. At most 250 words and 3 actions.
- **Instructions:** plain language; only the supplied evidence; cite an identifier for every claim and action; do not claim success without evidence; state unknowns; repeat the band and do not recalculate it.
- **Required facts (since 2026-12-28):** `what_happened` must state the case's alert total and the largest group's source, destination, port and rule name.
- **Prompt Maker:** four preset questions as buttons. Only the instruction changes; the case evidence stays the same.
- Explanations run as background jobs and are stored. The key covers the evidence, prompt, model and verifier version, so a change in any of them gives a new explanation.

## 3.12 Verifier (version 3)

| No. | Check | Method |
|---|---|---|
| 1 | Schema | The reply must match the schema; one retry |
| 2 | Citation | Every claim and action cites at least one identifier that exists. An IP address in the text must appear in the cited evidence when that evidence names any address |
| 3 | Entity | IP addresses, ports, SIDs, CVE and ATT&CK identifiers, counts, dates and times must appear in the evidence package |
| 4 | Overclaim | Statements of compromise or success are flagged unless hedged or supported. Extra guard for the SSDP case |
| 5 | Band consistency | A stated severity band must equal the ACP band |

A pass shows "Checks passed"; otherwise the flags are listed beside the explanation. The checks compare text by rules. They do not understand meaning.

**Faithfulness is not a sixth check.** It is a planned measure scored by a human reviewer. No code calculates it.

## 3.13 Output that does not use the language model

- **What was seen** on a case: written by code from the case facts.
- **First check:** the first thing to look at for a case, from its linked alerts.
- **Home overview:** what was found, devices at risk, cases to review and the steps to review them. The steps are adapted from NIST SP 800-61 Rev. 3 (RS.MA-02, RS.MA-03, RS.AN-06, RS.AN-07, RS.MI-01, RS.MI-02, RC.RP-05) and Kersten et al. (2023). The limits and wording are project choices.
- **PDF report:** one A4 page for the selected analysis.

## 3.14 Network discovery and map

NetSeer infers probable networks and gateways and shows the evidence and a confidence for each:

| Confidence | Evidence |
|---|---|
| Certain | 802.1Q VLAN tags; DHCP subnet mask with router |
| Strong | directed broadcast; the MAC address that internal hosts use to reach outside addresses; IPv6 router advertisements |
| Probable | an address that 3 or more hosts ask for by ARP; remaining hosts grouped by /24 |

When a capture's hosts sit outside the configured local ranges (for example UNSW-NB15, which uses public addresses), NetSeer can adopt those networks as the local network for that analysis and runs it once more. The map shows networks, devices, gateways and an Internet node. All thresholds here are project heuristics; their accuracy was not measured.

## 3.15 Dashboard pages

| Page | Content |
|---|---|
| Login / Setup | Sign-in; on first launch, creation of the administrator |
| Home | Counts, Cases Need Review with steps, cases by band, top 10 devices at risk, alerts over time, traffic volume, PDF report |
| Network | Offline and Live tabs, upload into sessions, eve.json import, interface choice, stored analyses, protocols, traffic volume, capture checks |
| Alerts | Filterable alert table with the original record; Overview tab with charts, alert mix, top ports, rarest signatures |
| Cases | Cases tab (table and preview, review status New / Reviewed / Closed) and Findings tab; case page with breakdown and "How this works" with the source of each rule |
| Devices | Inventory with risk level, map, networks, external sources; device types |
| AI | Case picker, four questions, verifier result, explanation with cited evidence, evidence package and exact prompt |
| Information | Administrator only: system details, account activity and process log |
| Evaluation | Administrator only, for this study: keyword scores with and without retrieval, saved explanations |
| Settings | Theme for all; administrator: configuration, accounts, model and keys, rules and knowledge base updates, factory reset |

The **alert mix** chart follows Munir (2014, Ch. 5): the share of alerts per class. It is descriptive, carries a note that shares are not risk, and feeds no score. This is the only remaining use of Munir.

**Roles.** The User role views results, changes the theme, selects an analysis and can request explanations. Uploading, live capture, re-analysis, deleting, accounts and configuration need the administrator.

## 3.16 Database

| Table | Purpose |
|---|---|
| `users`, `sessions`, `login_attempts` | At most one administrator and one user; server-side sessions; lockout |
| `audit_log` | Security-relevant actions with address |
| `settings`, `api_keys` | Configuration; encrypted keys |
| `analyses`, `analysis_files`, `analysis_info` | Analyses, files with SHA-256, capture checks and discovered networks |
| `alerts` | Normalised alerts with the original record |
| `devices`, `external_hosts`, `host_links`, `ip_names`, `ti_cache` | Device inventory, outside hosts, who talked to whom, names, cached reputation |
| `alert_groups`, `cases`, `case_groups` | Groups and cases with rule, band, score, breakdown and evidence package |
| `case_reviews` | Review status and note |
| `findings`, `finding_cases` | Shared-host findings and their linked cases |
| `interpretations` | Explanations with model, evidence hash, output, verifier result, time taken |
| `packet_stats`, `traffic_stats`, `proto_stats` | Counts for charts |

`cases` still has the columns `likelihood` and `impact`, and `devices` has `criticality`. They are left over from the old model, are empty or unused by the scorer, and should not be described.

## 3.17 Security of NetSeer itself

- **Passwords:** at least 15 characters, checked against a list of common passwords, not equal to the username, no composition rules (NIST SP 800-63B-4). Hashed with Argon2id, RFC 9106 low-memory profile (t = 3, p = 4, 64 MiB).
- **Lockout:** 5 failures → 5 minutes, with a generic message.
- **Sessions:** 10 minutes from sign-in. Browsing does not extend it; an Extend button does, up to 60 minutes ahead. The administrator can turn automatic logout off, and a session then ends after 12 hours. This is a **session time limit**, not an idle timeout. Cookie is HttpOnly and SameSite.
- **Access:** two roles, enforced on the server for every route; CSRF tokens; parameterised SQL; two accounts at most.
- **First launch:** the setup page creates the administrator and is then disabled.
- **Keys:** encrypted at rest with Fernet. **The database and captures are not encrypted.**
- **Isolation:** the application is not root; capture and discovery run in separate services with only `CAP_NET_RAW` and `CAP_NET_ADMIN`.
- **Data retention:** a session is deleted 90 days after its last run, with its captures, alerts, cases and explanations. The administrator can change the number (0 = never, otherwise at least 90) or press **Keep** to exempt a session. Busy, open and not yet analysed sessions are never deleted. Every deletion is logged. **Source:** CIS Controls v8.1, Safeguard 8.10, "Retain audit logs across enterprise assets for a minimum of 90 days". CIS gives a minimum for audit logs, in Implementation Groups 2 and 3. Applying it to whole sessions, and deleting at that point, are NetSeer's own choices.
- **CSV export:** the Cases page exports the filtered cases. Cells that a spreadsheet would run as a formula are neutralised.
- **Privacy:** local model by default. Cloud model and threat intelligence are opt-in and send data to outside services only then.
- **Planned, not done:** Nginx with TLS, LAN-only deployment acceptance, OWASP ASVS checklist review.

---

# 4. Where each design choice comes from

Labels: **Backed** = the source says it and NetSeer does the same. **Adapted** = the source supports the idea and NetSeer changed something that matters. **Own choice** = no source in the project.

## 4.1 ACP and scoring

| Design | Label | Source | What to say about the difference |
|---|---|---|---|
| Case = same source and destination | Adapted | Microsoft (n.d.-b): group when all entities match, "recommended setting" | Sentinel groups alerts of one analytics rule; NetSeer groups across rules |
| 5-hour case window | Adapted | Microsoft (n.d.-c): default 5 hours after the first alert | Valeur et al. (2004) used **120 s** for the same attacker and target. The right window was not tested |
| Group key inside a case | Own choice | – | Same five fields identify a repeated alert |
| Multi-tactic flag: 2 rules, 3 tactics, Medium+, 8 h | Adapted | Elastic (n.d.-c) | Elastic raises an alert; NetSeer adds one score of 73 to the device |
| Finding: shared host | Adapted | Debar & Wespi (2001), situations; Valeur et al. (2004), attack focus | NetSeer uses category, internal addresses, priority 1–2 and 2 peers |
| Finding band = highest of its alerts | Backed | Microsoft (n.d.-a) | Debar & Wespi add severities up instead |
| Port-scan check | Backed | Elastic (n.d.-d): 50 ports or 5 sensitive ports in one minute | NetSeer uses clock minutes and rates it Low |
| Checksum alerts left out | Own choice, reason backed | Wireshark Foundation (n.d.); OISF (n.d.) | Sources explain offloading; leaving alerts out is NetSeer's decision |
| Priority 1/2/3 → High/Medium/Low | Backed | Security Onion Solutions (n.d.) | – |
| Scores 73/47/21 | Backed | Elastic (n.d.-b) | Top of each severity range |
| Case band = most severe alert | Backed | Microsoft (n.d.-a) | A product convention. It was not shown to rank best |
| Device risk formula, exponent 1.5, 10,000 terms | Backed | Elastic (n.d.-a); Elastic (2025) | Kibana's `main` branch now defaults to 500; the example would give 37.44 |
| **Each rule counts once** | Adapted | Uetz et al. (2026) as motivation | Elastic counts every alert. See the note below |
| 30-day look-back | Backed | Elastic (n.d.-a) | – |
| Levels 20/40/70/90 | Adapted | Elastic (n.d.-a) for numbers, OCSF (n.d.) for names | Made for counting every alert; not recalibrated |
| No asset criticality | Own choice | – | Elastic has weights, but no published mapping fits NetSeer's device types |

**Note on rule variety.** Do not write that rule variety ranks alerts better than severity without the limits. Uetz et al. (2026), Table 4, AUROC with a one-hour window:

| | AIT-ADS | SOCBED | APT29 | Mean, 3 Suricata datasets | Mean, all 8 datasets |
|---|---|---|---|---|---|
| Severity | 0.81 | 1.00 | 0.50 | 0.77 | 0.72 |
| Rule variety | 0.96 | 0.69 | 0.53 | 0.73 | 0.87 |

So variety wins over all eight datasets but not on average on the Suricata ones. The paper also scored alerts over windows of up to one day, while NetSeer scores devices over 30 days. Their optimised combinations reached 0.92. The paper is a preprint.

## 4.2 RAG, explanation and verifier

| Design | Label | Source or reason |
|---|---|---|
| Retrieval to ground explanations | Backed | Alhuzali (2025); Cadet et al. (2026); Zhang et al. (2026) |
| Exact lookup, then BM25 | Backed as a method | Manning et al. (2008) for ranked retrieval |
| BM25 weights, item limits, 250-character cut | Own choice | Set to fit a 4,096-token window |
| Playbooks | Own choice | Project-written. NIST SP 800-61 Rev. 3 is a general profile, not a step list |
| One mitigation, lowest ID | Own choice | A known weakness (Part 5) |
| Coverage score 0–3 | Own choice | Joren et al. (2025) support judging sufficiency, not this scale |
| Claims with citations | Backed | Gao et al. (2023) |
| Verifier checks 1–5 | Own choice | Rule-based text checks |
| Model, temperature, reply length | Own choice | CPU-only hardware; no comparison was made |

## 4.3 Evaluation measures

| Measure | Label | Source |
|---|---|---|
| Volume reduction | Adapted | Landauer et al. (2022) |
| Pairwise precision and recall for grouping | Adapted | Binette et al. (2024), from entity resolution |
| Risk score against labels, AUROC | Backed | Uetz et al. (2026); Fawcett (2006) |
| Precision@k, recall@k | Backed | Manning et al. (2008) |
| Faithfulness | Backed | Es et al. (2024) |
| Correctness, completeness | Backed | Ru et al. (2024) |
| Citation precision | Adapted | Gao et al. (2023) |
| Keyword score | Adapted | Pradeep et al. (2025) match by meaning; NetSeer matches exact text |
| With and without retrieval | Backed | Islam & Saha (2026) |
| No-degradation rate | Backed | Cao et al. (2026) |
| Mutation score | Adapted | Jia & Harman (2011), from software testing |
| Expert rating, 0–4 | Adapted | Jüttner & Buchmann (2025) use 7 dimensions; NetSeer uses 3 |
| Usability | Backed | Brooke (1996) for SUS; Lewis (2018) for 68 as an average score |
| 0.80 keyword target | Own choice | Set after the first results; Sarmah et al. (2024) support choosing a threshold, not this value |

## 4.4 Security

| Design | Label | Source |
|---|---|---|
| Password length, blocklist, no composition rules | Backed | Temoshok et al. (2025), NIST SP 800-63B-4 |
| 90-day data retention | Adapted | Center for Internet Security (n.d.), Safeguard 8.10: a minimum for audit logs. NetSeer applies it to whole sessions and deletes after it |
| Argon2id and its parameters | Backed | Biryukov et al. (2021), RFC 9106 |
| Lockout after 5 failures for 5 minutes | Own choice | NIST asks for rate limiting; the numbers are the project's |
| Control mapping | Backed | ISO/IEC 27001:2022 Annex A; OWASP ASVS 5.0 |
| Capture-check and network-discovery thresholds | Own choice | Engineering limits |

---

# 5. Limitations to state

Put these in a table in Chapter 4 or §6.2, in plain words. Do not soften them.

1. **Case severity uses rule priority only.** On UNSW-NB15 the case score ranked attacker cases no better than chance (AUROC 0.50). On the CTU held-out day all 632 Medium cases share the score 47, so the model does not order them.
2. **Most rules are High.** In the knowledge base, 80,826 of 98,316 rules with a known class (82%) belong to a priority 1 class. This counts rules, not alerts.
3. **Harmless policy alerts can fill the High band.** Suricata gives class `policy-violation` priority 1. On UNSW-NB15, BitTorrent alerts of that class decide all 592 High cases without an attacker. On the CTU held-out day, all five benign High cases were Dropbox alerts of that class. Lowering the class was tested on copies but not built, because it was chosen after seeing the data and also affects ransomware and phishing rules.
4. **Device level cut-offs are not calibrated.** Medium needs three High rules, High would need 250 different High rules, and Critical cannot be reached. Long activity from one rule, such as brute force, stays Low.
5. **The 5-hour window was not tested** against other values.
6. **Grouping correctness is unknown.** Volume reduction is measured; false merges and splits are not. That needs independently labelled episodes.
7. **The verifier misses errors of meaning.** In a trial it caught 0 of 5 citations that exist but do not support the claim, 0 of 5 reversed meanings and 10 of 20 overclaims.
8. **The keyword score measures completeness only.** Both variants already receive the facts it counts. It does not show that retrieval improves correctness.
9. **The coverage score and the playbooks have not been reviewed** by an expert.
10. **Only one mitigation is shown per technique**, the one with the lowest ID. For brute force (T1110) that is "User Account Management", so "Multi-factor Authentication" is never shown.
11. **Coverage depends on Suricata and on the capture point.** NetSeer cannot explain what no rule matched or what the mirror port did not carry.
12. **The port-scan check misses slow scans.**
13. **Few devices and few captures.** The CTU days share the same devices. The 20 February day has now informed several decisions and is no longer unseen data.
14. **One reviewer.** With one lecturer, agreement between raters cannot be measured.
15. **Preprints.** Uetz, Islam & Saha, Sarmah, Jüttner & Buchmann and Binette are cited as arXiv papers.
16. **The ATT&CK version in the knowledge base was not recorded.** Write "[TO CONFIRM: ATT&CK version]" or leave the version out.

---

# 6. Results that may be reported

Percentages marked † were calculated for this brief from the counts beside them.

## 6.1 Datasets

| Dataset | Role | Notes |
|---|---|---|
| CTU-SME-11, 22 Feb 2023 | Design day | Rules were developed on it. Never call its results accuracy |
| CTU-SME-11, 20 Feb 2023 | Held-out day | Opened after the rules were fixed. Same four devices |
| UNSW-NB15 | Preliminary | Labels list attacks only. A case without a label is "no labelled attack", not a proven false alarm |
| AIT Log Data Set V2.1, russellmitchell webserver capture | Descriptive baseline and stress test | No device or case labels for this capture |

CTU labels apply to flows. A case is malicious when more than half of its alerts carry a malicious label. Malicious flows here mostly mean unexpected traffic at a honeypot, not a confirmed compromise. The matching slack (5 s before, 65 s after) and the majority rule are project choices.

## 6.2 Alert processing

Model A5-2.0 on stored alerts. A5-2.1 and A5-2.2 did not change groups, cases, bands or case scores, so these stay valid for the current model.

| Capture | Alerts | Groups | Cases | Reduction to groups / cases † |
|---|---|---|---|---|
| CTU 20 Feb (held-out) | 4,866 | 1,659 | 1,006 | 65.9% / 79.3% |
| CTU 22 Feb (design) | 49,596 | 2,510 | 1,186 | 94.9% / 97.6% |
| AIT merged webserver | 1,137,942, of which 1,065,707 checksum alerts left out | 86 | 51 | see note |

Note for AIT: 72,235† alerts remained after the checksum exclusion and formed 86 groups and 51 cases (2 High, 3 Medium, 46 Low). With checksum alerts kept there were 28,948 groups and 248 cases. State that most of the drop comes from leaving the checksum alerts out.

UNSW-NB15 (model A5-2.2, 2026-12-28): 427,973 alerts, 843 cases.

On the held-out day 587 of 1,006 cases contain one alert. Say so: reduction is modest when activity is spread over many address pairs.

## 6.3 Case prioritisation, held-out day

| Band | Malicious | Benign | Other | Total |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 2 | 5 | 0 | 7 |
| Medium | 609 | 11 | 12 | 632 |
| Low | 27 | 313 | 27 | 367 |
| Total | 638 | 329 | 39 | 1,006 |

- 611 of 638 malicious cases (95.8%) were Medium or above. 611 of the 639 cases at Medium or above (95.6%) were malicious.
- **Always add the base rate:** malicious cases were 63.4% of all cases.
- **High did not separate them:** 2 of 7 were malicious.
- Compared with the earlier model on the same alerts: malicious cases left in Low fell from 399 to 27, benign cases at Medium or High fell from 111 to 16, but malicious cases in High went from 12 of 14 to 2 of 7.
- Not tested: other attack types. All malicious cases involve one of two honeypots.

UNSW-NB15: 237 High cases with an attacker, 592 without; case score AUROC 0.50; 1 attacker case in the top 50. **Do not cite the 97.4% address-pair coverage**: it stays at 97.0% when the attack times are shifted by 30 minutes, so it says nothing about detection. 13.3% of distinct labelled flows (9,165 of 68,859) had an alert on the same ports; this measures Suricata's rules, not ACP.

## 6.4 Device risk

AUROC = the chance that a malicious device ranks above another device. 0.5 is chance.

| Capture | Malicious / all devices | Every alert counts (A5-2.1) | Each rule once (A5-2.2) |
|---|---|---|---|
| UNSW-NB15 | 14 / 36 | 0.09 | 1.00 |
| CTU 20 Feb | 3 / 16 | 0.72 | 0.74 |
| CTU 22 Feb | 5 / 24 | 0.96 | 0.95 |

One large gain and two results with almost no change. **Never average these into one accuracy figure.** Malicious devices at Medium or higher went 14→14, 2→2 and 4→3; false alarms went 20→20, 2→0 and 0→0. "Malicious device" on CTU means at least 100 malicious flows, a definition chosen after seeing the data. One CTU device with 42,397 malicious flows fell from 47.0 to 25.3 (Low), because only 7 rules fired on it.

## 6.5 Explanations

**30 CTU cases, `llama3.2:3b`, question "What should I do now?", old prompt, 2026-12-26:**

| | RAG-R0 (no retrieval) | RAG-R3 (with retrieval) |
|---|---|---|
| Mean keyword score | 0.49 | 0.61 |
| Median | 0.42 | 0.67 |
| Replies at 0.80 or more | 5 / 30 | 7 / 30 |
| Mean for High / Medium / Low cases | 0.37 / 0.57 / 0.55 | 0.53 / 0.72 / 0.57 |
| Median response time (range) | 49.7 s (38.7–75.3) | 69.1 s (46.3–141.2) |
| Flagged by the verifier | 1 | 0 |

RAG-R3 was higher in 19 cases, lower in 5 and equal in 6; no degradation in 25 of 30 (83%). The sample is 10 cases per band from the **design day**. **Report these numbers** (owner's decision, 2026-12-29).

**Where the system shows them:** the **Evaluation** page, tab **Controlled comparison**, displays the same results: 0.49 → 0.61, 19 better, 6 same, 5 worse, 83% no-degradation. Use a screenshot of that tab as a figure beside the table. The **AI** page shows single explanations with their references, evidence and verifier result; its saved explanations are scored in the tab **Saved explanations**. Those cover other cases, models and questions, so never use them as proof that retrieval helps.

**What the numbers prove, and what they don't:** with retrieval, the model mentioned more of the six required case facts. That is completeness. Both variants receive those facts, so the score does not show that the explanations are correct, or that the retrieved text is used well. The mean is also still below the 0.80 project target. State these limits beside the table.

**Blind rating:** the lecturer has not rated yet and may see these scores first. State this as a limitation, and do not show the rater which explanation is R0 or R3.

**Prompt change of 2026-12-28.** One case, 10 runs each, cloud model `deepseek-flash`: 0.70 → 1.00. The new prompt asks for the same facts that the score counts, so this shows completeness and nothing else. Never mix old-prompt and new-prompt scores.

**Injected-error trial, 2026-12-26.** Five explanations, 50 altered copies:

| Error | Detected |
|---|---|
| False IP address | 5 / 5 |
| Wrong band | 5 / 5 |
| Citation that does not exist | 5 / 5 |
| Missing fact | 3 / 5 |
| Overclaim | 10 / 20 |
| Citation that does not support the claim | 0 / 5 |
| Reversed meaning | 0 / 5 |

Report it as a **trial of the method**, per error type, never as the single figure 28/50. Nobody had checked the five explanations as correct first, and the errors were written by someone who knew the verifier's rules.

**Related network records.** One run: 4 records added, none cited by the model.

## 6.6 Not measured: leave blank or write "not yet measured"

- Pairwise precision, recall and F1 of grouping
- Scan-label precision and recall
- Precision@k and recall@k of retrieval
- Faithfulness, correctness, completeness, citation precision
- Injected-error test on explanations already checked as correct
- Expert rating of recommendations
- SUS and any user comprehension or participant study
- OWASP ASVS review, TLS deployment
- Case-window and cut-off comparisons
- Accuracy of network discovery and device naming

## 6.7 Engineering figures

| Measure | Result and context |
|---|---|
| Automated tests | 665 passed, 2026-12-29 |
| Physical mirror session | 422,638 packets, 11,853 alerts, 36 cases. **Case count from the old model**; use the packet and alert counts only |
| Live delay | Two alerts took 15.0 s and 16.01 s from first sight in eve.json to a stored case |
| Local model, one fixed 2,080-token prompt | Six runs with the model loaded: median 111.44 s, range 79.35–297.60 s. Two of eight replies hit the 900-token limit and were flagged |
| Processing time | 171.4 s for 7,629 MB (UNSW, 2026-12-06), measured on the old model. Rerun before calling it current |

The P0/P1 comparison, the 14.5 s ACP benchmark, "209 cases", "795 cases", "84.5%" and "358 tests" all belong to the old model or an old build.

---

# 7. Changes, chapter by chapter

## 7.0 Terms that must disappear as descriptions of the current system

| Old | Now |
|---|---|
| OWASP Risk Rating factors L1–L5, I1–I3, severity matrix | Rule priority → 73/47/21; case = most severe alert |
| Likelihood × impact score, `R = 10 × (L/9) × (I/9)` | Score of the deciding alert |
| Munir's inclusion-exclusion union, `1 − Π(1 − p)`, half-life | Rank-weighted sum divided by 2.5924 over 30 days |
| Correlation rules R1–R4, union-find, 30-minute window | Address-pair case, 5 h; multi-tactic flag; findings |
| 300-second group gap | No gap; the group lives inside the case |
| Device criticality in the risk | Device type is evidence only |
| Critical cases | Case bands are High, Medium, Low, Note |
| Device risk 0.216 / 0.494 | Worked example 36.44 |
| "Factor breakdown", "risk factors" | Score breakdown: deciding alert, severity, score, rules |
| Time windows configurable by the administrator | Fixed by their sources; only the live interval is a setting |
| Network-level risk, network health | Removed |
| "Verified" badge | "Checks passed" |

"R0–R3" in the evaluation means RAG variants, not correlation rules. Always write **RAG-R0** to **RAG-R3**.

## 7.1 Front matter and Chapter 1

- **Abstrak and Abstract:** replace "inspectable risk factors" ("faktor risiko yang boleh diperiksa") with a statement that cases are ranked by published severity rules and keep a stored score breakdown. Mention the main measured result with its limit: on one held-out day 95.8% of malicious cases were ranked Medium or above, while the High band did not separate malicious from benign cases. The Malay and English versions must say the same.
- **"Planned" wording:** alert prioritisation has been measured. Explanation quality has not. Separate the two.
- **§1.5:** keep the objectives. Objective iii was replaced by the owner on 2026-12-29; use the wording in `report/src/01_front_ch1.txt`.
- **§1.6:** offline input also includes an eve.json import.
- **§1.7:** keep, but replace "enables non-expert users to make informed security decisions" with "is intended to help", since no user study has been done.
- **§1.8:** Chapter 5 does not report user comprehension. State what it does report.

## 7.2 Chapter 2

- **§2.3.2:** add that NetSeer uses enrichment as evidence only and does not let it change a score.
- **§2.3.3 and Table 2.7:** add **Debar & Wespi (2001)** (grouping alerts into situations by shared source, target and class) and **Valeur et al. (2004)** (a multi-stage correlation process with thread reconstruction and attack focus). Both are older than five years; present them as foundational works. Compare the windows: seconds to two minutes in Valeur, 5 hours in Microsoft Sentinel. Replace "first grouping repeated alerts and then correlating related groups" with the case, group and finding structure of §3.5–3.6 above.
- **§2.3.4 and Table 2.8:** this section currently ends by saying NetSeer combines OWASP factors with Munir. Rewrite it:
  1. Risk as likelihood and impact (NIST, 2012; FIRST, 2023; OWASP) as background.
  2. Why NetSeer does not use it: the factor values need an analyst's judgement for each environment and no source gives values for Suricata alerts. An earlier NetSeer version did this and was replaced.
  3. Risk-based alerting: Elastic's entity risk scoring, Microsoft's highest-severity rule, and Uetz et al. (2026) with the results in Part 4.1.
  4. NetSeer's position: published severity rules for cases, rank-weighted entity risk for devices, each number traceable.
  - Keep Munir (2014) only for the alert-class share. Remove the claim that its aggregation is used.
- **§2.3.5 and Table 2.9:** the seven stages stay. Update the correlation and prioritisation rows and sources. Say "possible cases", not "incidents".
- **§2.4.4:** faithfulness, clarity and comprehension "are measured" → "are planned". State that rule-based checks do not detect errors of meaning.
- **§2.5–2.9, Tables 2.14 and 2.17:** the comparison shows NetSeer with "Y" everywhere and Elastic Security with "N" for AI-assisted interpretation. **Check this against current vendor documentation before keeping it**; vendors have added AI assistants, and an examiner will know. If it cannot be checked, limit the claim to the free, self-hosted versions examined and give the date. "Small-Network Usability: Y" for NetSeer has not been tested; write "design goal" or remove the column.
- **§2.8:** add CTU-SME-11 (Bendl et al., 2023) and the AIT Log Data Set (Landauer et al., 2026). They are the evaluation datasets, yet the section covers only UNSW-NB15. Remove the claim that each UNSW alert is classified as a true or false positive: the labels do not support that.
- **§2.10–2.11:** adjust the gap to the contribution in Part 2.

## 7.3 Chapter 3

- **Requirements, Table 3.1.** Compare with the system:

| ID | Change |
|---|---|
| FR5–FR7 | These need the **administrator**; the User role only views. FR6: files are uploaded one at a time into a session and merged |
| FR10 | Correct |
| FR11 | Add findings |
| FR12 | "stored factor breakdown" → "stored score breakdown" |
| FR13, FR17 | "an case" → "a case" |
| FR14 | State what is built (five checks). Per-claim checking against cited records is future work |
| FR15 | Add the Information and Evaluation pages |
| FR16 | Remove "processing time windows". **Data retention is built** (2026-12-29): 90 days, with a Keep option per session. See 3.17 |
| FR21 | **Built** (2026-12-29): Export CSV on the Cases page, follows the filters, both roles |

- **NFR2:** list as targets. Do not claim they are met without a current measurement.
- **NFR5:** "factor breakdown" → "score breakdown".
- **NFR7:** "time windows are configurable" → "rules and constants are kept in one module with their sources".
- **§3.3.3, Iteration 2:** "used to calibrate the time windows and risk factors" is no longer true. The current numbers come from published sources, and the rules were developed on the CTU design day.
- **RAD story:** the change from the first risk model to the current one is a good example of RAD iteration. Tell it in one short paragraph: the first model used project-chosen factor values, a review found they had no source, and it was replaced in December 2026 by rules with published numbers. This also explains the "earlier model" in Chapter 5.
- **§3.4:** written as instructions ("Freeze…", "Inventory…"). Rewrite in normal report style: what was done, what is planned. In §3.4.2, P0–P3 are variants of the old model; see Part 11. "At least one 30-minute correlation window" → the case window is now 5 hours.
- **Table 3.3:** keep the measures and sources. Mark which are measured and which are planned.
- **§3.5.2, Table 3.5:** add Cytoscape.js, `tcpdump`, `arp-scan` and `nmap`. Mark Nginx as planned. Use the versions in §3.1 above.
- **§3.3.4 Cutover:** ASVS review and TLS deployment are planned, not done.

## 7.4 Chapter 4: rewrite

Suggested structure:

| Section | Content | Source in this file |
|---|---|---|
| 4.1 Introduction | As now, updated | 2 |
| 4.2 Architecture | Table 4.1 with Linker and Rules added | 3.1 |
| 4.3 Data acquisition | Both modes, Suricata configuration, capture checks | 3.2 |
| 4.4 ACP implementation | Opening: every number has a listed source, most are vendor documents, the combination is NetSeer's own | 4.1 |
| 4.4.1 Normalisation | Table 4.2; the field is called priority | 3.3 |
| 4.4.2 Preliminary enrichment | Evidence only; port-scan check; checksum alerts | 3.4 |
| 4.4.3 Cases and alert groups | Case, then group | 3.5, 3.6 |
| 4.4.4 Correlation | Multi-tactic flag and findings, in a new Table 4.3 | 3.6 |
| 4.4.5 Case-level enrichment | Short | 3.7 |
| 4.4.6 Risk prioritisation | New tables: alert score, device levels, worked example; one equation | 3.8 |
| 4.4.7 Evidence package | | 3.9 |
| 4.4.8 Design rationale | Table: rule, value, source, label | 4.1 |
| 4.5 Interpretation | Knowledge base, retrieval, coverage score, prompt, model, verifier. Five checks, not six | 3.10–3.12 |
| 4.6 Code-written output | First check, overview, PDF | 3.13 |
| 4.7 Network discovery | Short | 3.14 |
| 4.8 Database | New table | 3.16 |
| 4.9 Dashboard | New page table and screenshots | 3.15 |
| 4.10 Security | Keep; add Extend, 12 h limit, keys-only encryption | 3.17 |
| 4.11 Development progress | Updated Tables 4.12, 4.13 | 6.7 |
| 4.12 Limitations of the design | Part 5, items 1–12 | 5 |
| 4.13 Summary | Rewrite; it still names OWASP and Munir | – |

Suggested new Table 4.3:

| Rule | Condition | Effect |
|---|---|---|
| Case | Same source and destination address, within 5 h of the first alert | Forms the case |
| Alert group | Same addresses, SID, protocol and destination port inside a case | Forms the group |
| Multi-tactic flag | Medium or higher alerts from at least 2 rules and 3 ATT&CK tactics on one internal host in 8 h | One score of 73 for the device, a mark on its cases |
| Shared-host finding | Same internal host, role and category, priority 1–2, at least 2 peers, within 5 h | Links cases; changes no score |

**Remove** from §4.5.2 the "candidate", "proposed" and "offline evaluator" wording. Related network records are in the application for offline cases. The separate offline guidance prototype belongs in Chapter 5 or future work.

**Table 4.12:** cycles C1–C5 are built. The owner's demonstrations are not signed off, so write "Built; owner acceptance pending", not "accepted".

**Table 4.13:** replace the old-model rows with §6.2 and §6.7.

## 7.5 Chapter 5

- Remove "This chapter will record…". Report what is measured, then list what is pending.
- Remove the statement that the scoring model is "a later version than the model described in Chapter 4". After the rewrite they match. State once that A5-2.0, A5-2.1 and A5-2.2 give the same cases and case scores, and that A5-2.2 changed only device risk.
- Suggested order:
  1. **5.1 Test setup:** datasets, labels, held-out rule (6.1).
  2. **5.2 Alert processing:** volume reduction (6.2).
  3. **5.3 Case prioritisation:** Table 5.3 and the UNSW result (6.3).
  4. **5.4 Device risk** (6.4).
  5. **5.5 Explanations and verifier:** injected-error trial; keyword scores with and without retrieval, with a screenshot of the Evaluation page (6.5).
  6. **5.6 Performance and engineering checks** (6.7).
  7. **5.7 Pending evaluation:** one table of measures without results (6.6).
  8. **5.8 Discussion:** what the results support and what they do not.
- Old-model numbers (P0/P1, 795 cases, 29,694 groups, 14.50 s) either move to one sentence labelled "earlier model A5-1.2" or go.
- Report bad results as clearly as good ones: UNSW case AUROC 0.50, High 2 of 7, verifier 0 of 5.
- Remove internal words an examiner cannot know: B0, E1, K1, G1, RF-1, "pinned", "preflight", "RUSSEL" (write "AIT webserver capture").

## 7.6 Chapter 6

- **Table 6.1:** objective i rests on the literature review and the observed failure modes, not on P0/P1. Objective ii: system built, tests pass, owner acceptance pending. Objective iii: **partly met**. Prioritisation is measured; explanation accuracy, robustness and recommendation quality are not finished.
- **Limitations:** use Part 5.
- **Future work:** independent labels and expert rating; a new labelled capture to test the 5-hour window, the level cut-offs and `policy-violation` handling; more than one signal for case ranking; verifier checks for meaning; reviewed playbooks and better mitigation choice; user study; TLS deployment; slow-scan detection.

---

# 8. Figures and screenshots

| Figure | Problem | Action |
|---|---|---|
| 3.2 Architecture | Shows **tshark and p0f**, which are not used; no live input, linker, verifier or knowledge base; US spelling | Redraw |
| 3.3 Activity | Very general; omits scoring and the verifier | Redraw from the pipeline in Part 2 |
| 3.4 Block diagram | PCAP only; no live input or verifier; typo "Priotization" | Redraw |
| 3.5 Use case | Shows the User uploading captures and exporting CSV; "Create/delete admin & user"; "incidents" | Uploads and live capture belong to the administrator. Keep CSV export for both roles. The administrator account cannot be deleted. Use "cases" |
| 3.6 Misuse case | "Encrypt data (https & database)"; the database is not encrypted and TLS is planned; "incidents" | "Encrypt API keys; TLS (planned)" |
| 3.8 Gantt | Not checked | Owner to confirm the dates |
| 4.1 Processing | Marks operational context as "planned" | Redraw: built for offline cases |
| 4.2–4.12 Screenshots | Taken before the current pages and scores | Retake all |
| 4.7 caption | "Risk Factor Breakdown" | "Score Breakdown" |
| 4.12 Live mode | `13-network-live.png` does not exist | Owner to take it |
| New, Chapter 5 | No figure shows the retrieval comparison | Owner to take one of the Evaluation page, tab Controlled comparison |

The function `acp_pipeline()` in `report/tools/make_assets.py` still draws "300 s gap", "rules R1-R4" and "OWASP factors + 3x3 matrix". **Do not run it** without rewriting it.

New figures worth adding: the ACP pipeline with seven stages, a case/group/finding diagram, and the device score curve for 1 to 5 High rules (28.16, 38.12, 43.53, then calculate).

Screenshots needed, saved in `docs/screenshots/`: login, home, network (offline), alerts, cases, case detail with breakdown, findings, devices, network map, AI explanation with checks, settings, setup, live mode. The owner must restart NetSeer first. Check that no real private data is visible.

---

# 9. References

APA 7. `07_refs.txt` is alphabetical, one reference per line.

## 9.1 Add

```
Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). Argon2 memory-hard function for password hashing and proof-of-work applications (RFC 9106). RFC Editor. https://doi.org/10.17487/RFC9106
Center for Internet Security. (n.d.). CIS Control 8: Audit log management. In CIS Controls assessment specification for Controls v8.1. Retrieved December 29, 2026, from https://cas.docs.cisecurity.org/en/latest/source/Controls8/
Debar, H., & Wespi, A. (2001). Aggregation and correlation of intrusion-detection alerts. In Recent Advances in Intrusion Detection (RAID 2001), Lecture Notes in Computer Science (Vol. 2212, pp. 85–103). Springer. https://doi.org/10.1007/3-540-45474-8_6
Elastic. (2025). Kibana (Version 9.0.0) [Source code: entity risk score constants]. GitHub. https://github.com/elastic/kibana/blob/v9.0.0/x-pack/solutions/security/plugins/security_solution/server/lib/entity_analytics/risk_score/constants.ts
Elastic. (n.d.-a). Entity risk scoring. Elastic Docs. Retrieved December 28, 2026, from https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring
Elastic. (n.d.-b). Common rule settings. Elastic Docs. Retrieved December 28, 2026, from https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings
Elastic. (n.d.-c). multiple_alerts_risky_host_esql.toml [Detection rule]. GitHub. Retrieved December 28, 2026, from https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_risky_host_esql.toml
Elastic. (n.d.-d). discovery_potential_port_scan_detected.toml [Detection rule]. GitHub. Retrieved December 28, 2026, from https://github.com/elastic/detection-rules/blob/main/rules/network/discovery_potential_port_scan_detected.toml
Microsoft. (n.d.-a). Manage incidents in the Microsoft Defender portal (legacy). Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/defender-xdr/manage-incidents
Microsoft. (n.d.-b). Create scheduled analytics rules in Microsoft Sentinel. Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules
Microsoft. (n.d.-c). Scheduled analytics rules in Microsoft Sentinel. Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview
Open Cybersecurity Schema Framework. (n.d.). Device object (Version 1.2.0). Retrieved December 28, 2026, from https://schema.ocsf.io/1.2.0/objects/device
Open Information Security Foundation. (n.d.). suricata.yaml.in (Version 8.0.7) [Configuration file]. GitHub. https://github.com/OISF/suricata/blob/suricata-8.0.7/suricata.yaml.in
Security Onion Solutions. (n.d.). common.nids (Version 2.4) [Ingest pipeline]. GitHub. Retrieved December 28, 2026, from https://github.com/Security-Onion-Solutions/securityonion/blob/2.4/main/salt/elasticsearch/files/ingest/common.nids
Valeur, F., Vigna, G., Kruegel, C., & Kemmerer, R. A. (2004). A comprehensive approach to intrusion detection alert correlation. IEEE Transactions on Dependable and Secure Computing, 1(3), 146–169. https://doi.org/10.1109/TDSC.2004.21
Wireshark Foundation. (n.d.). Checksums. In Wireshark user's guide (Section 7.10). https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html
```

All links and page titles were checked on 2026-12-29. The two IEEE and Springer DOIs were confirmed on Crossref, because the publishers' sites block scripts. Microsoft marks the Defender page as legacy, so save a copy of it.

**What each new source supports, in its own words where they are recorded:**

| Source | Words |
|---|---|
| Elastic (n.d.-a) | "Alerts with higher risk scores contribute more than those with lower risk scores." |
| Elastic (2025) | exponent `RIEMANN_ZETA_S_VALUE = 1.5`; divisor `RIEMANN_ZETA_VALUE = 2.5924`, for 10,000 inputs |
| Elastic (n.d.-b) | "0 - 21 represents low severity. 22 - 47 represents medium severity. 48 - 73 represents high severity." |
| Elastic (n.d.-c) | "medium-or-higher severity alerts involving the same host from at least two distinct detection rules mapped to three or more ATT&CK tactics" |
| Elastic (n.d.-d) | 50 or more distinct destination ports, or 5 or more sensitive ports |
| Microsoft (n.d.-a) | "The severity of an incident is set to the highest severity of the alerts associated with the incident." |
| Microsoft (n.d.-b) | "Alerts are grouped together if they share identical values for each of the mapped entities … This is the recommended setting." |
| Microsoft (n.d.-c) | "By default, alerts created up to 5 hours after the first alert in an incident are added to the same incident." |

## 9.2 Correct

- Existing `Elastic. (2024). Elastic Security.` stays, for the product comparison.
- **Sebastian et al. (2026):** add `https://doi.org/10.64091/atics.2026.000285`
- **Tahir et al. (2024):** add `https://doi.org/10.37058/innovatics.v6i2.11187`
- **Bhusal & Rastogi (2022):** the title in the list is that of the first arXiv version. The current version is titled "SoK: Modeling Explainability in Security Analytics for Interpretability, Trustworthiness, and Usability". Cite one version consistently.
- **Liu et al. (2022):** already corrected to `10.1145/3564625.3567997`. Do not change it back.

## 9.3 Keep only if still cited

- **OWASP Foundation (n.d.), risk rating methodology** and **NIST (2012)**: background in §2.3.4 only.
- **Munir (2014)**: background and the alert-mix chart only.
- **FIRST (2023)**: background only.

Every reference must be cited, and every citation must be in the list.

## 9.4 Not checked

These could not be confirmed automatically. The owner should open each: Elastic (2024), FIRST (2023), Hdidou & El Alami (2024), Ish (2024), ISO/IEC (2022), Mattila (2020), MITRE (2025), OWASP (both), Pressman & Maxim (2020). The other DOIs in the list resolve to the right paper.

Do not cite these without reading them first: Kramer et al. (2025) and Redmiles et al. (2020) (abstract only), Nadeem et al. (2022) and Vaarandi & Guerra-Manzanares (2024) (not read in full).

---

# 10. Final checks

Run from the repository root. Each search should return nothing, or only background text in Chapter 2, the short history in Chapter 3, or a line labelled as the earlier model:

```bash
grep -nE "OWASP Risk|risk rating|likelihood|Munir|inclusion-exclusion|half-life" report/src/0[1-6]*.txt
grep -nE "\bR[1-4]\b|union-find|Union-find|300 seconds|30-minute|0\.216|0\.494" report/src/0[1-6]*.txt
grep -nE "\b[LI][1-5]\b|risk factor|factor breakdown|criticality" report/src/0[1-6]*.txt
grep -nE "209 cases|84\.5|358 passed|795 cases|29,694|97\.4" report/src/0[1-6]*.txt
grep -niE "an case|idle timeout|false-positive removal|hallucination-proof|tshark|p0f" report/src/*.txt
grep -nE "RUSSEL|\bB0\b|\bE1\b|\bK1\b|\bG1\b|RF-1|preflight" report/src/0[1-6]*.txt
grep -n "TO CONFIRM" report/src/*.txt
```

`E1` may still appear as an example of an evidence identifier.

Then check by hand:

- [ ] Chapter 4 gives the same rules and numbers as Part 3
- [ ] The worked example ends in 36.44
- [ ] No case is described as Critical
- [ ] Every result names its dataset, date role (design or held-out) and base rate where needed
- [ ] Blank cells are explained as pending
- [ ] Abstrak and Abstract match
- [ ] Every table and figure is numbered in order and mentioned
- [ ] Every citation has a reference, and every reference a citation
- [ ] The report builds without errors
- [ ] A list of all `[TO CONFIRM]` items and of every deviation from this brief is given to the owner

---

# 11. Decisions for the owner

Questions 1 to 3 are decided. For 4 and 5, use the default unless the owner says otherwise.

| No. | Question | Default |
|---|---|---|
| 1 | P0–P3 were variants of the old model. Keep them? | **Decided 2026-12-29: describe only what is implemented.** Remove them from §3.4.2 and Chapter 5. Compare the earlier model (A5-1.2) with the current one instead, because that was measured |
| 2 | CSV export (FR21) and data retention (part of FR16) | **Decided 2026-12-29: both built.** Describe them as implemented (3.17) |
| 3 | When may the RAG-R0 and RAG-R3 scores appear? | **Decided 2026-12-29: now.** Use 6.5 and a screenshot of the Evaluation page |
| 4 | Is the AI row for Elastic, Wazuh and Splunk in Table 2.17 still true? | Do not claim it without checking |
| 5 | Who redraws Figures 3.2–3.6 and 4.1? | The agent drafts them; the owner approves |
