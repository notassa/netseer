# NetSeer — Writeup

A guide for explaining NetSeer to a supervisor or examiner: what it is, how each part works and why it was built
that way, what the results are, where it falls short, and how to demo it. The detailed specification is
`docs/CONCEPTS.md`. This document points to it by section (A1, A5.4, …) instead of repeating it.

**Terms used throughout:**

| Term | Meaning |
|---|---|
| Suricata | Open-source network intrusion detection engine; writes its findings to `eve.json` |
| ET / ET Open | Emerging Threats Open, the free Suricata ruleset (plus abuse.ch blocklists) |
| SID | Signature ID: the number of the rule that fired |
| Classtype, priority | The rule's attack category (e.g. `attempted-recon`) and Suricata's 1 (high) – 4 (low) priority |
| signature_severity | ET metadata: Critical / Major / Minor / Informational |
| HOME_NET / EXTERNAL_NET | Suricata variables for "our LAN" and "everything else"; rules are written between them |
| ATT&CK | MITRE ATT&CK: tactics (goals, in kill-chain order from Reconnaissance to Impact) and techniques |
| UNSW-NB15 | Public research dataset of attack traffic (pcaps with ground truth) |
| "big" | The evaluation analysis: UNSW-NB15 files 14, 16, 17 and 18 (7.6 GB) |
| "realnetwork" | A capture from the owner's own LAN while one host ran nmap scans against the others |
| C1–C5 | The RAD construction cycles; C4 is real-time mode, C5 is RAG evidence and evaluation |

---

## 1. What NetSeer is

**Problem.** An intrusion detection system such as Suricata produces many alerts. Each one is short, technical
and isolated ("ET SCAN Possible Nmap User-Agent Observed", priority 1). A small organisation without a security
analyst cannot tell which alerts belong together, which matter and what to do about them.

**What NetSeer does.** It sits *after* Suricata and turns its alerts into a short list of ranked **possible
cases**, each with:
- a **band** (Note, Low, Medium, High, Critical) and a breakdown of *why* it got that band;
- the hosts involved (attacker → victim), a timeline and every raw alert behind it;
- an optional plain-language **explanation** from a local language model, checked by a **verifier** before it is shown.

It also gives a risk percentage per device.

**What NetSeer is not** (CONCEPTS A1). It is not a detector, an IPS, a SIEM or a machine-learning model.
Suricata does the detection, with one small exception: NetSeer's port-scan check (§3.4). Correlation and scoring
are fixed, recorded rules. The language model never detects, scores or confirms anything; it only explains
evidence that has already been prepared.

**Why "possible" case.** NetSeer links alerts by rules. It cannot prove a compromise happened, so it never
says one did. The verifier enforces that wording in the AI output (§5.3).

**Setting.** One small LAN, one mini PC (Intel i5, 16 GB RAM, no GPU) running Ubuntu Server. The dashboard is
reachable only on the LAN. Two modes:
- **Offline:** upload one or more pcap files. They are merged in time order and analysed.
- **Real-time:** capture from a switch mirror port (cycle C4).

---

## 2. Architecture and pipeline

```
pcap(s) ──► mergecap ──► Suricata 8 (ET Open + abuse.ch rules) ──► eve.json
                                                                     │
        ┌──────────────────────── ACP (Alert-Context Processing) ────┘
        │  1 Normalise    2 Enrich      3 Aggregate    4 Correlate    5 Case enrich   6 Score
        │  (logger)       (devices,     (alert         (R1–R4 →       (ATT&CK, ports,      (L, I, band, R;
        │                 MACs, flows)  groups)        cases)     hosts, title)        device risk)    
        └────────────────────────────────────────────────────────────────────────┬────────
                                                                                  │
                      7 Evidence package (facts E#, knowledge K#, unknowns) ◄─────┘
                                │                    ▲
                                ▼                    │ RAG: rules, ATT&CK, classtypes, playbooks (SQLite FTS5)
                      Local LLM (Ollama, llama3.2:3b, JSON schema)
                                │
                                ▼
                      Verifier (schema, citations, entities, overclaim, band) ──► Web dashboard
```

| Stage | Code | What it produces |
|---|---|---|
| Ingest | `src/engine/ingest.py` | Validated, merged capture; runs Suricata with the analysis's LAN as `HOME_NET` |
| ACP 1–2 | `src/engine/logger.py`, `oui.py` | Alerts in one schema (raw JSON kept), devices (MAC, vendor, hostname, services), packet statistics, NetSeer scan alerts |
| ACP 3–5 | `src/engine/contextor.py` | Alert groups, cases, titles, ATT&CK tactics |
| ACP 6 | `src/engine/scorer.py`, `constants.py` | Factors, band, score, device risk |
| ACP 7 + AI | `ai/prompt_maker.py`, `rag.py`, `llm_caller.py`, `verifier.py`, `explain.py` | Evidence package, explanation, verification |
| Web | `src/api/`, `web/templates/` | FastAPI + Jinja2 + vanilla JS + Chart.js, no build step |
| Storage | `src/database/schema.sql` | One SQLite file (WAL); pcaps and eve.json per analysis on disk |

**Design choices worth defending:**
- **Suricata's own logs instead of a custom packet parser** (A3). eve.json already has flows, DNS, TLS, HTTP, DHCP and
  MACs, so NetSeer reads metadata without a second parser.
- **Missing values stay "unknown"** and are never guessed (A2). An unknown factor is left out of a mean, not counted as safe.
- **Deterministic and traceable.** Every case records which rule linked it, and every alert ID is kept, so any
  number on screen can be traced back to raw alerts.

---

## 3. ACP: from alerts to cases (A4)

### 3.1 Aggregation (ACP 3)
Alerts with the same **(source IP, destination IP, signature ID, protocol, destination port)** form one **alert group**.
If that key is silent for more than the **aggregation gap** (default 300 s), the next alert starts a new group.
This is *volume reduction*, not false-positive removal: no alert is thrown away.

### 3.2 Correlation (ACP 4)
Groups are linked into **cases** by four rules, each applied only to groups that fall inside the
correlation window (below). Linking is transitive (union-find), and each case stores every rule that fired.

| Rule | Fires when | Typical attack |
|---|---|---|
| R1 | Same source → same destination, **different** signatures | One attacker trying several things on one victim |
| R2 | One source → **≥ 5 destination values**, **same** signature | Repeated signature matches across destinations |
| R3 | **≥ 5 sources** → one destination, **same** signature | Brute force, DoS |
| R4 | On one internal host, a later group shows an ATT&CK tactic **further along the kill chain** than an earlier one | Attack progressing (e.g. Initial Access → Execution → C2) |
| single | No rule fired | One stand-alone group |

**Recon is always its own case.** Groups whose class is reconnaissance (attempted-recon, network-scan,
successful-recon-*) link only with other recon groups, and R4 leaves them out. So a scan never hides inside an
exploit case. When a case follows a recon case on the same hosts, its page says "Preceded by recon"
and links to it.

**Correlation window** (default 30 min) = the longest quiet gap allowed inside one case. A slow scan that keeps
going stays one case however long it lasts.

**Why "same signature" for R2/R3, and "forward order" for R4.** An algorithm review (October 2026) found that,
without them, unrelated alerts between busy hosts chained into huge cases: on UNSW-NB15 the two largest
cases held 43% of all alerts before the fix (the largest holds 17% after it, see §9). R4 also fired on tactics in reverse order, although it carries the strongest
correlation weight. After the change, "big" went from 45 to about 200 cases. The reduction figure fell from
96.7% to about 85%, which is the honest one.

### 3.3 Case enrichment (ACP 5)
Each case gets a template title from the widest rule that fired (R4 > R3 > R2 > R1). An R2 title such as "Alerts across 7 destination addresses" counts known destinations in the case. R2 alone does not identify a scan. The evidence also includes signatures, classtypes, ATT&CK
tactics and techniques, directions, ports and internal hosts. The Case page shows the **Attack → Victim** pairs
with device names.

### 3.4 Attacks from inside the LAN (A3)
Suricata, unlike Snort's sfPortscan, ships no port-scan detector; its scan rules match specific probes. Many ET
rules also only match `$EXTERNAL_NET → $HOME_NET`, so a scan from *inside* the LAN raised nothing. Fixes:
1. **"Detect attacks from inside the LAN"** (Settings, on by default) runs Suricata with `EXTERNAL_NET = any`, so
   those rules also fire for an inside attacker. Its cost is LAN policy alerts: on the UNSW-NB15 testbed it adds
   about 65,000 (file sharing and chat between the testbed hosts), so it is turned off for that dataset.
2. From flow records, a source that probes **≥ 50 TCP ports on one host** (flows with ≤ 3 packets to the server)
   gets one alert per host: SID 9000001 "NETSEER Port scan: N ports probed" (attempted-recon, ATT&CK T1046).
   It then goes through ACP like any other alert. R2 can link the same signature across several destinations.
3. ET SCAN signatures are read as `attempted-recon` (ET files many under "bad-unknown"), and an ET severity of
   "Informational" no longer pulls a priority-2 rule down to the lowest confidence (§4.2).

---

## 4. Risk model (A5)

### 4.1 Basis
The model is a **hybrid**:
- **Per case:** the OWASP Risk Rating structure (0–9 factors, Low/Medium/High levels, 3×3 matrix), with factors
  computed from evidence instead of chosen by hand.
- **Device and network roll-up:** the probabilistic union used by Munir (2014, Ch.3).
- NIST SP 800-30 (risk = likelihood × impact) and CVSS v4.0 (environmental modifiers) are the primary sources.

Munir, R. (2014) *A Quantitative Security Assessment of Modern Cyber Attacks*, PhD thesis, University of
Bradford. It is from 2014, so it is cited as a methodological precedent only. What was taken and what was not:

| Munir technique | Used? | Why |
|---|---|---|
| Ch.3 union over nodes (inclusion–exclusion) | Yes, for roll-up | Fits; NetSeer adds an explicit independence assumption (the thesis does not state one) and rank damping |
| Ch.4 OWASP rating | Structure yes, hand-picked factors no | Business factors (financial, reputation) can't be read from traffic |
| Ch.5 "share of alerts = % secure" | No (only a descriptive chart) | Shares dilute: adding harmless alerts makes everything else look safer |

### 4.2 Case factors (0–9)

**Likelihood L** = mean of the factors that are present:

| Factor | Value |
|---|---|
| L1 Detection confidence | Suricata priority 1/2/3/4 → 9/6/3/1; ET signature_severity overrides (Critical 9, Major 7, Minor 4), except Informational (1), which yields to the priority |
| L2 Activity volume | min(9, 3·log10(1 + alerts)) |
| L3 Correlation strength | single 2 · R1 6 · R2 5 · R3 7 · R4 9 |
| L4 Exposure | ext→int 9 · int→ext 7 · int→int 6 · ext→ext 1 |
| L5 Threat reputation (optional) | 9 × max(AbuseIPDB confidence/100, min(1, VirusTotal malicious engines/5)). **Counts only when it raises L**: no reports is not evidence of safety |

**Impact I:** I1 asset criticality (device type, A14: Server 9 … Guest 3, Unknown 5), I2 service sensitivity
(SSH/SMB/RDP/databases 9, web 6, other 4), I3 technical impact by classtype (trojan/C2 9 … recon 3).

`I = I3 × (0.5 + 0.5 × I2/9)`. I1 is not part of I since model A5-1.2; it is kept as evidence only (network health was removed on 2026-12-03).

The attack type sets the ceiling and the asset scales it. With a plain mean, a scan against an SSH server came out
Critical. With this formula, a scan (recon classtypes have I3 = 3) stays at most Medium impact.

### 4.3 Band and score
Levels for L and I: Low [0,3) · Medium [3,6) · High [6,9]. The band comes from the OWASP matrix:

| L \ I | Low | Medium | High |
|---|---|---|---|
| **Low** | Note | Low | Medium |
| **Medium** | Low | Medium | High |
| **High** | Medium | High | Critical |

Score `R = 10 · (L/9) · (I/9)` (0–10) sorts cases inside a band and feeds the roll-up. Every factor is stored
with its value, evidence and a one-line reason, so "why is this High?" is always answerable.

### 4.4 Device risk
- Per case: `pᵢ = R/10 · 0.5^(age / half-life)` (half-life 3 h for the demo, 7 days for production; Note cases left out).
- **Rank-damped union** of values x sorted worst first: `D = 1 − Π (1 − x_k / k^1.5)`, where k is the rank. One
  case gives exactly its own value. More cases never lower it. It stays below 1 unless a case has
  R = 10 and age 0. If one attack is split into two similar cases, the second counts at 1/2.83 of its value, so
  D rises far less than the plain union, which nearly doubles it. On UNSW-NB15 (measured before the October rule
  fixes) the plain union gave the (since removed) network health 7/2/0 at windows of 60/30/5 min; the damped one gave 56/55/55.
- **Device risk** P(d) = D over its cases, shown as a %. Its **colour is the worst band** among its cases.
- The k^1.5 damping is a NetSeer heuristic, backed by the split-stability measurement above, not by a published source.
- **No network health** (removed 2026-12-03, owner decision): there is no network-wide score or Home gauge; risk is per case and per device.

### 4.5 Worked example (A5.6, a unit test)
LAN 10.0.0.0/24; server 10.0.0.5 (Server, I1 9), workstation 10.0.0.23 (Workstation, I1 6).

| | (a) external SSH sweep | (b) workstation → C2 |
|---|---|---|
| Alerts, rule, severity, classtype, port | 60, R2, ET Minor, attempted-recon, 22 (SSH, I2 9), ext→int | 12, single, ET Critical, trojan-activity, 443 (web, I2 6), int→ext |
| L | (4 + 5.36 + 5 + 9)/4 = **5.84** Medium | (9 + 3.34 + 2 + 7)/4 = **5.34** Medium |
| I | 3 × 1.0 = **3.0** Medium | 9 × 0.833 = **7.5** High |
| Band, R | **Medium**, 2.16 | **High**, 4.94 |

Roll-up (age 0, so no decay): one case per device, so P(server) = **0.216** and P(workstation) = **0.494**.

> **Report action:** "possible incident" is now **case** (2026-12-03): rename it throughout the report text, tables and screenshots (the Incidents page is now Cases).

> **Report action:** network health was removed (2026-12-03). Drop the health row from report Table 4.7 and every health/P(N) mention (Home gauge, §2 criticality text: I1 is now evidence only, not a weight).

---

## 5. AI explanation and verifier (A6–A8)

### 5.1 Evidence package
Every fact gets an ID: `E#` for alert groups, hosts, device types, TI, each factor, the band and the timeline;
`K#` for retrieved knowledge. An `unknowns[]` list says what is missing. The model may only use these.

### 5.2 Retrieval (RAG)
A local SQLite knowledge base, built offline: 109,263 parsed rules, MITRE ATT&CK (765 objects), plain-language
classtypes and 8 short playbooks aligned with NIST SP 800-61. Retrieval is a keyed lookup (SID → rule → technique →
mitigations), then full-text search (FTS5/BM25) over the playbooks. There are no embeddings, so retrieval is
deterministic.

Each retrieved item records how it was found (exact lookup or BM25), its rank, its raw BM25 value and its source table,
and the bundle records the knowledge-base version. Before any model runs, NetSeer scores how well the retrieved
knowledge covers the chosen question on a 0–3 scale. Each Prompt Maker button needs certain kinds of knowledge: for
example, "What should I do now?" needs a response playbook and a mitigation. Whatever is missing goes into the prompt
as an "Evidence gap", so the model is told what it does not know. This score rates the retrieved context, not the
answer; the verifier checks the answer separately. The required kinds are NetSeer's own proposal and have not yet been
validated against independently labelled bundles.

On the real database (2026-12-21, "What should I do now?", 267 cases), exact-plus-BM25 retrieval scored 3 for 3 cases,
2 for 263 and 1 for 1. Most cases lack a mitigation because their rules carry no ATT&CK technique. Three example cases
(`python -m netseer.eval.rag_bundles`, no LLM): 1757 (tactic progression) 2/3 exact only, 2/3 BM25 only, 3/3 both;
1697 (invalid checksum) 1/3, 2/3, 2/3; 1820 (shellcode) 1/3, 0/3, 1/3, because no playbook matches shellcode.

### 5.3 Model and checks
- `llama3.2:3b` on Ollama, CPU only, with a JSON schema that forces 1–4 citations per claim and action. An optional
  cloud model (OpenAI, Claude or DeepSeek) can be used with the owner's own key for that provider.
- **Prompt Maker** buttons use the same case facts with different instructions and retrieval requirements.
- **Generate Overall Summary** uses analysis totals, the case-band breakdown and up to five non-Note case examples. The summary gives a plain-language overview, the first case to review when one is listed, safe next steps, when to contact IT, and evidence limits. It appears under **Overall Summary** in the saved history for that analysis.
- **Verifier** before display: (1) schema, retried once; (2) every claim cites an existing E#/K#; (3) every IP, port,
  SID, CVE, ATT&CK ID, count and time exists in the evidence; (4) overclaim: "was compromised" is flagged unless the
  evidence confirms it, while hedged wording ("may have") is not; (5) for a case explanation, the stated band equals ACP's band.
  The checks do not block the output: the UI shows "Verified" or "N flagged claims" and highlights the flagged
  sentences, so the reader sees exactly which statements are not supported.
- Case explanations are cached by case, question and evidence hash. Overall summaries use the analysis instead of the case in that lookup. A progress % (an estimate from past runs) shows
  while one is generating, with a **Stop** button that closes the stream to Ollama (nothing is saved). The admin can
  clear an analysis's saved explanations.

---

## 6. Pages tour (A10)

| Page | What to point out |
|---|---|
| Setup / Login | First launch creates the admin; then `/setup` is gone. Lockout after 5 failures |
| Network | Protocols and Traffic Volume above Traffic Source and the vertically scrolling Analyses table. Traffic Source lets you upload into a named session or pick network adapters; upload into a session (files merged; a file already uploaded or with a broken header is refused), delete single files, progress per stage, **Stop**, Re-analyse, capture checks (gaps, loss, truncation), notes |
| Home | Analysis counts and **Generate PDF Report**, then Traffic Volume, **Top 10 Devices at Risk**, and top cases. The one-page export includes the UTC period, observed traffic, capture warnings when available, ranked devices and cases, and protocol shares. |
| Alerts | Alert overview opens above the paginated table and filters. It shows packets and alerts per *x* minutes (each its own bin size), top 5 devices by alerts, and the "Detected Alert Classes" bar chart. Jump to the table for tick-box filters and alert details with copyable raw eve.json. Cancel a slow in-app Alerts load from the loading dialog. Hover a column head to see what it holds |
| Cases | Ranked by band then score → detail: case summary, timeline, factor table, Attack → Victim, groups, raw alerts |
| Devices | Expandable network map first, with jump links to the internal inventory (MAC, vendor, hostname, services, type, risk), Networks and External sources. Attribution prompt |
| AI | **Generate Overall Summary** above the Case picker, dedicated summary view and history for the selected analysis, explanation with the verifier badge, viewable and copyable prompt, ref chips, progress % and Stop, saved explanations (admin can clear) |
| Information | Admin audit log (account activity and process log, with IP and MAC) and NetSeer details (the box's CPU, memory, temperatures, network cards) |
| Settings | Theme, accounts and the auto-logout toggle, configuration (windows, half-life, LAN, inside-LAN rules), AI keys, KB rebuild, vendor list, Detonate (factory reset: password + typed word) |

---

## 7. Security of NetSeer itself (A9, A12)
- **Accounts:** one Admin and at most one User (a database constraint). Argon2id. Passwords of at least 15
  characters, checked against a breached-password list (NIST SP 800-63B-4). 5 failures → 5-minute lock.
- **Sessions:** server-side, cookie HttpOnly + SameSite, 10 minutes with an Extend button. Browsing does not extend
  a session, so a forgotten tab logs out. The admin can turn auto-logout off; a session then still ends after 12 h.
- **RBAC:** User = view only, checked on every route. CSRF tokens on every form.
- **Audit log** of logins, failures, expiry, uploads, analyses, setting and key changes, with IP and MAC.
- **External services are opt-in** (AbuseIPDB, VirusTotal, cloud LLM): own keys, encrypted at rest, public outside
  IPs only, cached; TI runs after an analysis (top cases, at most 20 IPs) or on demand for one IP when a user opens its
  External source pop-up.
- Mapped to ISO/IEC 27001:2022 Annex A and OWASP ASVS 5.0 (report Table 4.9/4.11).

---

## 8. Results (report Tables 4.12 and 4.13)

Updated after every change that moves a number. How each step was checked: `docs/history/build-record.md`.

The report-first revision maps current cycle evidence to Chapter 4, reserves Chapter 5 for RF-1 measurements and maps the three objectives to Chapter 6. The requirements register and synthetic R2 reproduction are in `report/REVISION-NOTES.md`. Use the DOCX preview to inspect the current report structure. Windows Word finalisation and the hardware live-mode screenshot remain pending.

**AIT replay baseline.** `RUSSEL merged` (analysis 18) holds the complete webserver capture from AIT V2.1 `russellmitchell`: 1,137,941 EVE alerts, 1,137,942 stored alerts, 29,694 groups and 795 cases. It awaits device attribution. The 60,296 matching flow anchors agree exactly on UTC start times with the publisher's webserver EVE. The earlier `RUSSEL` (analysis 15) holds only the first capture rotation (673 cases); the K1, G1, A2 and E1 checks below used that one. Independent episode labels and a frozen holdout are pending. See `report/REVISION-NOTES.md`.

**Controlled ACP comparison.** P0 and P1 ran on separate copies of the same pinned EVE ingestion. Alert rows, group and case memberships, factors and scores matched. Four case titles changed. The archive's publisher labels resolve to source logs on other hosts. Cross-host clock bounds, adjudicated episode labels, the held-out split and model resource limits remain open. See `report/REVISION-NOTES.md` for stage measurements and the review procedure.

**Cross-sensor alignment.** The VPN and webserver EVE shared 10,938 candidate flow keys in the merged capture. VPN start times ranged from 11.087 ms earlier to 1.537 ms later. The firewall, internal share and intranet EVE yielded zero candidates under the same join. The VPN range describes those flows. Matching tolerances for publisher-labelled episodes depend on independent links to the original application logs. See `report/REVISION-NOTES.md` for the blinded review handoff.

**Descriptive RF-1 replay.** Direct source-log screens found zero candidate associations for the tested firewall DNS, intranet Apache and OpenVPN records. Other source types and indirect links remain open. Five ACP runs per revision gave median wall times of 14.50 s for P0 and 14.57 s for P1 on the pinned input. Held-out cells remain blank. See `report/REVISION-NOTES.md` for join coverage and resource ranges.

**RF-1 local model baseline.** One fixed RUSSEL explanation request ran four times in each of two sessions with `llama3.2:3b`. With the model unloaded it took 168.75 s and 137.32 s. The six resident-model runs took 79.35–297.60 s (median 111.44 s). Six of eight replies were valid on the first try with zero verifier flags. Two hit the 900-token limit, needed a retry, and were flagged for citing evidence that does not exist. See `report/REVISION-NOTES.md` for settings and scope.

**K1 offline retrieval candidate.** The pinned RUSSEL case exported five flow observations and the same 19 mandatory facts under exact, BM25 and combined reference retrieval. Each observation links to its source line and alert anchor. The export labels rule revisions as unconfirmed where applicable. Chapter 5 records this as an engineering check. Independent relevance and intent sufficiency are pending.

**G1 offline guidance candidate.** A canned reply selected one flow observation and its linked read-only check on the pinned RUSSEL case. The result cited the observation and kept its typed endpoints, case band and uncertainty. The evaluator rejects stale or out-of-budget selections and falls back to a case-alert review. Chapter 5 records the engineering check. Model behavior and independent first-action quality remain unevaluated in this stage.

**U1 first check.** Case Detail and AI link the current case to its raw alerts. Overall Summary and the PDF select the same first non-Note case from the summary sample. The disputed SSDP case retains its neutral title and evidence limits across these views. Saved model content and verifier flags remain available in an expandable section. A simulated live refresh paused while evidence was open and resumed after it closed. Independent first-action quality and hardware live evaluation remain open.

**E1 development preflight.** One local selection reply for pinned RUSSEL case 1 passed the guidance checks and selected the deterministic control's case-alert review. The initially unloaded model took 16.02 s for the selection request. Chapter 5 keeps the held-out cells blank pending independent episode review, a frozen split and agreed stage limits.

**E1 readiness and development pilot.** The archived replay reproduced the combined-method guidance request and candidate evidence. Use the archived EVE with its replay database for RF-1 and document the current Suricata log digest mismatch. The two-case pilot sent the admitted evidence content to the local model. Both full-bundle selections passed and both base-only replies used the deterministic fallback. Displayed first checks matched within each case. See `report/REVISION-NOTES.md` for the blind review and held-out scoring gates.

**Live coverage.** Separate isolated TCP/HTTP and UDP/DNS EVE replays each exercised incremental alert ingestion and case creation. Chapter 5 records the replay from EVE onward. The shared first check works from live case alerts. The richer guidance candidate remains offline-only pending live capture-run provenance checks. Measure physical mirror-to-dashboard visibility separately.

**Physical capture.** Historical analysis 14 recorded TCP, UDP, ICMP and IPv6 ICMP flows. A fresh run on analysis 16 processed traffic from the mirror and produced a case. A poller observed one alert in a committed case 15.0 seconds after first seeing its EVE record. Chromium on a cleaned copy displayed the new case and raw alert. Capture-to-browser latency remains unmeasured.

**Correlation provenance.** Case detail shows which groups contributed to each qualifying R1–R4 run, with its scope, reason and time range. On the pinned RUSSEL replay, A2 recorded 26 qualifying runs across 14 linked cases and matched P1's group rows, case membership, titles, factors and scores. See `report/REVISION-NOTES.md` for the replay and the separate synthetic time-window check.

**Owner-reported SSDP case.** A capture trace found local discovery requests that triggered an ET Open signature. The case now uses an observation title and source/destination wording, with the original signature visible in the alert evidence. The verifier flags unsupported attack claims and disruptive advice that match its SSDP checks, including in the saved explanation. Verification ran on a database copy for this development regression. See `report/REVISION-NOTES.md`.

**Expert-session rehearsal.** The browser uploaded and processed the small demonstration capture in 26.12 s to Awaiting attribution. It showed the case and raw EVE, generated a fresh local explanation in 95.69 s, and exported a one-page PDF. These are single rehearsal measurements on an isolated database copy. The fresh and historical explanations provide scoped verifier examples. Use the review worksheet to record the expert’s independent judgment. [Readiness and scope](../forme/Readiness%20and%20scope.md)

**Cycles (Table 4.12):**

| Cycle | Scope | Status |
|---|---|---|
| C1 | Foundation & offline mode (brief §10 steps 1–4) | Completed (awaiting owner demo) |
| C2 | ACP & risk (steps 5–7) | Completed (awaiting owner demo) |
| C3 | Interpretation (steps 8–10) | Completed (awaiting owner demo) |
| C4 | Real-time mode (steps 11–12) | Completed (awaiting owner demo) |
| C5 | RAG evidence & evaluation (`docs/history/update-1-supervisor-scope.md` items 1, 2, 4, 8a), overall analysis summary | Completed (awaiting owner demo) |

**Demo numbers (Table 4.13):**

| Metric | Value |
|---|---|
| Capture size | 7,629 MB ("big": UNSW-NB15 14/16/17/18.pcap, 13.7 M packets); earlier 568 MB (`27.pcap`) |
| Raw alerts | 1,349 ("big", with its LAN adoption and "Detect attacks from inside the LAN" off; 1,630 before adoption); 233 (`27.pcap`) |
| Alert groups | 1,004 ("big": 25.6% fewer than alerts) |
| Cases | 209 (Critical 6, High 19, Medium 84, Low 93, Note 7); largest case 17% of alerts ("big", rules of change request 4) |
| Reduction % | 84.5% (alerts → cases, "big"; 96.7% before the stricter R2/R3/R4, which had merged unrelated alerts) |
| Processing time | ACP 3–6: 0.15 s for 1,349 alerts; whole analysis 137 s for 7,629 MB (55.8 MB/s) ("big"). `sys_metrics run` on a DB copy (2026-12-06, "unsw" = same 4 pcaps, LAN adoption kept): 171.4 s (44.5 MB/s), CPU mean 25.6% / peak 86.5% (6 cores), memory used peak 3,026 MB of 15.4 GB, largest child (Suricata) peak RSS 1,410 MB |
| LLM seconds per explanation | 91 s mean (46–117 s, 5 cases, `llama3.2:3b`, CPU, 4 threads, ~2,300-token prompt) |
| Verified explanations | 4 / 5 (the fifth flagged correctly: band mismatch; measured before C3 change request 2) |
| Tests passed | 360 / 360 (2026-12-24, after R2 wording) |

---

## 9. Limits and likely questions

**Honest limits:**
1. **NetSeer can only see what the capture saw.** In the "realnetwork" test, the vulnerability scan of
   192.168.100.142 never reached the capture point (zero packets to .142), so nothing could detect it. On a
   switch, capture from the mirror port.
2. **Detection quality is Suricata's.** NetSeer ranks and explains; it adds only the port-scan check.
3. **Independence assumption** in the roll-up. Cases are not truly independent; damping only limits how much
   many cases can add, it does not model dependence.
4. **Factor values are expert choices**, tuned on UNSW-NB15 and the lab captures, not learned. Because the same data
   was used for tuning and for the reported numbers, they show behaviour, not proof of accuracy on new networks.
5. **Small CPU model:** about 1.5 minutes per explanation, and it can still word things wrongly. The verifier
   catches entity, citation, band and overclaim errors, not every subtle error. "4 of 5 verified" is a small sample;
   the planned evaluation uses about 30 cases.
6. **Correlation can still group too much or too little**, for example Suricata decoder events (packet-level anomalies, not attacks) between many hosts on one
   signature (17% of "big"'s alerts in one case).
7. **Inside-LAN rules trade noise for coverage.** With them on, LAN policy traffic (file sharing, chat) raises
   many alerts; with them off, an attacker inside the LAN is seen only through the port-scan check and the rules
   that do not depend on direction.
8. **Real-time mode (C4)** needs the switch mirror port and promiscuous mode; alerts arrive one interval late (measured 11.0–29.5 s, median 17.0 s, at a 30 s interval).
9. **One zone only.** The LAN CIDRs are a flat internal list (subnets and VLANs, no DMZ or multi-tier zones as in
   Zeek's `local_zones`). This fits a small home or office network.

**Likely examiner questions:**

| Question | Short answer |
|---|---|
| Why not machine learning? | Small sites have no labelled data, and every result must be explainable and traceable. Rules are recorded per case |
| Why trust a 3B model? | It never decides anything. It explains prepared facts, must cite them, and the verifier checks every entity and the band |
| Why OWASP + Munir and not CVSS alone? | CVSS scores vulnerabilities, not alerts. OWASP gives a transparent likelihood × impact structure; Munir gives the roll-up |
| Why damp the union? | The plain union depends on how many pieces one attack is split into and saturates to 1 (device risk 100%). Damping fixes both (§4.4) |
| What if threat intelligence is off? | L5 is left out of the mean and the other factors decide; this is the default |
| How is a case traced back? | Case → alert groups → raw alert IDs → original eve.json record (drawer) |
| Why did the reduction % fall? | The earlier figure came partly from merging unrelated alerts. 85% is after fixing that |
| Why EXTERNAL_NET = any, not !$HOME_NET? | NetSeer targets small LANs where the attacker is often inside. With `!$HOME_NET` the "realnetwork" nmap scan from 192.168.100.139 raised no ET SCAN alert; Security Onion also uses `any` for lateral movement. Cost: about 65,000 extra LAN policy alerts on UNSW-NB15, so the Settings toggle turns it off for testbed captures |
| How are internal and external decided? | Same model as Suricata HOME_NET / Zeek `local_nets` / Elastic network direction: the LAN CIDRs (RFC1918 + IPv6 ULA by default, the NIC subnet in live mode, adopted networks offline) are internal; special addresses (broadcast, multicast, loopback, link-local, reserved) are neither devices nor external sources; direction is int→int, int→ext, ext→int or ext→ext |
| Isn't NetSeer passive? | Detection is passive (mirror port). The one exception is the live **discovery scan** at session start: one `arp-scan` of the LAN subnet and `nmap -sS --top-ports 100` from the LAN NIC, so quiet devices (printers, cameras) appear before they send traffic. It runs in its own unit with only raw-socket capabilities; NetSeer drops the alerts its own scan causes; Settings can turn it off where scanning is not allowed |
| Why are devices keyed by IP, not MAC? | Like Security Onion and the Elastic network view, NetSeer has no agent on the hosts, so the IP is the key (attribution and risk are per IP). Agent tools (Wazuh, Elastic Agent) know one host has several IPs; NetSeer only shows a **view** grouped by MAC (a router on two subnets, IPv4 + IPv6). A MAC on 3 or more IPv4 addresses is a router forwarding other hosts' traffic (one capture had a MAC on 253 addresses), so it is not grouped |
| Privacy? | Everything stays on the LAN box unless the admin adds an external key |

---

## 10. Demo script (about 10 minutes)

Use the [supervisor demo and expert-session guide](../forme/Facilitator%20guide.md) for the upcoming review. It gives the rehearsed offline workflow and two scoped evidence examples.

1. **Login** as admin. Point out the session countdown and Extend button.
2. **Network:** show the analyses list. Open "big" (UNSW-NB15). Show the capture checks: the 25-minute gap where a
   file is missing. Optionally start a small upload and press **Stop** to show the clean-up.
3. **Home:** Traffic Volume, then Top 10 Devices at Risk and top cases.
4. **Alerts:** show the packets chart and alert mix in the open Alert overview. Jump to the alert table, apply tick-box filters (e.g. High + Medium), and open one raw JSON record.
5. **Cases:** sort by band. Open a Critical one: timeline, factor table, Attack → Victim. Explain one factor
   end to end, e.g. L3 = 5 because R2 fired.
6. **Devices:** change a device's type (e.g. Server → Guest) and show I1 change in the case's factor table at once.
7. **AI:** open a pre-generated explanation (`cli pregen`), show the Verified badge and ref chips, then one that was
   flagged and why.
8. **realnetwork:** open the multi-destination recon case and show the NETSEER Port scan and ET SCAN evidence, then explain why the .142 vulnerability scan is missing (capture
   placement, limit 1). On Devices, show the map: right-drag to pan, clients under their gateway.
9. **Settings:** configuration (windows, half-life) and the security controls; Information page audit log.

**Before the demo:** pre-generate explanations for the top cases (`python -m netseer.cli pregen <id> --top 5`;
about 1.5 min each); re-analyse older analyses so
they use the current rules; check the screenshots in `docs/screenshots/`.

**Commands:**
```bash
cd ~/FYP2_netseer && . .venv/bin/activate
uvicorn netseer.src.api.main:app --host 0.0.0.0 --port 8000     # then open http://192.168.100.24:8000
pytest netseer/tests                                            # integration tests need the 'suricata' group (log in again after usermod)
python -m netseer.cli run-offline a.pcap b.pcap                 # CLI alternative to the upload page
python -m netseer.cli acp all                                   # build cases for analyses made before C2
curl -sSLo netseer/ai/kb/enterprise-attack.json https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
python -m netseer.cli build-kb                                   # AI knowledge base (rules + ATT&CK + playbooks)
python -m netseer.cli pregen <id> --top 5                       # pre-generate AI explanations for a demo
python -m netseer.eval.acp_metrics <id> --rerun                 # Table 4.13 numbers
python -m netseer.eval.rag_bundles --db <copy> --intent what_to_do --case N --case N --case N --out <dir>   # bundles + prompts, 3 methods, no LLM
python -m netseer.eval.sys_metrics latency                     # Table 4.13: LLM seconds per explanation (read-only)
python -m netseer.eval.sys_metrics run <id> --workdir <scratch> # Table 4.13: time, MB/s, CPU, RAM on a DB copy
```
