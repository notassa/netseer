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
- a **band** (Note, Low, Medium, High) and a breakdown of *why* it got that band;
- the hosts involved (source → destination), a timeline and every raw alert behind it;
- an optional plain-language **explanation** from a local language model, checked by a **verifier** before it is shown.

It also gives a risk score per device.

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
        │  (logger)       (devices,     (alert         (address pair,  (ATT&CK, ports,      (case band;
        │                 MACs, flows)  groups)        5 h; findings) hosts, title)       device risk)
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
| ACP 3–5 | `src/engine/contextor.py`, `linker.py` | Cases, alert groups, titles, ATT&CK tactics, multi-tactic flag; findings |
| ACP 6 | `src/engine/scorer.py`, `rules.py` | Case band and score, device risk; `rules.py` holds every number with its source |
| ACP 7 + AI | `ai/prompt_maker.py`, `rag.py`, `llm_caller.py`, `verifier.py`, `explain.py` | Evidence package, explanation, verification |
| Web | `src/api/`, `web/templates/` | FastAPI + Jinja2 + vanilla JS + Chart.js, no build step |
| Storage | `src/database/schema.sql` | One SQLite file (WAL); pcaps and eve.json per analysis on disk |

**Design choices worth defending:**
- **Suricata's own logs instead of a custom packet parser** (A3). eve.json already has flows, DNS, TLS, HTTP, DHCP and
  MACs, so NetSeer reads metadata without a second parser.
- **Missing values stay "unknown"** and are never guessed (A2). An unscored alert gets no score; it is not counted as safe.
- **Deterministic and traceable.** Every case records which rule linked it, and every alert ID is kept, so any
  number on screen can be traced back to raw alerts.

---

## 3. ACP: from alerts to cases (A4)

### 3.1 Cases first, then alert groups (ACP 3–4)
A **case** collects alerts with the same source and destination address, within **5 hours of the case's first alert**.
A later alert starts a new case. The signature does not matter, and A→B and B→A are two cases.

Inside a case, alerts with the same **(source IP, destination IP, signature ID, protocol, destination port)** form one
**alert group**. There is no separate time gap. This is *volume reduction*, not false-positive removal: no alert is
thrown away.

Suricata's seven "invalid checksum" alerts (SIDs 2200073–2200079) stay visible but are left out of cases and scores.

### 3.2 Links between alerts (ACP 4)
| Rule | Fires when | Effect |
|---|---|---|
| Multi-tactic host | One internal host has priority 1–2 alerts from **≥ 2 rules** covering **≥ 3 ATT&CK tactics** within **8 hours**, in any order | Marks the host's cases and adds one score of 73 to the device. Never merges cases or changes a band |
| Finding (shared host) | Cases have priority 1–2 alerts with the same internal host in the same role and the same Suricata category, within **5 hours**, with **≥ 2 peers** | Links the cases on the Findings tab. Never merges cases or changes a band |

**ATT&CK tactics do not form cases.** A flagged case lists its tactics in the order first observed, for display only.
Only about 26% of the rules carry ATT&CK information, so many captures cannot raise the flag.

**Why these rules replaced R1–R4 (2026-12-26).** The old rules linked groups inside a 30-minute window, and their
thresholds had no published source. The current ones are adapted from Microsoft Sentinel (case), Debar & Wespi (2001)
and Valeur et al. (2004) (finding), and an Elastic detection rule (multi-tactic). The case page shows each source under
"How this works". The time windows were not tested on independently labelled episodes.

### 3.3 Case enrichment (ACP 5)
The title names the most frequent signature and the two addresses. The evidence also includes classtypes, ATT&CK
tactics and techniques, directions, ports and internal hosts. The Case page shows the **Source → Destination** pairs
with device names. Direction alone does not show who attacked whom.

### 3.4 Attacks from inside the LAN (A3)
Suricata, unlike Snort's sfPortscan, ships no port-scan detector; its scan rules match specific probes. Many ET
rules also only match `$EXTERNAL_NET → $HOME_NET`, so a scan from *inside* the LAN raised nothing. Fixes:
1. **"Detect attacks from inside the LAN"** (Settings, on by default) runs Suricata with `EXTERNAL_NET = any`, so
   those rules also fire for an inside attacker. Its cost is LAN policy alerts: on the UNSW-NB15 testbed it adds
   about 65,000 (file sharing and chat between the testbed hosts), so it is turned off for that dataset.
2. From flow records, an internal source that contacts **≥ 50 ports, or ≥ 5 sensitive ports, on one host within one
   clock minute** gets one alert: SID 9000001 "NETSEER Port scan: N ports probed" (attempted-recon, priority 3,
   ATT&CK T1046). It then goes through ACP like any other alert. A slower scan is missed.
3. ET SCAN signatures are read as `attempted-recon` (ET files many under "bad-unknown").

---

## 4. Risk model (A5, version A5-2.2)

### 4.1 Basis
Cases and devices are rated separately, by published rules:
- **Priority → severity:** Security Onion's mapping.
- **Scores 73 / 47 / 21:** the top of Elastic's severity ranges.
- **Case band = most severe alert:** Microsoft Defender's convention.
- **Device risk:** Elastic entity risk scoring, with one change of our own (§4.3).

Most of these sources are vendor documentation and rule code, not peer-reviewed research. The combination is NetSeer's
own. It replaced the OWASP-style factors and the roll-up from Munir (2014) on 2026-12-26. Munir remains only as the
source of the descriptive alert-mix chart.

### 4.2 Case band and score
| Most severe Suricata priority in the case | Band | Score |
|---|---|---|
| 1 | High | 73 |
| 2 | Medium | 47 |
| 3 | Low | 21 |
| 4 or missing for all alerts | Note | none |

- The case stores the deciding alert, so "why is this High?" is always answerable.
- The number of alerts does not raise the band. **No case can be Critical**: Suricata's top priority maps to High.
- Threat intelligence, device type, direction, port and `signature_severity` are shown as evidence. They change no score.

### 4.3 Device risk
`risk = Σ (s_k / k^1.5) ÷ Σ_(k=1..10,000) (1 / k^1.5)`, scores sorted highest first. The divisor is 2.5924.

- Each Suricata rule counts **once** per device, with its highest score in the last 30 days. Elastic counts every
  alert; counting each rule once is NetSeer's change, so one noisy rule cannot raise a device by volume.
- The multi-tactic flag adds one score of 73. There is no time decay.
- Levels: Info below 20 · Low 20 to below 40 · Medium 40 to below 70 · High 70–90 · Critical above 90. Critical is not
  reachable, because no input is above 73. Info means little alert evidence, not safe.
- A device can be Low while one of its cases is High. The dashboard shows both.
- **No network health** (removed 2026-12-03, owner decision): risk is per case and per device.

### 4.4 Worked example (A5.6, a unit test)
Scores 70, 45, 21, 21, 21 from five rules: 94.4547 ÷ 2.5924 = **36.44**, level Low. These are Elastic's published
example scores. Elastic prints 36.16, which matches dividing by the infinite sum.

| Rules on the device | Risk | Level |
|---|---|---|
| One High rule (one alert or 1,000) | 28.16 | Low |
| One High and one Medium rule | 34.57 | Low |
| Three High rules | 43.53 | Medium |

---

## 5. AI explanation and verifier (A6–A8)

### 5.1 Evidence package
Every fact gets an ID: `E#` for alert groups, hosts, device types, TI, the deciding alert, the band and the timeline;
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
- **Analysis overview on Home** covers every case of the selected analysis. NetSeer writes the totals, the table of alert classes, up to ten devices at risk, the **Cases Need Review** list and its steps without the model. The list shows up to ten cases from the highest band that still has cases marked New, or cases that gained alerts after they were marked. The steps are adapted from NIST SP 800-61r3 (Nelson et al., 2025) and Kersten et al. (2023); the expected / not sure / confirmed structure is a project design. Cases with equal scores are ordered by signals adapted from Elastic's triage guide (device risk, alert diversity), then recency; the order is a project decision. Limits: ranking does not detect false positives, and the steps have not been tested with users.
- **Verifier** before display: (1) schema, retried once; (2) every claim cites an existing E#/K#; (3) every IP, port,
  SID, CVE, ATT&CK ID, count and time exists in the evidence (a time window may end at the next full minute); (4) overclaim: "was compromised" is flagged unless the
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
| Cases | Ranked by band then score → detail: case summary, timeline, score breakdown, Source → Destination, groups, raw alerts; Findings tab |
| Devices | Expandable network map first, with jump links to the internal inventory (MAC, vendor, hostname, services, type, risk), Networks and External sources. Attribution prompt |
| AI | **Generate Overall Summary** above the Case picker, dedicated summary view and history for the selected analysis, explanation with the verifier badge, viewable and copyable prompt, ref chips, progress % and Stop, saved explanations (admin can clear) |
| Information | Admin audit log (account activity and process log, with IP and MAC) and NetSeer details (the box's CPU, memory, temperatures, network cards) |
| Settings | Theme, accounts and the auto-logout toggle, configuration (upload limit, live interval, retention, LAN, inside-LAN rules), AI keys, KB rebuild, vendor list, Detonate (factory reset: password + typed word) |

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
  External source pop-up. The online MAC vendor lookup (maclookup.app, no key) is also off by default; when on, it sends
  only the 6-hex-digit vendor prefix.
- Mapped to ISO/IEC 27001:2022 Annex A and OWASP ASVS 5.0 (report Table 4.9/4.11).

---

## 8. Results (report Tables 4.12 and 4.13)

Updated after every change that moves a number. How each step was checked: `docs/history/build-record.md`.

Chapter 4 uses the two tables below. Chapter 5 is reserved for RF-1 results and Chapter 6 answers the objectives. The measurements behind them (AIT replay baseline, P0/P1 comparison, local model timing, retrieval and guidance checks, first check, live and physical capture, SSDP case, expert rehearsal) are recorded once, in `report/REVISION-NOTES.md`. Word finalisation on Windows and the live-mode screenshot are still pending.

**Cycles (Table 4.12):**

| Cycle | Scope | Status |
|---|---|---|
| C1 | Foundation & offline mode (brief §10 steps 1–4) | Completed (awaiting owner demo) |
| C2 | ACP & risk (steps 5–7) | Completed (awaiting owner demo) |
| C3 | Interpretation (steps 8–10) | Completed (awaiting owner demo) |
| C4 | Real-time mode (steps 11–12) | Completed (awaiting owner demo) |
| C5 | RAG evidence & evaluation (`docs/history/update-1-supervisor-scope.md` items 1, 2, 4, 8a), overall analysis summary | Completed (awaiting owner demo) |

**Demo numbers (Table 4.13):** the case, group, band and reduction figures below were measured with the old rules
(before 2026-12-26). Do not present them as results of the current rules; use the CTU-SME-11 figures in `REVISION-NOTES.md`.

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
| Tests passed | 415 / 415 (2026-12-26, sourced ACP rules) |

---

## 9. Limits and likely questions

**Honest limits:**
1. **NetSeer can only see what the capture saw.** In the "realnetwork" test, the vulnerability scan of
   192.168.100.142 never reached the capture point (zero packets to .142), so nothing could detect it. On a
   switch, capture from the mirror port.
2. **Detection quality is Suricata's.** NetSeer ranks and explains; it adds only the port-scan check.
3. **A case band follows one alert.** One wrongly prioritised rule can make a case High, and many Medium cases share the
   same score, so their order depends on the tie-break.
4. **The thresholds are borrowed, not validated.** They come from vendor documents and published rules. The case window
   and the device levels were not tested on independently labelled episodes.
5. **Small CPU model:** about 1.5 minutes per explanation, and it can still word things wrongly. The verifier
   catches entity, citation, band and overclaim errors, not every subtle error. "4 of 5 verified" is a small sample;
   the planned evaluation uses about 30 cases.
6. **Cases can group too much or too little.** One case holds one address pair for up to 5 hours, so unrelated alerts
   between two hosts share a case, and a scan of many hosts gives one case per host.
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
| Why not OWASP likelihood × impact or CVSS? | CVSS scores vulnerabilities, not alerts. OWASP factors need an analyst's judgement. An earlier version filled them in by rule and was replaced, because the values had no published source |
| Why does each further score count less? | So that volume alone cannot push a device to the top. The formula is Elastic's; counting each rule once is our change (§4.3) |
| Why do ATT&CK tactics not join alerts into one case? | A shared tactic does not prove one attack. The multi-tactic flag marks the host instead (§3.2) |
| What if threat intelligence is off? | Nothing changes in the scores: threat intelligence is evidence only, and off by default |
| How is a case traced back? | Case → alert groups → raw alert IDs → original eve.json record (drawer) |
| Why did the reduction % change between versions? | The case rules changed. Fewer cases can also mean that unrelated alerts were merged, so reduction is not a quality score |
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
5. **Cases:** sort by band. Open a High one: timeline, score breakdown, Source → Destination. Show the deciding alert
   and "How this works" with the source of each rule.
6. **Devices:** show the risk score beside the number of alerts and different rules. Point out that a device can be Low
   while one of its cases is High.
7. **AI:** open a pre-generated explanation (`cli pregen`), show the Verified badge and ref chips, then one that was
   flagged and why.
8. **realnetwork:** open the multi-destination recon case and show the NETSEER Port scan and ET SCAN evidence, then explain why the .142 vulnerability scan is missing (capture
   placement, limit 1). On Devices, show the map: right-drag to pan, clients under their gateway.
9. **Settings:** configuration and the security controls; Information page audit log.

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
