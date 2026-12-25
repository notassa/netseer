# NetSeer — Concepts (single source of truth)

**Decisions:** FastAPI backend · Ollama local LLM (llama3.2:3b) · offline mode **and** real-time mode, with real-time built after offline · the code follows the existing `netseer/` skeleton · hybrid risk model (OWASP-style factors per case, probabilistic roll-up for devices and the network).

Source of requirements: `dump.md`. When this file and other docs disagree, this file wins.

---

### A0. Glossary
| Term | Meaning |
|---|---|
| **Alert** | One Suricata alert event from eve.json. |
| **Alert group** | Alerts with the same (src_ip, dest_ip, SID, proto, dest_port) and no silence longer than the aggregation gap. Reduces volume; removes nothing. |
| **Aggregation gap** | The longest silence inside one alert group (default 300 s). |
| **Case** | Alert groups linked by R1–R4, or one unlinked group (rule "single"). Called a **case** (renamed from "possible incident" on 2026-12-03, owner decision): NetSeer correlates alerts and never confirms an incident in the NIST SP 800-61 sense, so a set of linked alerts to review is a case, as in SOC case management. Recon is always its own case. |
| **Correlation window** | The longest quiet gap inside one case (default 30 min). It does not cap a case's length. |
| **Multi-destination match (R2)** | One source matches the same SID across at least five destination values inside the window. |
| **Fan-in (R3)** | ≥5 sources hit one destination with the same SID inside the window. |
| **Tactic progression (R4)** | On one internal host, a later group shows an ATT&CK tactic further along the kill chain than an earlier group. |
| **Band** | Note / Low / Medium / High / Critical, from the OWASP matrix of the likelihood and impact levels (A5.3). The main ranking. |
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
- **Device context:** NetSeer's own machine is named **NetSeer** in every analysis (a device with one of its NIC MACs, or, in a capture without MACs, one of its IPs); this name comes before DHCP/mDNS names. MAC → vendor (Wireshark `manuf` list with 24/28/36-bit blocks, updatable from Settings; the offline IEEE OUI file until it is downloaded; when both have no entry and the setting `mac_lookup_online` is on (default), maclookup.app is asked with the OUI only, never for randomised MACs, and the answer, found or not, is cached in `ti_cache` (`maclookup:<OUI>`) until Detonate), DHCP hostname, mDNS names (Suricata `mdns` responses: A/AAAA and SRV names, random UUID/hex privacy names skipped; SRV ports added as advertised services), DNS names, observed services, and a **software profile** (`devices.profile_json`, shown read-only in the device pop-up, not scored and not sent to the LLM): as a client, HTTP user-agents (`http.http_user_agent`), TLS JA3 (`tls.ja3.hash`) and JA4 (`tls.ja4`) and SSH client software (`ssh.client.software_version`); as a server, SSH server software (`ssh.server.software_version`) and TLS certificate subject and issuer (`tls.subject`, `tls.issuerdn`). At most 5 distinct values per field; `ja3-fingerprints` and `ja4-fingerprints` are on in `netseer.yaml`.
- **Packets/hour graph:** sum `flow.pkts_toserver + pkts_toclient` per hour. Alerts alone carry no packet counts.
- **Rulesets:** ET Open plus the abuse.ch Suricata sets (SSLBL, URLhaus, ThreatFox), managed with `suricata-update`. Many ET rules carry `metadata: mitre_tactic_id, mitre_technique_id, signature_severity, attack_target`; use them directly.
- **Detect attacks from inside the LAN** (setting `inside_rules`, default on): Suricata runs with **EXTERNAL_NET = any** (HOME_NET stays the analysis's LAN). Many ET rules are written `$EXTERNAL_NET → $HOME_NET`; with the default `!$HOME_NET` an attacker inside the LAN never matches them (the "realnetwork" capture: an nmap scan from 192.168.100.139 raised no ET SCAN alert). The cost is LAN policy alerts: on UNSW-NB15 ("big") it adds about 65,000 (BitTorrent, portmap, ICQ between the testbed hosts), so turn it off for testbed captures.
- **Ignore NetSeer and Tailscale alerts** (setting `ignore_own_traffic`, default off, development only): live sessions do not store alerts on flows the NetSeer LAN NIC started, or on UDP 41641 to or from it. Flows, traffic, devices and eve.json are kept; offline analysis is unaffected. Keep it off for evaluation results.
- **ET SCAN signatures are read as `attempted-recon`.** ET files many of them under `bad-unknown` or `misc-activity`; the rule's own category stays in the alert's category and raw JSON.
- **IP names and threat intelligence are global** and kept until Detonate: every name seen for an IP (DNS answers, TLS SNI, HTTP host, DHCP) goes into `ip_names` and fills the names an analysis lacks; AbuseIPDB/VirusTotal results stay in `ti_cache`, so each IP is looked up once.
- **NetSeer port-scan check (the one thing NetSeer detects itself).** Suricata has no port-scan tracker. From `flow` events, a source that probes **≥ 50 TCP ports on one host** (flows with ≤ 3 packets to the server) gets one alert per host: SID 9000001 "NETSEER Port scan: N ports probed", classtype attempted-recon, priority 2, ATT&CK TA0007/T1046. It is deterministic and goes through ACP like any Suricata alert, so those alerts can link through R2 when the same SID matches across several destinations. For one-port-many-hosts activity, Suricata signatures can supply scan evidence while R2 links related alerts.
- **Capture placement matters.** On a switch, a capture sees only the traffic that reaches its port. In "realnetwork" the vulnerability scan of 192.168.100.142 never reached the capture (zero packets to .142), so nothing can detect it; use the switch's mirror port (C4).

### A4. Aggregation & correlation: deterministic rules, each one recorded
- **Aggregate** on the key `(src_ip, dest_ip, signature_id, proto, dest_port)`. A gap longer than the aggregation window (default 300 s, configurable) starts a new group. A group stores first_seen, last_seen, count, a representative alert and every raw alert ID. Report this as *volume reduction*, never as *false-positive removal*.
- **Correlate** groups into a *possible* case when a rule fires within the correlation window (default 30 min, configurable). The window is the **longest quiet gap** allowed inside a case: a group joins when it starts within the window of the latest end so far, so a slow scan that keeps going stays one case however long it lasts.
  - R1: same attacker → same victim, different SIDs
  - R2: one source → ≥5 destination values **with the same SID**. R2 alone describes a multi-destination match. Scan attribution needs separate evidence.
  - R3: ≥5 sources → one destination **with the same SID** (brute force / DoS)
  - R4: MITRE tactic progression on one internal host: a later group shows a tactic **further along the kill chain** (ATT&CK tactic order) than an earlier group (e.g. Initial Access → Execution → C2). Two tactics in reverse order do not fire it.
  - **Recon stays its own case:** groups of recon classtypes (attempted-recon, network-scan, successful-recon-*) link only with recon groups, and R4 leaves them out. A case that follows a recon case on the same hosts shows "Preceded by recon" with a link.
  - The title uses the widest rule that fired (R4 > R3 > R2 > R1). An R2 title reads "Alerts across N destination addresses", with N counting the known destination addresses in the case. Source signatures remain in the evidence. L3 keeps its existing weight and describes the shared signature match.
  - A single-group case for ET Open SID 2019102 on UDP destination port 1900 is titled "SSDP discovery requests observed". The detail shows source and destination and keeps the sensor signature in Alert groups and Raw alerts. The signature identifies a discovery pattern. Intent and service impact require further evidence.
- Same SID for R2/R3: without it, unrelated signatures between busy hosts chained into one case (on UNSW-NB15 the two largest cases held 43% of the alerts). Forward order for R4: it gets the strongest L3 (9), so it must mean an actual progression.
- Each case stores *which rules linked it*. Each qualifying rule run records the applicable scope, time range, quiet-gap setting, reason and exact alert-group IDs under a versioned case evidence record. The case detail identifies the groups for each run. A rule can apply to a subset of the case. For R2/R3 the detail reports the distinct known addresses and indicates missing endpoints. Older linked cases gain run details on reprocessing. Windows are tuned on UNSW-NB15.

### A5. Risk scoring (hybrid model): fills dump.md's "based on ?"

#### A5.1 Basis: what was taken from Munir (2014)
The reference thesis (Munir, R., 2014, *A Quantitative Security Assessment of Modern Cyber Attacks*, PhD thesis, University of Bradford; local copy in `docs/`, not committed) offers three techniques:

| Thesis technique | What it does | Fit for NetSeer | Verdict |
|---|---|---|---|
| Ch.3: CVSS severity counts per node → probability of attack; inclusion–exclusion union over nodes → department → whole network (example result: 28.9%) | Scores **vulnerability-scan** data (Nexpose) | NetSeer has no vulnerability scanner, so the inputs don't exist. The **aggregation step** transfers: P(at least one) = 1 − Π(1 − pᵢ) is the closed form of the thesis's inclusion–exclusion sums (Eq. 3.17, 3.27) **under an independence assumption the thesis does not state** (it never defines P(Nᵢ) or the intersections, and its department results are not internally consistent, e.g. Eq. 3.3 vs 3.18), so cite the method, not its numbers | **Adopt the aggregation** for device and network roll-up (A5.4) |
| Ch.4: OWASP Risk Rating (8 likelihood + 8 impact factors, each 0–9, averaged; levels [0,3) Low, [3,6) Medium, [6,9] High; 3×3 matrix → Note/Low/Medium/High/Critical) | Rates one scenario by hand | The factors are manual and subjective, and business-impact factors (financial, reputation) can't be known from traffic. The **structure** is transparent and suits non-experts | **Adapt**: evidence-derived factors on the same 0–9 scale, the same levels and the same matrix (A5.2–A5.3) |
| Ch.5: SL(Aᵢ) = nᵢ / N per classtype and per priority, read as "X% secure" | Shares of alerts | Not a risk measure: shares dilute (adding low-priority alerts shrinks every other share), and "46.4% of alerts ⇒ 53.6% secure" doesn't follow. Its classtype → priority table (Table 5.3) is useful | **Descriptive only**: "alert mix" chart (A5.5); classtype priorities inform factor I3 (I3 raises attempted-dos and default-login-attempt above Table 5.3's Medium) |

**Citation note.** The thesis is from 2014, so it breaks the "latest 5 years" rule. Cite it as methodological precedent only. The primary sources are the **OWASP Risk Rating Methodology** (OWASP Foundation), **NIST SP 800-30 Rev.1** (risk = f(likelihood, impact)) and **CVSS v4.0** (FIRST, 2023; environmental requirement modifiers).

#### A5.2 Case factors (0–9 scale, computed automatically from evidence)
**Likelihood factors.** L = mean of the available factors.

| ID | Factor | Values |
|---|---|---|
| L1 | Detection confidence | Suricata priority 1/2/3/4 → 9/6/3/1. If ET `signature_severity` is present it overrides: Critical 9, Major 7, Minor 4, Informational 1, except **Informational, which yields to the priority** (ET marks many real scans Informational). Take the max over the case's groups |
| L2 | Activity volume | min(9, 3·log10(1 + n_alerts)) |
| L3 | Correlation strength | single 2 · R1 6 · R2 5 · R3 7 · R4 9 |
| L4 | Exposure | ext→int 9 · int→ext 7 · int→int 6 · ext→ext 1 (dominant direction of the case) |
| L5 | Threat reputation *(optional)* | max(AbuseIPDB confidence/100, min(1, VT malicious engines/5)) × 9. **Raise-only:** it enters the mean only when it is above the mean of L1–L4, because no reports is not evidence of safety (and TI runs only for the top cases' IPs, so a two-sided L5 would lower exactly those). **Left out** when TI is off or the result is unknown (VT with no engine results); unknown never counts as safe. VT is scaled by engine count because a ratio over ~90 engines stays near 0 even for known-bad IPs |

**Impact factors.**

| ID | Factor | Values |
|---|---|---|
| I1 | Asset criticality | Highest value among the internal devices involved, from Device Attribution (A14). **Not part of I since model A5-1.2:** kept as evidence; not used in any score since network health was removed (2026-12-03) |
| I2 | Service sensitivity | 9: ports 21, 22, 23, 139, 445, 1433, 3306, 3389, 5432, 5900 · 6: 80, 443, 8080, 8443 · 4: other |
| I3 | Potential technical impact (by Suricata classtype; worst in the case) | 9: trojan-activity, command-and-control, successful-admin, successful-user · 8: attempted-admin, shellcode-detect, exploit-kit · 7: attempted-user, web-application-attack · 6: attempted-dos, denial-of-service, default-login-attempt, credential-theft · 3: attempted-recon, network-scan, successful-recon-limited · 2: policy-violation, misc-activity · 1: not-suspicious · 4: other/unknown |

**Impact combination.** The attack type sets the ceiling, and the service scales it:

`I = I3 × (0.5 + 0.5 × I2 / 9)`

Why not a plain mean: averaging let the service outvote the attack type. With a mean, an external port scan against an SSH server came out Critical. With the modifier, a scan stays at most Medium impact, while malware traffic on a workstation stays High.

#### A5.3 Band and sort score
- **Levels** for L and for I: Low [0,3) · Medium [3,6) · High [6,9].
- **Band** comes from the OWASP matrix:

| Likelihood \ Impact | Low | Medium | High |
|---|---|---|---|
| **Low** | Note | Low | Medium |
| **Medium** | Low | Medium | High |
| **High** | Medium | High | Critical |

- **Score** R = 10 · (L/9) · (I/9), on a 0–10 scale (NIST likelihood × impact). Cases sort by band first, then by R, then first_seen and id, so ties always come out in the same order.
- **Breakdown** (stored as `factors_json`): every factor's value, the evidence it came from (alert IDs, device, port, classtype) and a one-line reason, e.g. `"L2": {"value": 6.0, "why": "100 alerts"}`. The UI and the LLM both read it, so "why is this High?" is always answerable from stored data. It also carries `_meta`: the model version (`A5-1.0`; bump it when A5 rules change) and data-quality flags (`unattributed_devices`, `no_internal_device`, `ti_checked`). The case page shows them under the factor table, and an unconfirmed device type becomes an unknown in the LLM evidence.

#### A5.4 Device risk (probabilistic roll-up from Munir Ch.3, rank-damped)
- **Per-case probability proxy:** pᵢ = (Rᵢ / 10) · 0.5^(ageᵢ / half_life). Note-band cases are excluded. Age runs from the case's last_seen to the analysis end (offline) or to now (live). `half_life_days` is one configurable value: **0.125 days (3 h) by default for the demo**, so risk visibly fades, and 7 days for production. Elastic's 30-day entity-risk default is a lookback window, not a half-life.
- **Rank-damped union.** Munir's union P = 1 − Π(1 − xᵢ) assumes independent events. Its result also grows with the *number* of cases, and that number depends on how the contextor splits the same alerts. NetSeer therefore damps each term by its rank (p = 1.5). This exponent is a **NetSeer heuristic**: no published source states it. Elastic's docs give no formula, but their worked example (70, 45, 21, 21, 21 → 36.16) matches Σ score/k^1.5 ÷ 2.612, the same rank weight (our inference). It is justified by the split-stability measurement below:
  `D(x₁ ≥ x₂ ≥ … ≥ xₙ) = 1 − Π_k (1 − x_k / k^1.5)`
  - One value: D = x, which is the plain union.
  - Adding values never lowers D.
  - D stays below 1 even for unlimited values, because Σ k^-1.5 converges, so it does not saturate.
  - It hardly changes when one case is split into two. On UNSW-NB15 the (since removed) network health was 56/55/55 at correlation windows of 60/30/5 minutes, against 7/2/0 for the plain union.
- **Device risk:** P(d) = D over pᵢ of the cases involving device d, shown as a percentage. The device's **colour and label are the worst band** among its non-Note cases (Low when it has none), so a device in a High case always shows High. Percentage cut-offs (<40 Low · 40–69 Medium · 70–89 High · ≥90 Critical) are not used for device colours: pᵢ = R/10, and R ≥ 9 needs L and I both ≥ 8.5, so %-based device colours disagreed with the bands. Home lists as "devices at risk" those whose worst band is Medium or above, by P(d).
- **Network health removed (2026-12-03, owner decision):** NetSeer no longer computes a network risk P(N), a 0–100 health score or the Home gauge. Risk is shown per case (band, R) and per device (P(d), worst band). Asset criticality (I1) stays as evidence only. The reviews below are kept as history.
- **Model evaluation** (`eval/risk_eval.py`, report only): sensitivity (% of bands that change when one factor moves ±20%), ablation (band counts with each factor removed: L factors left out, I1/I2/I3 set to Unknown 5 / other 4 / other 4) and Spearman agreement with an expert's ranking (`--expert ranks.csv`). `eval/unsw_validate.py` also counts **suppressed** attacks: ground-truth attacks matched only by Low or Note cases count as missed.
- **Weighted-sum alternative reviewed (2026-11-18):** an owner spec (since removed) proposed a 5-factor weighted sum. Not adopted: our R never collapses to zero (L is a mean, I scales attack impact by 0.5–1.0), the spec drops attack type, service and direction, and its "critical asset + severity ≥ 0.67 → High" floor would make scans of servers High (A5.2 keeps them at most Medium). Its audit fields, stable ordering and evaluation tasks were adopted above.
- **Redesign review (2026-11-18, `docs/history/risk-scoring-redesign.md`):** adopted: I1 counted once (above), k^1.5 relabelled as a NetSeer heuristic, health framed as a triage index; model version A5-1.1. Not adopted: weighted-mean roll-up (it is not monotonic: one Critical case at 0.9 plus ten Low at 0.1 averages 0.17, so more cases would raise health), EMA alert intensity (source metrics inconsistent), a fixed lookback window instead of the half-life. Deferred: ATT&CK-breadth signal (≥3 distinct tactics on one host), a new feature needing its own spec.
- **Aggregation review (2026-11-24, model A5-1.2, owner go-ahead):** adopted Option B and the short demo half-life; kept D. A clamped rank-sum saturates ([0.9, 0.9] → 1). Elastic-style normalisation caps one maximum case at 38%, so health could not approach 0. No rank aggregation can keep "adding never lowers" and also guarantee "a split never raises" for identical cases (only max() does), so the test bounds the rise of D to below 0.09.

#### A5.5 Alert mix (Munir Ch.5, descriptive only)
On the Alerts page, show nᵢ / N by classtype and by severity (the Suricata priority shown as High, Medium, Low, Info) as a scrollable horizontal bar chart titled **"Detected Alert Classes"** (with the note that shares are not risk). It never feeds any score.

#### A5.6 Worked example (use as a unit-test fixture)
LAN 10.0.0.0/24. Server 10.0.0.5 is typed **Server** (I1 9). Workstation 10.0.0.23 is typed **Workstation** (I1 6).

**Case (a): external sweep, 60 alerts, R2, ET Minor, attempted-recon, SSH on the server.**
- L = (4 + 5.36 + 5 + 9) / 4 = **5.84** → Medium
- I = 3 × (0.5 + 0.5 × 9/9) = **3.0** → Medium
- Band **Medium**; R = 10 × 0.649 × 0.333 = **2.16**

**Case (b): workstation → external C2, 12 alerts, single, ET Critical, trojan-activity, port 443.**
- L = (9 + 3.34 + 2 + 7) / 4 = **5.34** → Medium
- I = 9 × (0.5 + 0.5 × 6/9) = **7.5** → High
- Band **High**; R = 10 × 0.593 × 0.833 = **4.94**

**Roll-up (no decay):**
- P(server) = 0.216; P(workstation) = 0.494 (one case each, so D = p)

### A6. RAG: what is retrieved, and how
The knowledge base lives in SQLite (`ai/kb/build_kb.py`), **built offline** once and rebuildable from Settings:
1. `kb_rules`: parsed rule text and metadata (msg, classtype, MITRE IDs, CVE, attack_target) for every loaded SID.
2. `kb_attack`: MITRE ATT&CK Enterprise via `mitreattack-python` from a locally stored STIX bundle.
3. `kb_classtype`: Suricata `classification.config`, rewritten in plain language.
4. `kb_playbooks`: short guidance for non-experts per category (scan, brute force, malware/C2, exploit attempt, policy, DoS), aligned with NIST SP 800-61 Rev.3.

Retrieval is hybrid and deterministic first: keyed lookup (SID → rule → technique → mitigations), then SQLite **FTS5/BM25** over playbooks. Embeddings are out of scope.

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
- **Case Prompt Maker buttons:** "Explain simply", "What should I do now?", "Is this serious?", "Explain technically". They share case facts and use intent-specific instructions and required-evidence checks (A6).
- **Generate Overall Summary:** uses the header-selected analysis. The prompt contains its total alerts, cases and internal devices, its full case-band breakdown and up to five non-Note cases ranked by score. It asks for a short plain-language triage summary with cited facts, a first case to review where one is listed, evidence limits and up to three prioritized defensive checks. The checks explain what to look for and when to ask IT for help. Saved summaries belong to the analysis and remain available when its cases are rebuilt. The bands belong to individual cases. With zero cases, the page shows the empty state without calling the model.
- **Explanation cache key:** case or analysis, intent, evidence package, system prompt, intent template, model and verifier version; changing any of them gives a new explanation.
- **G1 offline guidance candidate:** a separate reply contract lets a model select a scoped operational observation and a read-only step. NetSeer renders the observation, case band, first check, escalation condition and uncertainty from case evidence and fixed wording. The request carries observation IDs and types. The private export keeps the typed observations and their locators. The request identifier binds the reply to its evidence and policy. A missing or rejected reply yields deterministic guidance.

### A8. Hallucination check (verifier)
1. Schema check (pydantic; retry once).
2. Citation check: every claim and action cites an existing `E#`/`K#`.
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
| Home | Current analysis card (name, status, events, alerts, total traffic in the Data Representation unit, cases, devices) on top, then the **Traffic Volume** line chart (amount per bin in the Data Representation unit; time-axis bin set in a pop-up from a small gear button at the bottom left of the chart: whole number 1–1000 plus seconds/minutes/hours, Apply/Reset; y-axis fixed; traffic is stored in 5 s steps, so a bin is rounded up to a multiple of 5 s (up to 1000 h) and the pop-up says so; at most 2,500 points; when the bins need more than 8 px each the chart grows wider than the card and scrolls sideways, opening at the earliest time (left), with the legend and axis title on the left and the gear fixed; x-axis time in UTC as HH:MM for whole-minute bins, else HH:MM:SS; one view, stacked lines: INT>INT purple, INT>EXT blue, EXT>INT orange; split by packet direction, flows spread evenly over their duration so small bins are estimates, link-local/multicast/broadcast counts as LAN, EXT>EXT not shown), then **Top 10 Devices at Risk** (up to 10 eligible devices ordered by P(d) as specified in A5.4) and top 5 cases (band chip, title, time) |
| Network | **Protocols** and **Traffic Volume** for the selected analysis appear above Traffic Source and Analyses. **Traffic Source** card: the Session list offers New session (required Session Name, field flashes red if empty), Add to: <session>, or Network Adapter (mirror + LAN NIC pickers); one-file-at-a-time upload into a **session**, live NIC status and stall messages, **analyses browser** beside Traffic Source on wide screens and stacked on narrow screens. The table frame scrolls vertically up to a responsive 200–320 px cap and keeps its header visible. The columns are Name, Mode, Status, Alerts and Created. clicking a row opens a pop-up with its details and actions (open, rename, files, Info, re-analyse or live **Reprocess** (if another analysis is already queued or running, a pop-up names it and offers **Queue** or **Cancel**; runs go one at a time), admin **note**, delete as admin), **Stop** a queued/running analysis (admin; kills Suricata, clears its results, keeps the capture; status `stopped`, can be re-analysed). Traffic Volume uses the same chart as Home. The Protocols card holds two pie charts side by side, **Protocol** (transport: TCP, UDP, ICMP…) and **App protocol** (Suricata app_proto; missing or failed = unknown), for the whole network (each flow with a LAN end counted once), in the Data Representation unit (bits/bytes/packets), 7 largest slices + Other, legend with each slice's share %, tooltip with share and flows |
| Alerts | The **Alert overview** opens by default above the filters and paginated results and links directly to the alert table. It contains **Packets per *x* minutes** and **alerts per *x* minutes** charts side by side, each with its own gear pop-up for the time-axis bin (1–1000 s/min/h, rounded up to whole minutes because both are stored per minute; up to 1000 h); like Traffic Volume, a chart whose bins need more than 8 px each grows wider than its card and scrolls sideways on its own, opening at the earliest time (left), gear fixed, **top 5 devices by alerts** (sent, received, total), **alert mix** chart (A5.5). The alert table shows Alert ID, Time (UTC), Source (:port), Destination (:port), Proto, Class, Severity (**Severity** = Suricata priority as a colored chip High, Medium, Low, Info, which is not a risk band; ET `signature_severity` is kept for scoring and the raw JSON, not shown as a column). The collapsible **Filters** frame supports (search, source and destination as exact IP, prefix or CIDR, SID, port on either side, UTC time range, and tick boxes for severity, direction, proto and class; ticked values in one group are OR-ed, groups are AND-ed; active filters show as removable chips and invalid typed values are ignored with a note); clicking a row opens a **pop-up** with structured alert details (signature, SID, direction, connection, MITRE when present) and the raw eve.json record with a Copy button. Slow in-app GET navigation to Alerts shows **Loading alerts**. **Cancel** or Escape stops the pending browser navigation and keeps the current page and its state |
| Cases | Table (Case ID, band, score, title, rule, hosts, span) → detail with the case summary and timeline above the factor breakdown and evidence tables. Jump links lead to Timeline, Why this band, Alert groups, and Raw alerts. **Attack → Victim** pairs (source → destination IPs as Suricata saw them, with device name/type or "outside the LAN", alerts, main signature; top 10), timeline, alert groups, factor breakdown (A5.2), linked raw alerts |
| Devices | Jump links to Network map, Internal devices, Networks and External sources. The expandable map appears above the internal inventory, **one row per MAC**: internal IPs sharing a MAC (a router on two subnets, a host's IPv4 + IPv6, a new DHCP lease) are listed in one row, unless the MAC carries 3 or more IPv4 addresses (a router forwarding other hosts' traffic, A3); risk is the highest, Data the sum, and a type change in the row applies to all its addresses; data stays per IP (schema, A14) (IP, MAC/vendor, hostname, services, **Data** (the device's traffic volume in the Data Representation unit, sortable), type (with a **Randomized MAC** note when the MAC is locally administered; the type itself is unchanged), risk %), device-type editor; clicking a device row opens a pop-up for its highest-risk IP (details, the other IPs with the **Same MAC**, data volume, type change for the Admin, risk, first/last seen, Protocol and App protocol pies for that device (same as Network), the cases that involve it, links to its alerts from/to and cases); the attribution prompt appears after each offline analysis and for new devices in live mode. **External sources** table: every IP outside the LAN CIDRs seen in the analysis (hostname from DNS/TLS SNI/HTTP host, direction, first/last seen, flows, bytes, alerts, ports, internal peers); clicking a row opens a pop-up with the same fields, a link to its alerts and its **Reputation** (AbuseIPDB confidence/reports/country, VirusTotal malicious of engines): read from the TI cache, else looked up there and then (A9), with a note that case scores use new reputation after Re-analyse or Reprocess. Clicking a **Networks** row opens a pop-up with its confidence, VLAN, gateway and MAC, host count with up to 10 sample hosts, and every evidence line |
| AI | **Generate Overall Summary** above the Case picker, a dedicated analysis summary view with next steps above the supporting detail, and a jump link to saved output when available. Saved summaries appear under **Overall Summary**, alongside the case explanation history. Case interpretations offer Prompt Maker buttons. Both views include a toggleable **Prompt** section (exact prompt for the selected button, read-only text box, Copy button; does not run the LLM), verifier badge, regenerate, **progress %** while generating (an estimate from the last 10 timed runs, held at 95% until done), **Stop** (the stream to Ollama is closed, nothing is saved), **Clear saved explanations** of the analysis (admin, confirm, audited) |
| Information | **Admin only.** Opens on the **NetSeer details** tab (first button; hostname, OS, CPU, up since, Suricata/Ollama versions, database size, CPU %, load, memory and disk as used of total with %, temperatures from hwmon refreshed every 5 s, and the network cards with link state, MAC and addresses) and system logs in two tabs: **Account activity** (login, logout, failed login, lockout, session expiry, account changes, with time, IP and MAC) and **Process log** (upload, analysis succeeded/failed with reason, attribution, rename, delete). Each tab has a **Clear log** button (confirm); one entry recording who cleared how many is kept. Not scoped to the selected analysis |
| Settings | One page of collapsible sections, all closed by default; clicking a section header opens or closes it (a link to `#tab-<name>` opens that section). Order: **NetSeer configuration** first (admin), then Theme, Accounts, AI, Rules & knowledge base, MAC vendors, Detonate. Theme (**White** default / **Black**); API keys (admin); accounts (admin: create/reset/delete the one User); **NetSeer configuration** (admin, A15); **Detonate** (admin, A12) |

Card padding and spacing are 16 px. Adjacent cards align at the top and use their content height. Line and protocol charts use a responsive 180–240 px chart area. The Devices map uses a 320–440 px desktop range and a 240–320 px narrow-screen range, with an Expand control. Preview tables use bounded scrolling and primary paginated tables keep their controls adjacent. See [dashboard layout standards](UI-STANDARDS.md).

Every table column head shows what it holds as a tooltip. The account name and **Log out** are in the top bar. The left panel is fixed to the screen height (only its links scroll on short screens) and can collapse to a narrow icon rail (remembered per browser) and starts as the rail on narrow screens. Every page except Login, Information and Settings is scoped to the **selected analysis** (selector in the header). Frontend: Jinja2 + vanilla JS + Chart.js (+ Cytoscape.js for the network map), served locally. No build step. Every table shows 20 rows with **Show all / Hide**, sorts by clicking a column head and has a **Reset** button; every search box is a type-or-pick list of values from the data.

Home offers **Generate PDF Report** when an analysis is selected. The one-page A4 download follows the network report sample layout and uses a snapshot of the selected analysis at export time. It shows the UTC reporting period, counts, recorded traffic and capture warnings, up to five at-risk devices ranked by device risk, up to five cases ranked by band then score, and transport and application protocol shares by observed bytes. Live results are current through the latest committed update. The export uses existing case scores and device risk and requires no model call.

Case Detail and AI show a **First check** based on the case's linked alerts. Overall Summary and the PDF use the first non-Note case from the summary's score-ranked sample for the analysis in view. When there is no eligible case, the analysis-level check points to its recorded alerts when available. The check explains what to compare and when to share the case with IT. Saved model explanations, flags and evidence remain available from the AI page. An open raw alert drawer or model details panel pauses live refresh.

### A11. Report alignment
Done in report revision 2 (`report/REVISION-NOTES.md`):
- hybrid risk model (§2.3.4, §4.4.6, Tables 4.4–4.7)
- hardware (256 GB SATA, 16–24 GB RAM)
- 15-character passwords
- first-launch setup and two-account cap
- real-time mode in scope
- network selection, analyses browser and alert mix
- references to Munir (2014) and OWASP Risk Rating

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
  1. Upload **one** pcap/pcapng at a time (validated: a real pcap/pcapng file header, not only the magic bytes, and a **SHA-256 not already stored** in any analysis, so each capture is kept once) into a **session**: a new one or an existing offline session. "Analyse after upload" keeps its last state in the browser. The admin can **delete any file** of a session: its results are cleared and it waits as `pending` for Analyse; deleting the last file deletes the session.
  2. All files of a session are **merged into one analysis** in time order (`mergecap`), so adding files makes a longer analysis. "Analyse after upload" can be turned off to collect several files first (status `pending`), then **Analyse**.
  3. Files stream straight to disk (status `uploading`), then run Suricata offline, then ACP 1–7. A progress bar shows each stage (upload %, merging, loading rules, reading capture %, processing %).
  4. Show the **Device Attribution** prompt.
  5. Results are stored locally under `src/database/pcaps/<id>/` and `src/database/eves/<id>/` and stay browsable. The merged capture is deleted after a successful run; the original files are kept. A capture that ends mid-packet (recording cut off) is analysed up to the cut and flagged with a note; a capture Suricata cannot open fails the analysis. The Admin can **Re-analyse** a stored analysis without uploading again.
- **Real-time flow:**
  1. The user picks the **mirror NIC** (connected to the switch's SPAN port, no IP, promiscuous) and the **LAN NIC** (dashboard access). Interfaces are listed from `/sys/class/net` with their carrier state.
  2. The session **stalls** through states `waiting_interfaces` (both links must be up) → `waiting_traffic` (the mirror's rx packet counter must increase) → `ready` (user confirms) → `running` → `stopped`.
  3. In `running`: the systemd unit `netseer-live@<mirror>` runs Suricata in af-packet mode, writing to `src/database/eves/<id>/`. A tailer reads eve.json from a checkpointed byte offset (half-written lines wait; a new inode or shorter file restarts at 0). Every *live processing interval* the new lines go through ACP 1–2, network discovery and alert links (A17) are refreshed, and ACP 3–6 is rebuilt for the session; a case keeps its id while its first alert stays the same, so its saved explanations survive. Newly seen devices raise the attribution banner and modal. While the selected analysis is a running live session, every page shows **Update in N s** in the top bar and updates in place after each live processing interval (no page reload: counts, tables, charts and the network map change where they are; a page that cannot update in place, or a session that has stopped, reloads once); the count pauses while a pop-up is open, a field has focus, text is selected, an explanation is generating or the tab is hidden. If links drop while running and come back, capture carries on without a new confirm. When a session first reaches `running`, NetSeer runs one **discovery scan** from the LAN NIC (setting `live_discovery_scan`, default on): `arp-scan` over the NIC's subnet, then `nmap -sS --top-ports 100` on the hosts found. Found hosts become devices (MAC, vendor, open ports as services). Alerts on flows NetSeer started during the scan (plus 30 s) are dropped. This is NetSeer's only active traffic; everything else stays passive. A scan that cannot start is logged (`live_scan_error`) and the session carries on.
  4. **Every live session (start → stop) is its own analysis record**, even on the same network.
  5. **Reprocess** (admin, stopped or failed session): rebuilds alerts, devices, groups, cases and scores from the stored eve.json and keeps device types. Suricata does not run, so no new detections appear; saved AI explanations are replaced. It cannot be stopped; a failed or interrupted run can be retried.
- If a link drops while running, the session returns to `waiting_interfaces` and shows a banner. Data collected so far is kept.
- **Stopping NetSeer stops everything it started.** On shutdown (`./stopnetseer.sh`, Ctrl-C) every open live session is stopped as if Stop was pressed (unit stopped, remaining eve.json read, status `stopped`). A session left open by a crash is closed the same way at the next start; it never resumes silently. Offline tools (Suricata, mergecap, tcpdump) run under `setpriv --pdeathsig TERM`, so they end even when the app is killed.

### A14. Device attribution
Seven types, used as I1 (0–9):

| Type | Value |
|---|---|
| Server/NAS | 9 |
| Network device (router/switch/AP) | 8 |
| Workstation/Laptop | 6 |
| Phone/Tablet | 5 |
| IoT (printer/CCTV/smart device) | 5 |
| Guest device | 3 |
| Unknown (default) | 5 |

Attribution is asked after each offline analysis and for each new device in live mode. It can be changed any time on the Devices page. A change **re-scores** the affected cases and the roll-up immediately.

### A15. NetSeer configuration (Settings, admin only)
Stored in the `settings` table, with defaults from `config/netseer.toml`:

| Setting | Default |
|---|---|
| Aggregation gap | 300 s |
| Correlation window | 30 min |
| Live processing interval | 30 s |
| Risk decay half-life | 0.125 days (3 h, demo); 7 days for production; Settings accepts 0.01–365 |
| LAN CIDRs | RFC1918 + IPv6 ULA `fc00::/7` (no CGNAT 100.64.0.0/10: Tailscale uses it; no `fe80::/10`: every IPv6 host has one, so devices would double). A **live** session uses its LAN adapter's subnet automatically unless the admin changed this list; offline captures use this list (and may adopt looks-local networks, A17) |
| Detect attacks from inside the LAN | on (EXTERNAL_NET = any, A3); applies to the next analysis or Re-analyse |
| Scan the LAN when a live session starts | on (`live_discovery_scan`, A13: one arp-scan + nmap top 100 TCP ports from the LAN NIC) |
| Ignore NetSeer and Tailscale alerts | off; development only, live sessions (A3); applies to new live events or Reprocess, and shows a "Dev filter on" badge |
| Max pcap upload size | 2048 MB **per file** (any number of files; an upload is refused if free disk < 2.5 × its size) |
| LLM backend and model | local `llama3.2:3b` / cloud: **LLM provider** OpenAI, Claude or DeepSeek (OpenAI-compatible `/chat/completions`), model picked from the provider's list (live `/models` with its key, else built-in: Claude `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`; DeepSeek `deepseek-flash`, `deepseek-v4-pro`); each provider has its own encrypted, write-only key |
| Rules update | "Update Suricata rules" button (`sudo suricata-update`, no arguments allowed by sudoers), then the KB is rebuilt |
| KB rebuild | button |
| MAC vendor list | Wireshark `manuf`, "Update to the latest version" button; shows the list's version date |
| Look up unknown MAC vendors online | on (maclookup.app, OUI only, cached until Detonate, A3) |
| Data Representation | byte; or bit, packet (unit of the Home Traffic Volume chart) |
| Data retention | keep all, or delete analyses older than N days |

Changing a window or the half-life re-runs ACP 3–6 for the selected analysis.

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

