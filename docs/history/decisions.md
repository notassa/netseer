# NetSeer — Decision log

Why past choices were made. Search it before changing a behaviour. `docs/CONCEPTS.md` wins when they disagree. Owner questions still open are listed in `docs/RAD-PLAN.md`.

## Keyword coverage label (owner, 2027-01-02)
- **"Keyword coverage (completeness)"** on the AI and Evaluation pages replaces "(completeness proxy)" from 2026-12-29. Formula and 0.80 target stay, and the Evaluation page still says it is a text check, not factual accuracy.

## One control script (owner, 2027-01-02)
- **`netseer.sh <start|stop|restart|status|log>`** replaces the two scripts, which held the same stop code twice. `./netseer` is not possible: `netseer/` is the package folder.
- **`start` leaves a running app alone,** so it cannot end an open live session by accident. Use `restart` after code changes.

## Saved explanations follow the selected analysis (owner, 2026-12-29)
- **AI page:** with no analysis selected it asks for one. This replaces the list of the 10 latest explanations of all analyses (2026-12-28).
- **Evaluation → Saved explanations:** the selected analysis only, including the mean per model, so there is no mean across analyses any more. The header picker is shown on this page. The controlled comparison comes from one file and does not follow the picker.
- **Local model:** picked from the installed Ollama models; a name can no longer be typed.

## Case prompt template and second local model (owner, 2026-12-29)
- **Template:** one line per JSON field, evidence first, task last. Sources: [Ollama](https://docs.ollama.com/capabilities/structured-outputs) advises passing the schema in the prompt too; [Harada et al.](https://arxiv.org/abs/2509.21051) report that following degrades as instructions increase; [Liu et al.](https://arxiv.org/abs/2307.03172) report best use of the start and end of a prompt. No source gives one best template for this task.
- **No worked example in the prompt:** `llama3.2:3b` has copied prompt text into its advice before (SSDP rule, 2026-12-26).
- **Second change (owner approved, same day):** `what_happened` insists on the alert total and the rule name; the verifier's band and overclaim false alarms are fixed. An example sentence was tried and removed: both local models copied its number.
- **`qwen2.5:3b`:** evaluation only, as a second local model; `llama3.2:3b` stays the default.

## Report questions, CSV export and data retention (owner, 2026-12-29)
- **Built:** cases CSV export (report FR21) and data retention (part of FR16): 90 days, with an exemption per session. New column `analyses.kept_at`.
- **90 days:** [CIS Controls v8.1, Safeguard 8.10](https://cas.docs.cisecurity.org/en/latest/source/Controls8/) sets 90 days as the minimum for audit logs. NIST SP 800-92 was considered but no retention period could be read from it, so it is not cited.
- **P0–P3:** left out of the report, because no code implements them; the report describes only what is built.
- **RAG-R0 against RAG-R3 scores:** reported now, with the Evaluation page as proof, not held until the blind rating. Risk accepted: the rater may see them first.

## Dashboard redesign (owner, 2026-12-28)
- **Direction:** compact, light and neutral; strong colour only for severity. Compared with Security Onion, Elastic Security, Microsoft Defender and Wazuh (docs and screenshots only). Mockup: https://claude.ai/artifact/4mEhMMhg4ryrwprmpU57PT (private to the owner).
- **Sidebar:** icons by default, opens over the page on hover or focus; clicking NetSeer pins it. The remembered collapse setting was dropped.
- **Home:** "Do first" becomes "Cases Need Review" and now depends on review status. This reverses the earlier choice of the same day that status never changes which cases Home lists. Scores, bands and order still ignore it.
- **Also approved:** Case status counts, Cases preview and tabs, and the code-written "What was seen" sentence.
- **Other pages (approved later the same day):** new layouts for Alerts, Devices, Network, AI, Information and Evaluation (CONCEPTS A10). The Network page uses bars because its pies had many slices near 0%; the device pop-up keeps its pies.
- **Network, Traffic Source (approved after the redesign was built):** Offline / Live tabs replace the Network Adapter option; the pickers are called Mirror port and LAN port; a wrong choice shows a pop-up; "Other" on Destination port shows how many ports it groups. Agent's choices: which cases count as wrong, and that a Mirror port with an IP only warns (as brief §6c says).
- **Settings (approved 2026-12-28):** four tabs replace the collapsible sections chosen on 2026-12-03. Also approved: an alert when leaving a page or tab of Settings with unsaved changes (Stay / Leave without saving), Settings only; auto-logout is not held back by it.
- **AI and Evaluation, second layout (approved 2026-12-28):** the AI answer is open by default, which replaces the collapsed "Model explanation and evidence". Evaluation gets two tabs with Controlled comparison first, because it is the FYP result.
- **AI page and Settings (approved 2026-12-28, queued):** Regenerate for a current answer; the keyword score on the AI page, for the administrator only and called Completeness because it does not measure correctness; Settings keeps its four tabs and only moves fields.
- **Home, third layout (approved 2026-12-28):** act-first order, review steps closed by default, and three visuals (cases by band, alerts over time, bars in What was found). An alerts chart is back on Home. No pie charts, gauges or overall risk score. The two time charts are stacked, not side by side as proposed, because at half width only half of a day was visible.

## `policy-violation` severity (owner, 2026-12-28)
- **Kept as is:** Suricata priority 1 still means High for every class, although BitTorrent alerts fill High on UNSW-NB15. Noted as a limitation and future work.
- **Why:** lowering the whole class also lowers suspicious EXE downloads on CTU 22 Feb; lowering only P2P, chat and games is supported by UNSW alone.
- **Before reopening:** read "Study: fixing `policy-violation` severity" in `report/REVISION-NOTES.md`; it has the sources, tested variants and conditions.

## Decisions to confirm at the demo
Moved from `docs/progress.md` (2026-11-18). Rules that the owner confirmed belong in CONCEPTS.md; remove them here once confirmed.

### C1
- **RBAC for changes:** uploads, deletes, device attribution and type changes are admin-only ("User = view only", A9/A12). Renaming is allowed for both accounts because A13 says "Users can rename; the admin can delete". Say if the User should be read-only for renames too.
- **What counts as a device:** an internal IP that sent traffic or answered a flow. This keeps broadcast addresses and unanswered scan targets out of the inventory (brief §6a says "every internal IP in any event").
- **Schema additions (no column changes):** `UNIQUE(analysis_id, ip)` on `devices` and a primary key `(analysis_id, hour)` on `packet_stats`, so re-processing (and C4's incremental logger) merges instead of duplicating.
- **classtype:** eve.json alerts carry only the classtype description (`alert.category`); the logger maps it to the short name via `classification.config` for I3 in C2.
- **AI** is a placeholder until C3 (Home and Incidents were built in C2).

### C2
- **Alert mix is a pie chart** (owner request, 2026-10-21). CONCEPTS A5.5 and brief §9 were updated. The top 7 slices are shown and the rest is folded into "other".
- **Several rules on one incident:** union-find can link one incident by several rules. All of them are stored (e.g. `R4,R1,R2`, strongest first), and L3 and the title template use the strongest.
- **R4 progression:** fires when one internal host has at least 2 distinct MITRE tactics within the correlation window, in any order. Titles list the tactics in time order.
- **I2 service port:** the most sensitive port on either side of the alert. Suricata can report a C2 response with the server port (443) as the *source* port, so only checking the destination port would miss it.
- **I1 with no internal device involved** (for example ext→ext) uses Unknown (5).
- **Age reference for decay (offline):** the last alert of the analysis, not the time it was processed.
- **Window/half-life changes re-run only the selected analysis** (A15 wording). Other analyses keep their results until they are re-analysed or `cli acp all` is run.
- **LAN CIDRs:** the configuration form stores them, but they apply to the next analysis or a re-analyse. Directions and devices are set when the eve.json is read.
- **The "big" analysis is UNSW-NB15 traffic** (Feb 2015; hosts 175.45.176.x / 149.171.126.x, which are public addresses). With the RFC1918 default those hosts are not devices, so Home shows health 100 and devices at 0%. For evaluation, set LAN CIDRs to `149.171.126.0/24` and `175.45.176.0/24`, re-analyse, then run `eval/unsw_validate.py` with `UNSW-NB15_GT.csv`. The GT file is at `~/netseer-data/unsw-nb15/UNSW-NB15_GT.csv` since 2026-12-28; results in `report/REVISION-NOTES.md`, "UNSW-NB15 against its ground truth file". The windows have not been calibrated on it.
- **Data retention, LLM backend, KB rebuild, rules update, live interval** appear in Settings as "still to come" (C3/C4/cutover).
- **Health model** (owner choice): rank-damped union over every non-Note incident (CONCEPTS A5.4). Home explains it with each incident's share of the drop (log-additive split, so the shares add up to 100 − health).
- **Timeline:** drawn as an SVG Gantt with the labels pinned on the left, not as Chart.js. It is exact to the pixel and scrolls sideways; the plan had suggested a second Chart.js axis canvas, but this meets the same goal more reliably.
- **Broadcast evidence** tries the common masks only (/16 for x.x.255.255, then /24, /25, /26), because an address like x.x.1.255 is also the broadcast of a /23.
- **Network map for analyses made before this change** uses alert pairs and external peers for links (shown as "links from alerts only"). Re-analyse to get every flow and the VLAN/DHCP/gateway evidence.
- **UNSW-NB15 networks** are flagged "looks local, outside LAN". To score them as your own, set LAN CIDRs to 59.166.0.0/24, 149.171.126.0/24 and 175.45.176.0/24, then re-analyse.

### Subnet auto-adopt
- **Rule:** networks outside the LAN CIDRs whose hosts talk among outside networks are adopted for that analysis when they hold more hosts than its internal devices. Once per analysis; the global LAN CIDRs stay RFC1918. Re-analyse keeps the adoption; delete removes it.
- **Trade-off on UNSW-NB15:** the attacker range 175.45.176.0/24 is adopted too, so Suricata's `$EXTERNAL_NET → $HOME_NET` rules no longer fire between attacker and victims: alerts 1,630 → 1,342. To score only the victims and clients, set LAN CIDRs to `59.166.0.0/24` and `149.171.126.0/24` in Settings and re-analyse (then 175.45.176.0/24 is too small to be adopted).

### C3
- **Steps 9 and 10 are one commit**: the evidence package reads the TI cache, so they could not be split cleanly.
- **Prompt size:** at most 5 hosts, 5 alert groups and about 10 knowledge items (250 characters each), so the prompt stays near 2,300 tokens inside `num_ctx` 4096. The first try (25 knowledge items, ~3,800 tokens) timed out.
- **Ollama threads = 4** (`num_thread`) and **max 900 output tokens**: with the crash-looping `suricata.service` holding one core, 6 threads were much slower (step 0). Disabling that service (`sudo systemctl disable --now suricata`) should speed things up; then try 5–6 threads.
- **Refs are required by the schema** (1–4 per claim and action), so the model's JSON grammar forces citations. Before that, 3 of 3 explanations were flagged only for missing refs.
- The first C5 summary used a case as its storage anchor. The independent Overall Summary update saves it by analysis and migrates the existing entries. The evidence contains counts across the analysis and up to five non-Note case examples.
- **Who may explain:** both accounts (it only reads the analysis); keys, backend and the KB rebuild are admin-only.
- **Overclaim check** flags assertive wording ("was compromised", "gained access", "succeeded") unless the sentence hedges (may, might, no sign, whether…) or a `successful-*` classtype is in the evidence.
- **TI runs only for public outside IPs** (`is_global`), at most 20 per analysis, after the analysis finishes. Analyses made before a key was added get TI on re-analyse.

### C3 change request
- **Why devices had no MAC:** UNSW-NB15 pcaps are Linux cooked (SLL) captures. They have no Ethernet header, so Suricata writes no MACs. A vendor list alone could not fix that, so NetSeer now reads the sender MAC that SLL keeps per packet (first 2 M packets, `tcpdump -e`).
- **Router MACs are not given to hosts:** a MAC seen for 3 or more source IPs is a router's (UNSW: Palo Alto firewall for 20 servers, a randomised MAC for 13 hosts). Those hosts stay "unknown" instead of showing the router's MAC. On UNSW, 3 of 36 devices get their own MAC (VMware); your own Ethernet captures are unaffected (Suricata reads both MACs).
- **Wireshark list:** stored as `src/database/manuf` (gitignored). The "version date" is the file's Last-Modified date on wireshark.org. Updating also refreshes vendors of stored devices. Wireshark asks not to download more than once a week.
- **Clear log** deletes one tab's entries after a confirm dialog and keeps one entry saying who cleared how many (so a wipe is never invisible). No password prompt (Detonate has one).
- **Saved explanations:** every explanation stays in `interpretations`; the AI page lists the analysis's last 100. One whose evidence changed since opens with a note.
- **Map:** the Network (force) layout and the "only links with alerts" box are gone; "Reset layout" redraws the tree.
- **Re-analyse "big"** to get the MACs (a single pass now: its LAN adoption is kept).

### C3 change request 2 (algorithm review)
- **R2/R3 need the same SID.** Before, a sweep/fan-in counted hosts across any signatures, so unrelated alerts between busy hosts chained into blobs (43% of "big"'s alerts in two incidents). "big": 45 → 204 incidents, largest incident 25% → 17% of alerts, health 41 → 44.
- **R4 needs a forward kill-chain step** (ATT&CK tactic order). Reverse pairs such as "Lateral Movement → Initial Access" no longer fire it.
- **Correlation window = longest quiet gap** inside an incident (chaining kept, now written down in CONCEPTS A4/A0).
- **L5 is raise-only** (a clean reputation no longer lowers the top incidents); VirusTotal = min(1, malicious engines/5); VT with no engine results is unknown, not safe. Cached TI results are kept until Detonate and are not refetched by age, so older VT rows keep their old ratio.
- **Device colour = worst incident band** on Devices, Home and the map; the % is still P(d). Home "devices at risk" = worst band Medium or above.
- **Still open:** the largest "big" incident (17%) is one Suricata decoder event (STREAM ESTABLISHED packet out of window) between 10 → 10 hosts. With one SID it is a genuine R3 under the rules; leaving engine events (SIDs 2200000–2299999) out of R2/R3 would remove it.
- **Munir check:** A5.1 now says the independence assumption is NetSeer's own (the thesis never states it and its department figures disagree, Eq. 3.3 vs 3.18). The PDF sits in `docs/`, gitignored.
- **Glossary:** CONCEPTS A0.

### C3 change request 3
- **Why "realnetwork" missed the attack:** the nmap scan from 192.168.100.139 (998 ports on 7 hosts) was in the capture, but Suricata raised no scan alert: ET SCAN rules mostly need `$EXTERNAL_NET → $HOME_NET`, and Suricata has no port-scan tracker. The vulnerability scan of 192.168.100.142 was **not in the capture at all** (zero packets to .142): the capture point did not see it. Use the switch mirror port.
- **Fixes:** Suricata runs with `EXTERNAL_NET=any`, and NetSeer adds its own port-scan alert from flow events (≥ 50 probed ports per host, SID 9000001). Re-analysed "realnetwork": 7 NETSEER scan alerts + ~30 ET SCAN alerts → one Medium incident "192.168.100.139 → 192.168.100.1: 14 different signatures" (R1, R2); the Attack → Victim panel lists all scanned hosts.
- **Stop** (admin) kills Suricata within about a second, deletes the run's results and eve.json, keeps the capture; status `stopped`; Re-analyse works. A row left running by a restart is cleared at once.
- **AI progress %** is an estimate (mean of the last 10 timed explanations, 90 s before any), held at 95% until done.
- **Alert filters:** collapsible frame; search, IP/prefix/CIDR, SID, port, UTC time range; tick boxes for severity, direction, proto, class (values in a group are OR-ed, groups AND-ed); removable chips.
- **Auto-logout toggle** (Settings > Accounts): global; off = no countdown, sessions still end 12 h after sign-in.

### C3 change request 4
- **ET SCAN alerts read as `attempted-recon`** (ET files many under bad-unknown/misc). **L1: "Informational" no longer overrides the priority** (other severities still do), so ET scans with priority 2 get L1 6. The A5.6 example is unchanged (health 62).
- **Recon is its own incident:** recon groups link only with recon; R4 leaves them out; a later incident on the same hosts shows "Preceded by recon". Titles use the widest rule (R4 > R3 > R2 > R1). "realnetwork": "Sweep from 192.168.100.139 to 7 hosts (ET SCAN Potential SSH Scan OUTBOUND)", Medium.
- **"Detect attacks from inside the LAN"** (EXTERNAL_NET = any) is now a setting, default on. On "big" it adds ~65,000 LAN policy alerts (1,337 → 66,569; one incident 93% of alerts), so the Table 4.13 run uses it **off**.
- **Global data until Detonate:** TI results no longer expire (each IP looked up once); new `ip_names` table (IP → name from DNS/SNI/HTTP/DHCP) fills names an analysis lacks.
- **Map:** clients hang under their gateway; right-drag pans; left click selects; left-drag moves a node with its subtree.
- **Alerts page:** alerts per x minutes chart (shares the bin size) and top 5 devices by alerts.
- **Tooltips** on every table column head (one shared map in `deps.COLUMN_HELP`).
- **AI:** Stop closes the Ollama stream (verified on the real model: stopped 4 s into a long reply). While Ollama is still reading the prompt (up to ~50 s) no tokens arrive, so the model keeps working until its first token; the page shows "Stopped" at once and nothing is saved. Clear saved explanations (admin).

### C3 change request 5
- **Uploads:** refused when the file header is not a real pcap/pcapng (magic + version/snaplen or the pcapng section header) or when its SHA-256 is already stored in any analysis.
- **Delete a file** from a session (admin): results cleared, status `pending`; the last file deletes the session.
- **AI page:** one button toggles "Explain with AI" ↔ "Stop".
- **Alerts page:** packets and alerts charts side by side, each with its own bin size; the pie is now "Detected Alert Classes".
- **Map:** scroll to zoom (own wheel handler; Cytoscape's stops when user panning is off).
- **Information → NetSeer details:** system facts and live usage/temperatures (5 s refresh), read from /proc and /sys only.
- **Audit labels:** 15 new actions (stop, file delete, live, rules update, auto-logout…) were missing from the Information page catalogue; a test now checks every audited action has a label.

### dump.md ideas (2026-11-18)
- **Severity column** also replaced Priority + ET Severity on the incident page's raw-alerts table, so "Severity" means one thing everywhere. The incident Alert groups table still says "Priority".
- **MAC vendor fallback** is on by default (replaced 2026-12-29: off by default) and reuses `ti_cache` (no schema change). In live mode a failed lookup is retried on the next tick (one request, 5 s timeout).
- **Risk redesign:** network health no longer weights incidents by I1/9 (I1 is already in each incident's impact), so health numbers drop (A5.6 62 → 47); report Table 4.7 needs 47. Weighted mean rejected (more incidents would raise health); ATT&CK-breadth signal deferred. Confirm.
- **Risk spec review:** I3 (attack type) dominates the bands on "unsw": ablating it to "other" (4) lifts recon incidents from Low to Medium. That is by design (A5.2: the attack type sets the ceiling), but say it in the report. Analyses scored before this change have no `_meta` until re-analysed or `cli acp <id>`.

### Remote access (2026-11-23)
- The owner reaches the site over Tailscale during development, while W9 plans UFW LAN-only. **Decided 2026-12-03:** Tailscale is for development only; W9 UFW LAN-only stands. Phase 4 (cutover) is not started.

### dump.md ideas (2026-12-03)
- **Network health removed** (owner decision): no P(N), no 0–100 health, no Home gauge, no saturation check. Risk is per case (band, R) and per device (P(d), worst band). Asset criticality I1 now feeds no score; it is kept as evidence in the factor table. Earlier build-record rows and decisions that mention health are history.
- **"Possible incident" renamed to "case"** everywhere (owner decision): UI, URLs (`/cases`, `/api/cases/...`; old `/incidents` links now 404, no redirect), schema (`cases`, `case_groups`, `case_id`; `db._migrate` renames old tables in place), evidence `scope = "case"`. Cached AI explanations stay in the DB, but their evidence hash no longer matches, so each case is explained again on request (~1.5 min each on Ollama). The KB playbook text changed: rebuild the knowledge base (Settings → Rebuild) so retrieved playbooks say "case". Earlier build-record rows keep the old word as history.
- **NetSeer stops everything it started** (owner decision): app shutdown and start-up close every open live session (stopping a live session on restart, which used to resume). A SIGKILLed app leaves its live unit running until the next start or `./stopnetseer.sh`.

### dump.md ideas (2026-12-16)
- **Live discovery scan** (owner decision, CONCEPTS A13 amended): NetSeer is no longer purely passive in live mode: one `arp-scan` + `nmap -sS --top-ports 100` from the LAN NIC at session start, in a second capability-only unit through sudoers; own-scan alerts dropped; setting `live_discovery_scan` default on. Not verified on hardware until the owner installs arp-scan/nmap, the unit and the sudoers line.
- **Devices grouped by MAC** is a view only; the schema stays per IP (A14).

### C5 (2026-12-21)
- **Overall Summary** (analysis-level history and triage approved 2026-12-24). In AI, generate a summary for the analysis selected in the header. Check the plain-language next steps, what to share with IT, and the cited evidence. Reopen the RUSSEL summary from **Overall Summary** in saved history. An analysis with zero cases makes no new model call.
- **Retrieval confidence rubric** (CONCEPTS A6): required knowledge kinds per intent and the 0–3 cut-offs are a NetSeer proposal; confirm, or label held-out bundles to validate them.
- **Saved explanations** made before the new cache key no longer match and are regenerated on request.
- **KB gap found**: no playbook matches shellcode-detect (case 1820); add a playbook or accept the gap.

### Dataset and evidence (2026-12-25)
- **RF-1 dataset is the merged AIT webserver capture** (owner decision). `RUSSEL` stays for the results already measured on it.
- **Report evidence is kept in `~/netseer-data/evidence/`** (owner decision), copied from `/tmp/netseer-scratch/` and verified identical.
- **`docs/CURRENT-PLAN.md` uses local paths** instead of GitHub links, so agents never fetch the repository to read a file they already have.

### Owner's updates (2026-12-25)
The owner started the plan with its recommended choices unchanged. Details and the comparison with the code: `docs/CURRENT-PLAN.md` §9.
- **Update 2 (RAG revamp) is partly accepted.** It had been labelled "not adopted" without the owner being asked; that label was wrong.
- **Two-branch retrieval is the core contribution; ACP stays as built.** Replacing ACP with on-demand SQL would need supervisor approval and would invalidate existing measurements.
- **Embeddings, rank fusion and reranking** may be tested offline only (K3), after independent labels show that BM25 misses relevant passages.
- **Live capture stays required.**

### Project focus and ground truth (2026-12-25)
- **RAG + LLM interpretation is the main contribution; ACP is the core engine.** The owner reports the supervisor confirmed this.
- **RF-1 stays on the webserver capture.** The labelled service scan (12 Nmap alerts) is an ACP case study, not an accuracy score. The other labelled attack steps raise no recognisable alerts on this sensor.
- **Reference data:** line labels from AIT Log Data Set V2.1, with `labels.csv` for phase times only. The AMiner and Wazuh JSON files are not ground truth.
- **Primary replay is CTU-SME-11** (owner, 2026-12-25; replaces AIT `russellmitchell` in that role). Reason: one flat /24 with mixed client devices, and per-flow labels. Four devices, 22 February 2023, one pcap each. The AIT webserver results stay as the completed baseline and ACP case study.

### Sourced ACP rules (owner, 2026-12-26)
- **Every ACP rule and number needs a source** (recent paper or industry practice). If no source gives the number, the rule is removed; "adapted" numbers are not accepted. This covers existing rules too.
- **The scoring model may be replaced** (Munir 2014 and OWASP) if a published one fits better. The exact rules still need the owner's approval.
- **A "How this works" popup** shows how the rules work and their sources, on the case page only.
- ACP stays deterministic, with no machine learning.
- **Approved (owner, 2026-12-26):** Elastic entity risk scoring replaces the A5 model, and same-address cases replace R1–R4, including the 5 h window, which comes from an example value in Microsoft's API reference. Splunk was not chosen: it needs an impact and confidence per detection, and its tactic threshold differs between versions. Accepted trade-offs: no Critical cases, and a scan of many hosts gives one case per host. Audit: `~/netseer-data/evidence/acp-accuracy/proposal-sourced-rules.md`.

### Findings layer, L1 (owner, 2026-12-27)
- **L1 is approved with a 5 h window** (CONCEPTS A4). It links cases that share an internal host, role and Suricata category; it never merges them. This partly revises the trade-off above: a scan of many hosts still gives one case per host, but a finding can relate them. It needs two new tables, `findings` and `finding_cases`.
- **Why not 5 minutes, as TalTech uses:** Medium/High rows left to review at 5 min / 1 h / 5 h were 877 / 216 / 72 on the design day (692 without L1) and 408 / 118 / 32 on the held-out day (639 without). Fewer rows does not show that the links are correct.
- **A finding's band comes from its own alerts** (highest severity), not from the highest linked case. Otherwise an unrelated alert in a linked case raises it: CTU has 13 High findings of 62 this way against 25, UNSW 155 of 271 against all 271. Sources: Debar & Wespi §5.3 for which alerts count, Microsoft Defender (M1) for taking the highest.
- **The link step runs before scoring** (owner, 2026-12-27), not after it. It does not need scores, and scoring stamps the model version last, so a failed link step is retried.
- **Findings get their own table on the Cases page**, 10 rows per page with Previous / Next. No new page.
- **H2 (multi-tactic) stays a flag on cases** and shows the tactics in the order they were first seen. Tactic order does not become a rule: R4 was removed because its order had no source.
- **H1 (several malware signatures on one host) is rejected.** Its numbers come from an Elastic rule built on ATT&CK tactics, so using them on Suricata categories is an adaptation. It also largely duplicates L1: on the design day L1 fired in the same second and linked 10 of H1's 12 cases; on UNSW, 46 of 50; H1 never fired on the held-out day or in 8 live sessions, none of which has a malware-category alert. Instead, the Findings table shows and sorts by the number of different signatures.

### Checksum alerts (owner, 2026-12-26)
- **"Invalid checksum" alerts are left out of ACP** but stay stored and visible (CONCEPTS A4). Under the approved scoring they could only make a case Low; the reasons are wrong case titles and extra cases. AIT results are reported with and without them. CTU-SME-11 has none.

### K2 operational retrieval (owner, 2026-12-26)
- **CONCEPTS A6 edit and the K2 ticket approved.** Build after the K1 and G1 reruns.

### Report objectives (owner, 2026-12-26)
- **A lecturer, an expert in cybersecurity, will do the user test.** They also write the reference answers for the 30 scoring cases, before seeing any explanation. Whether they also label the test episodes is not decided.
- **The aim keeps "improves"** and the participant-study wording stays. The owner declined the softer wording; the risk raised was that one expert's test does not show better understanding for non-expert users.
- **The report targets small networks in general, not Oriental Tech.** The supervisor asked for this. Oriental Tech stays as the iFYP industry partner; the original plan to capture its network is dropped.
- **The owner's problem statement is the official one** (§1.3), with grammar fixes and a source added for the third reason (Alhuzali, 2025).
- **The owner's aim is the official one** and replaces the report's earlier wording (§1.4).
- **The owner's three objectives are the official set** and replace the report's earlier wording. Objective iii names its dataset (CTU-SME-11) and baseline (the same LLM without retrieval, RAG-R0). The owner chose the short version: alert prioritisation, RAG output accuracy, robustness to injected errors, recommendation quality. **Objective iii replaced by the owner on 2026-12-29:** alert volume reduction, retrieval effectiveness, explanation quality (faithfulness, factual correctness, completeness, citation precision) and response time, on CTU-SME-11 cases, RAG against the same model without retrieval. Injected errors and recommendation quality stay as supporting checks. Retrieval precision is relevant items / all returned items, not precision@k (adapted from Ru et al., 2024), reported separately for exact lookup, playbooks and network records, for RAG-R3 only.
- **30 cases are scored,** picked at random within each severity band before anyone sees their explanations. Split: 10 High, 10 Medium, 10 Low (Baltes & Ralph, 2022). Report results per band and weight any overall figure.
- **From the supervisor discussion:** a keyword score (0.00–1.00), fake data injection to test the scoring (mutation testing), RAG against no RAG, and recommendation evaluation. Another student of the supervisor uses the keyword and injection method.
- **RAG output accuracy scoring** was requested by the supervisor. It uses faithfulness, correctness, completeness and citation precision. "Usefulness" was dropped because it needs participants.
- **Device-risk divisor (2026-12-26):** the 10,000-term sum, as in Elastic's current Kibana code, not the infinite sum. The approved formula and the approved test value contradicted each other. The A5.6 value is now 36.44; Elastic's documentation prints 36.16 for the same scores. The report must state this difference.
- **Index on `case_groups(group_id)` (2026-12-26):** approved. Without it, deleting old alert groups scanned the whole table once per group.
- **Shorter case explanations (2026-12-26):** approved: field limits in the schema, one short sentence per field, SSDP rule only for SSDP cases. The orchestrator kept the limits to local Ollama, the only model measured, and left the Overall Summary unchanged.
- **eve.json download and rule sources (2026-12-26):** the download is admin only. The ET Open and abuse.ch on/off switches wait until after the report, because they can change results.
- **Overall Summary (2026-12-27):** covers the selected analysis only. Code writes the numbers and the **Do first** steps; the model adds prose. Tied cases are ordered by device risk, ATT&CK tactics, distinct signatures, then most recent activity, in the summary and the PDF's first check only. The user is the IT administrator, so no text says to ask IT.
- **eve.json import (2026-12-27):** approved in the small version: one file per new offline session, no mixing with captures. Precedent: EveBox loads one eve.json (`evebox oneshot`), and the Suricata guide describes the file as input for third-party tools; both are already cited in the report.
- **Evaluation page (2026-12-28):** the owner asked for a page to compare RAG with no RAG, and LLM models, on a 0–1 score with 0.80 as the target. Built small: admin only, read-only, reads one results file. Model runs stay on the command line. 0.80 is a project target without a literature source.
- **Overall Summary removed (2026-12-28):** the owner dropped the LLM Overall Summary and asked for its information on Home. Code writes all of it. This replaces the 2026-12-27 decision that the model adds prose; the case order and the **Do first** steps stay.
- **Per-case scores for saved explanations (2026-12-28):** the owner approved showing a score per saved explanation on the Evaluation page. This replaces the page's "no per-case scores" rule for saved explanations only; the controlled comparison still shows none, because its cases are rated blind.
- **Case review status (2026-12-28):** the owner asked for New / Reviewed / Closed plus a note, after the dashboard comparison (Security Onion acknowledges and escalates alerts; Elastic and Wazuh show cases by status). Agent's choices: both accounts may set it, and it does not change score, order or **Do first**.
- **Device risk by rule (2026-12-28):** the owner approved counting each Suricata rule once per device, OCSF names (risk score, risk level, Info to Critical) with Elastic's method and cut-offs, and the alert count beside the score. Accepted trade-off: heavy activity from few rules scores lower. Not chosen: ECS names, a volume bonus tuned on the test captures.
- **Terminology (2026-12-29):** the owner's audit keeps alert, alert group, case and finding, and asks for labels that do not claim an attack: source and destination instead of attacker and victim, mapped ATT&CK tactics instead of tactic progression, alert-based risk. Keyword coverage (completeness proxy) replaces the names Completeness and Keyword completeness; formula and 0.80 target stay.
- **Online MAC vendor lookup (2026-12-29):** the owner chose off by default, so every external lookup is opt-in. This replaces the 2026-11-18 default. Accepted trade-off: devices missing from the local lists show no vendor until an administrator switches it on.
- **Per-file upload limit (2026-12-29):** the owner raised it from 2,048 MB to 8,192 MB because some captures are 6.5 GB. The 52 GB session limit and the free-disk check are unchanged.
