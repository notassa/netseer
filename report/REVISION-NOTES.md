# FYP2 Report — Revision Notes

Output: `report/FYP2-Report-revised.docx` and `report/FYP2-Report-revised.pdf`.
The original `FYP2-Report.pdf` is unchanged.

## Revision 3 · Report-first baseline and protocol RF-1 (2026-12-24)

Report source is `report/src/`. The implementation baseline is `c2f248b`; the plan's `1ff0573` is eight commits earlier. At intake, `docs/UPDATE.md` (both versions are now in `docs/history/`), `dump.md` and `netseer/web/templates/ai.html` had local edits. The report-first plan and `report/references/` were untracked. The working-tree UPDATE is a broader RAG revamp proposal. The committed UPDATE records the earlier supervisor-scope list. Use that list as project context and `docs/CONCEPTS.md` A1–A17 as the implementation spec. Approval of changes to those requirements needs its own record. Neither `chapter2and3.pdf` nor `reportfixes.pdf` was found in this checkout.

The baseline used Python 3.12.3, SQLite 3.45.1 with FTS5 and Suricata 8.0.7. The measured 358-test baseline applies to the working tree, including the existing AI template capitalisation change. Network health and I1 scoring were part of Revision 2 and are no longer in the model; the Revision 2 change log is in git history. The current worked example uses `P(d)` of 0.216 and 0.494. Windows Word finalisation and missing screenshots remain open. Report results from separate runs retain their run context. RF-1 defines prospective methods. The AIT capture list, time alignment, scoring limits and independent labels still need to be frozen before tuning.

### Held-out CTU day rerun with A5-2.2 (2026-12-30)

Case stages rerun on a copy of `item3-heldout/stored.db`: 4,866 alerts, 1,659 groups, 1,006 cases (High 7, Medium 632, Low 367), 587 cases with one alert, 32 findings. The label counts equal the archived A5-2.0 result (611 of 638 and 611 of 639). Output: `~/netseer-data/evidence/ctu-rerun-2026-12-30/`. The W11 edits that use it are in `forme/REPORT_HANDOFF.md`.

### Correlation and scoring text matches A5-2.2 (2026-12-30)

`04_ch4.txt` §4.4.2–4.4.6 (Tables 4.3–4.7) and `WRITEUP.md` §3–§4 now describe the current case, finding, multi-tactic and scoring rules. 13 references were added. No measurement changed. The "big" demo figures are marked as results of the old rules. Chapter 2 still describes the old model; replacement text is in `forme/NETSEER_REPORT_REWRITE_2.md` Part 1.

### Online MAC lookup is opt-in (2026-12-29)

The default of `mac_lookup_online` changed from on to off. NFR4 (chapter 3), the chapter 1 scope bullet and `WRITEUP.md` §7 now say so. No measurement changed. Rebuild the report to pick up the text.

### ACP sourced rules, held-out day (2026-12-26)

CTU-SME-11, 2023-02-20, same four devices, not opened before this check. Model A5-1.2 (code `74a2681`) against A5-2.0 (code `419abd1`), same columns and counting rule as the design-day table below. No rule was changed because of this result. Files: `~/netseer-data/evidence/acp-accuracy/item3-heldout/`.

| | Before | After, stored | After, replay |
|---|---:|---:|---:|
| Alerts | 4,866 | 4,866 | 4,891 |
| Groups / cases | 2,076 / 776 | 1,659 / 1,006 | 1,656 / 998 |
| One-alert cases | 621 | 587 | 580 |
| Critical / High / Medium / Low / Note | 0 / 14 / 311 / 439 / 12 | 0 / 7 / 632 / 367 / 0 | 0 / 7 / 626 / 365 / 0 |
| High that are malicious | 12 of 14 | 2 of 7 | 2 of 7 |
| Medium that are malicious | 188 of 311 | 609 of 632 | 606 of 626 |
| Malicious cases in Low | 399 | 27 | 27 |
| Benign cases in Medium or High | 111 | 16 | 16 |

**High got worse.** Of the 12 malicious High cases, 2 stayed High and 10 moved wholly to Medium: block-list, SSH scan and MSSQL scan alerts, split by address pair. The 5 benign High cases are all "ET INFO Dropbox.com Offsite File Backup in Use", 6 alerts that the rule set gives priority 1 (`policy-violation`). The design day went the other way (15 of 56 to 22 of 49), so the gain in High did not carry over.

**Medium and Low got better.** Malicious cases in Low fell from 399 to 27, and benign cases in Medium or High from 111 to 16. This matches the direction on the design day.

**Medium is not ranked.** All 632 Medium cases in "After, stored" have the same score, 47.00. The top 20 is 7 High cases plus 13 picked from that tie, so a top-20 count is not reported.

**Medium and above.** From "After, stored": 611 of 638 malicious cases (95.8%) are Medium or above, and 611 of 639 cases ranked Medium or above (95.6%) are malicious. Malicious cases are 63.4% of all cases. Rerun 2026-12-28 with `python -m netseer.eval.label_check 1 --db <item3-heldout/stored.db> --labels ~/netseer-data/ctu-sme-11-heldout-2023-02-20`; same counts. Used in report Table 5.3.

**Label default.** `labels.config` marks every honeypot flow malicious unless a rule marks it benign, and Windows flows Unknown by default. See `docs/GROUND-TRUTH-2023-02-20.md`.

**Limits.** One day, the same four devices as the design day, so this is not an independent network. High holds 14 and 7 cases, too few for a rate. The labels mark most inbound scanning as malicious, so "malicious" does not mean a compromise; no case on this day touches traffic labelled as C2 or malware. The two replays differ by 25 alerts net: 10 old port-scan alerts are gone, the rest are Suricata alerts, mostly "ET SCAN Potential SSH Scan". The cause was not investigated; the stored column is free of it.

### ACP sourced rules, before and after (2026-12-26)

Model A5-1.2 against A5-2.0 (CONCEPTS A3–A5), on database copies. Files: `~/netseer-data/evidence/acp-accuracy/item2-after/`. This is the day the rules were designed on, so it is not an accuracy result; the held-out day is in the section above. A case counts as malicious when most of its alerts carry a malicious label.

**Analysis 19 (CTU-SME-11, 2023-02-22).** "After, stored" rebuilds cases from the same stored alerts. "After, replay" processes the capture again with the new code, so it includes the new port-scan rule.

| | Before | After, stored | After, replay |
|---|---:|---:|---:|
| Alerts | 49,596 | 49,596 | 49,611 |
| Groups / cases | 3,637 / 1,039 | 2,510 / 1,186 | 2,502 / 1,188 |
| One-alert cases | 830 | 617 | 618 |
| Critical / High / Medium / Low / Note | 10 / 46 / 508 / 472 / 3 | 0 / 49 / 647 / 490 / 0 | 0 / 49 / 644 / 495 / 0 |
| High and Critical that are malicious | 15 of 56 | 22 of 49 | 20 of 49 |
| Malicious cases in Low | 403 | 94 | 97 |
| Malicious cases in the top 20 | 2 | 9 | 8 |

The replay does not reproduce the stored alerts exactly: 826 stored alerts are missing and 841 are new, mostly "ET SCAN Potential SSH Scan". The cause was not investigated.

**Port scan.** The old rule raised 9 alerts in analysis 19; the new one raises none. A separate count over the flow records agrees: no internal source reached more than 4 ports, or 2 sensitive ports, on one host in a minute. Slow probing is therefore missed: two sources each reached over 700 UDP ports on one host across the capture.

**Malicious cases that left High or Critical.** Of the 15, 4 stayed entirely High. Eleven lost some or all of their alerts to lower bands:

| Case | Alerts | Now | Reason |
|---|---:|---|---|
| 3601 (Critical) | 2,941 | High 2,490, Medium 350, Low 101 | Split by address pair; no case can be Critical |
| 3608 | 523 | High 120, Medium 403 | Split by address pair; SSH scan alerts are priority 2 |
| 3588, 3807, 4333, 4227, 3695, 4270 | 59, 26, 15, 13, 8, 5 | Medium | Block-list alerts are priority 2; many sources no longer raise a band |
| 4324 | 7 | Medium | MSSQL scan alerts are priority 2; same reason |
| 3816, 3921 | 88, 82 | Low | Suricata stream and HTTP alerts are priority 3; same reason |

**Analysis 18 (RUSSEL merged), 1,137,942 alerts.**

| | Before | After | After, checksum alerts kept |
|---|---:|---:|---:|
| Alerts left out | 0 | 1,065,707 | 0 |
| Groups / cases | 29,694 / 795 | 86 / 51 | 28,948 / 248 |
| Critical / High / Medium / Low / Note | 0 / 10 / 79 / 539 / 167 | 0 / 2 / 3 / 46 / 0 | 0 / 2 / 3 / 243 / 0 |

**State in the report:** Elastic's example scores give 36.44 with the 10,000-term divisor NetSeer uses, not the 36.16 Elastic prints (CONCEPTS A5.6). **Still to rewrite for the new model:** `WRITEUP.md` §3–§4, `report/src/` chapters 2–5, and the figures and tables made by `report/tools/`. They describe A5-1.2.

### Device risk by rule, against ground truth (2026-12-28)

Model A5-2.2 counts each Suricata rule once per device; A5-2.1 counted every alert. Read-only comparison on stored alerts, both scores including the multi-tactic flag. Files: `~/netseer-data/evidence/device-risk-rules-2026-12-28/`. AUROC is the chance that a malicious device ranks above another device (0.5 = chance).

| Capture | Malicious / all devices | AUROC before | AUROC after | Malicious at Medium or higher, before → after | False alarms, before → after |
|---|---:|---:|---:|---:|---:|
| UNSW-NB15 (analysis 23) | 14 / 36 | 0.09 | 1.00 | 14 → 14 | 20 → 20 |
| CTU-SME-11, 20 Feb 2023 | 3 / 16 | 0.72 | 0.74 | 2 → 2 | 2 → 0 |
| CTU-SME-11, 22 Feb 2023 | 5 / 24 | 0.96 | 0.95 | 4 → 3 | 0 → 0 |

**State in the report:** ranking improved on two of three labelled captures; do not give one accuracy figure. The rule misses `192.168.1.105` on 22 Feb: 42,397 malicious flows, 42,707 alerts from 7 rules, 47.0 → 25.3 (Low).

**Limits:** few devices, and some appear on both CTU days. For CTU, "malicious" means at least 100 flows labelled Malicious, as source or destination; this was chosen after seeing the data. The 20 Feb day was held out for the rules and has now been used for this comparison. UNSW roles were first taken from general knowledge of the dataset; its ground truth file has since confirmed them: attack sources 175.45.176.0–3, targets 149.171.126.10–19 (14 addresses). AIT was left out for lack of device labels. Rule counting is NetSeer's adaptation of Elastic's method; Uetz et al. (2026, arXiv:2609.02465, preprint) support rule variety for ranking alerts, not devices.

### UNSW-NB15 against its ground truth file (2026-12-28)

First run against the label file, read-only on analysis 23 (`UNSW-17`, 427,987 alerts, 843 cases). Labels: `~/netseer-data/unsw-nb15/UNSW-NB15_GT.csv`, 174,347 attack rows from 22 January and 18 February 2015; 159,571 fall in the analysed time range. Outputs and the exact-match script: `~/netseer-data/evidence/unsw-gt-2026-12-28/`.

| Check | Result |
|---|---|
| Attacks covered by a case: same address pair, ±60 s (`netseer.eval.unsw_validate`) | 155,353 / 159,571 (97.4%) |
| Same check with no time slack | 140,213 / 159,571 (87.9%) |
| Attacks with an alert on the same protocol, addresses and ports, ±5 s | 9,334 / 159,571 (5.8%) |
| Alerts between attack sources and victim network that match a labelled attack exactly | 18,832 / 21,671 (86.9%) |
| High cases that match an attack (±60 s) / do not | 237 / 593 |
| Medium; Low cases, match / do not | 1 / 0; 2 / 10 |

**Do not cite 97.4% as a detection rate.** Attacks are dense between few address pairs, so almost any alert on a pair falls near one. The exact match is stricter and measures Suricata's rules, not ACP.

**Limits:** the file lists attacks only, so an unmatched case is "no labelled attack", not a proven false alarm. The time slack values are project choices. The exact match needs equal ports, so attacks on protocols without ports may be undercounted. The dataset stays preliminary: it was used to tune the factor values.

### Ground truth audit: UNSW-NB15 and CTU-SME-11 (2026-12-28)

Analysis 23 (UNSW, re-analysed 2026-12-28: 427,973 alerts, 843 cases) and analysis 24 (CTU-SME-11, 2023-02-20), model A5-2.2. Scripts and outputs: `~/netseer-data/evidence/gt-audit-2026-12-28/`. "Attacker" means one of the four attack sources in the UNSW label file is in the case.

| UNSW-NB15 | Result |
|---|---|
| High cases with an attacker / without | 237 / 592 |
| Case score, AUROC attacker against other cases (0.5 = chance) | 0.50 |
| Attacker cases in the top 50; top 100 | 1; 5 |
| Device risk, AUROC 14 attack devices against 22 others | 1.00 (0.09 under A5-2.1) |
| Attack devices High / Medium; others Medium / Info | 4 / 10; 20 / 2 |
| Address-pair coverage (±60 s), and with attack times shifted by 30 minutes | 97.4%; 97.0% |
| Distinct labelled flows with an alert on the same ports (±5 s) | 9,165 / 68,859 (13.3%) |

- **Coverage says nothing about detection.** It stays at 97% when the attack times are wrong.
- **Use distinct flows.** 82,445 of the 159,571 label rows in range are exact duplicates, so the 5.8% above counts repeats. 13.3% measures Suricata's rules, not ACP.
- **Why High fails on UNSW.** Suricata gives class `policy-violation` priority 1. BitTorrent alerts of that class decide all 592 High cases without an attacker.

**CTU-SME-11, 20 Feb.** Analysis 24 replays the four raw captures without removing duplicate packets: 7,449 alerts, 1,516 of them exact duplicates (4,891 and 58 in the de-duplicated replay). Do not cite its alert counts. Malicious cases at Medium or above: 643 of 665 (96.7%); cases at Medium or above that are malicious: 643 of 669 (96.1%). The report keeps 95.8% and 95.6%. All these malicious cases involve one of the two honeypots, and 1,271 of 12,591 malicious flows (10.1%) raised an alert.

**Known limitation and future work: `policy-violation` severity.** Tested on scratch copies with the real ACP code; not built. A lowers every `policy-violation` alert to Low. B lowers only rules named P2P, CHAT or GAMES.

| High cases | Now | A | B |
|---|---|---|---|
| UNSW, attacker / other | 237 / 592 | 236 / 0 | 237 / 0 |
| CTU 20 Feb, malicious / benign | 2 / 5 | 2 / 0 | 2 / 5 |
| CTU 22 Feb, malicious / benign | 22 / 16 | 19 / 15 | 22 / 16 |

A also lowers four cases of EXE downloads by a Windows host on 22 Feb, two of them labelled malicious, and the class contains ransomware and phishing rules. B avoids that, but 300 UNSW cases without an attacker stay Medium. Scoring is unchanged (owner, 2026-12-28).

**Limits:** A and B were chosen after seeing these captures, including the held-out day, and B changes nothing on CTU, so neither is validated. That needs a new labelled capture and a source. The device AUROC comes from one capture. Not checked: whether alerts were grouped correctly, and the AI explanations.

### Study: fixing `policy-violation` severity (2026-12-28, not built)

For later review. Problem: the section above; harmless P2P and chat alerts fill High on UNSW. Online sources read 2026-12-28.

**What the rule authors say.** Emerging Threats [category guide](https://community.emergingthreats.net/t/suricata-5-6-7-rule-categories/94):
- P2P: "not inherently malicious". Games: "not malicious", but often unwanted by company policy.
- Chat: "can be indicative of possible check-in activity by threat actors". So the guide supports lowering P2P and games, not chat.

**What tools do**

| Tool | Technique | Fit |
|---|---|---|
| Suricata | A rule's `priority` [overrides its class's priority](https://docs.suricata.io/en/latest/rules/meta.html) | Closest to variant B |
| Security Onion | [Threshold or suppress a rule](https://docs.securityonion.net/en/3/main/nids/) | Per site; suppressing removes alerts |
| Elastic | [Building block alerts](https://www.elastic.co/docs/solutions/security/detect-and-alert/about-building-block-rules): hidden by default, still counted in risk scores | Nothing is lost; worth studying |
| Splunk | [Risk-based alerting](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security): weak signals add up per entity | Similar to device risk (A5.4) |

**What papers say**
- Uetz et al. (2026, arXiv:2609.02465, preprint): over eight datasets, mean AUROC 0.72 for severity level alone and 0.92 for the best combinations of signals. Only one dataset has real company traffic.
- Vaarandi and Guerra-Manzanares (2024, doi:10.1016/j.jisa.2023.103687): supervised models reach F1 0.91–0.93 on 1.4 million labelled Suricata alerts. This needs machine learning and labels, so it is outside NetSeer's scope. Only the abstract and preview were read.

**Variants tested on UNSW (analysis 23), scratch copies, real ACP code**

| Lowered to Low (`policy-violation` alerts only) | High cases, attacker / other | Case AUROC |
|---|---|---|
| None (now) | 237 / 592 | 0.50 |
| A: all | 236 / 0 | 0.99 |
| B: P2P, chat, games | 237 / 0 | 0.99 |
| P2P and games, the part the guide supports | 237 / 257 | 0.78 |
| ET severity Informational | 236 / 300 | 0.75 |

- B needs its chat part to clear High, and that part has the weakest support.
- ET severity falls short because the two GPL BitTorrent rules (179,836 alerts) are marked Unknown.
- Ranking cases by number of different rules is not a fix: AUROC 0.92 on UNSW, but 0.41–0.47 on CTU.

**To reopen this:** fix one rule and its pass mark in writing, then test it once on a new labelled capture with both P2P or chat traffic and attacks. Do not tune it on UNSW or CTU: every variant here was chosen after seeing them. Building it also means changing CONCEPTS A5 (class does not change a score), applying the new severity to cases, findings, flags, device risk and AI facts, and rechecking report numbers.

Files: `~/netseer-data/evidence/gt-audit-2026-12-28/` (`sim*.py`, `sim_*.json`).

### ACP scan case study and checksum noise (2026-12-25)

Case study on one labelled attack step, the service scan of 2022-01-24. It is not an accuracy figure. Files: `~/netseer-data/evidence/acp-scan-case/` (`scan-alerts.csv`, `compare.py`, `result-all.json`, `result-nochecksum.json`). `compare.py` reruns ACP on a copy of analysis 18. With all alerts it reproduced every stored case title, rule, count, band and score.

**The scan.** The 12 Nmap alerts form 4 groups in 2 cases, one per source, both linked by R1.

| | Case 3386 | Case 3391 |
|---|---|---|
| Source | 192.168.230.122 | 172.19.131.174 (VPN server) |
| Alerts / signatures | 6 / 2 | 11 / 7 |
| Destination ports tried on the webserver (SYN) | 2 | 1,761 |
| Likelihood (High from 6.0) | 5.88 | 6.06 |
| Impact (Medium from 3.0) | 2.5 (port 80) | 3.0 (port 3306) |
| Score / band | 1.82 / Low | 2.24 / High |

The wider scan ranks higher, which is reasonable. The two-step band gap comes from two cut-offs crossed by small margins; crossing only one gives Medium. ACP does not say that both cases belong to one scan.

**Checksum noise.** 1,065,707 of 1,137,942 stored alerts (93.65%) are "invalid checksum"; 1,065,611 of them have the webserver itself as source. This fits checksum offloading, where the network card fills in the checksum after the capture point. The publisher's webserver EVE has none. Ingest already uses `-k none`, which stops Suricata from dropping these packets but not from alerting on them.

| Item | All alerts | Without "invalid checksum" |
|---|---:|---:|
| Alerts | 1,137,942 | 72,235 |
| Groups | 29,694 | 154 |
| Cases | 795 | 130 |
| High / Medium / Low / Note | 10 / 79 / 539 / 167 | 1 / 12 / 83 / 34 |
| Reduction to groups / cases | 97.39% / 99.93% | 99.79% / 99.82% |
| ACP time, one run | 13.7 s | 0.7 s |

Nine of the ten High cases disappear or lose High; the one left is scan case 3391. Case 3405 holds 212,319 alerts, 212,292 of them checksum alerts. Both scan cases are unchanged. No rule or constant was changed; the owner approved leaving these alerts out of ACP on 2026-12-26 (CONCEPTS A4, built the same day).

### B0 repeated on the merged capture (2026-12-25)

**This is the current baseline.** The owner chose the merged webserver capture, `log.pcap` in `~/netseer-data/ait-webserver/logs/suricata/`, as the RF-1 dataset. It holds 2,364,461 packets from 2022-01-20 13:17:28.097486 to 2022-01-25 06:56:56.499919 UTC, the sum of the two rotations (2,065,276 + 299,185). `RUSSEL merged` (analysis 18) contains it. `RUSSEL` (analysis 15) and every other AIT measurement in this file, including the first K1, G1, A2 and E1 runs, use the first rotation only unless its section says it was repeated on the merged capture.

| Item | First rotation (B0) | Merged |
|---|---:|---:|
| Suricata EVE alerts | 973,273 | 1,137,941 |
| Stored alerts | 973,274 | 1,137,942 |
| Groups | 26,086 | 29,694 |
| Cases | 673 | 795 |
| Bands High / Medium / Low / Note | 8 / 69 / 452 / 144 | 10 / 79 / 539 / 167 |
| Flow anchors shared with the publisher's webserver EVE | 53,172 | 60,296 |
| Shared anchors with identical UTC start | 53,172 | 60,296 |
| VPN/webserver candidate flows | 10,419 | 10,938 |

- **Pins:** PCAP SHA-256 starts `96a3040433c2`, EVE `c782b4907d1e`. Suricata 8.0.7. The configuration, rules, classification and reference hashes match the original B0 record.
- **Reduction from stored alerts:** groups 97.39%, cases 99.93%.
- **Anchors:** the publisher's EVE has 60,310 unique flow keys, so 14 have no unique match in the replay.
- **Import:** the first pass processed 1,204 MB in 164 s through ACP and capture checks (one run). The analysis awaits device attribution.
- **Revisions:** P0 `058d61a`, P1 `ac55260` and current `7be0320` gave identical alert, group, membership and score digests in all 15 runs. P1 and current changed the same number of titles from P0 (four).
- **Clock check:** VPN start minus webserver start had a median of −0.637 ms and ranged from −11.087 to +1.537 ms. Firewall, internal share and intranet sensors again gave zero candidates.
- **Label screens:** zero candidates for the same 17,978 firewall DNS queries, 7,695 intranet access rows and 28 VPN rows. The merged capture does not remove the need for independent episode links.

| Revision | Runs | ACP wall time median (range), s | Peak process RSS range, KiB |
|---|---:|---:|---:|
| P0 `058d61a` | 5 | 14.50 (14.45–14.53) | 517,880–518,268 |
| P1 `ac55260` | 5 | 14.57 (14.22–14.71) | 518,116–520,592 |
| Current `7be0320` | 5 | 14.56 (14.33–18.48) | 518,488–520,048 |

**Local model, second session.** Case 1 is unchanged by the merge: its evidence and request are byte-identical to the first session, so the two sessions are eight runs of one request.

| Session | State | Wall time, s | Outcome |
|---|---|---:|---|
| First (4 runs) | 1 unloaded, 3 resident | 168.75; 90.01–121.49 | 4 valid on the first try, 0 flags |
| Second (4 runs) | 1 unloaded, 3 resident | 137.32; 79.35, 261.58, 297.60 | 2 valid on the first try, 0 flags. 2 hit the 900-token limit, passed the schema on retry, and were flagged for citing evidence that does not exist |

Across the six resident runs the median is 111.44 s (79.35–297.60). The earlier result of four clean replies was too favourable: 2 of 8 needed a retry and were flagged. The verifier caught both. One case and one intent; no p95 estimate.

Scripts, inputs and outputs: `~/netseer-data/evidence/b0-merged/`.

### Requirements and acceptance register

| Report | Decision and local evidence | Acceptance and metric | Status |
|---|---|---|---|
| §1.5 objectives i–iii | The owner's objectives. iii was amended again on 2026-12-26 after the supervisor discussion. §3.4 and Table 3.3 define the measures. | Alert prioritisation, RAG output accuracy with keyword score, mutation score and expert recommendation rating on CTU-SME-11, RAG-R3 against RAG-R0. | Protocol defined, results pending |
| §3.3.1 FR1–4, FR19–20, NFR3 | Accounts, lockout, session security, theme and audit controls. See `src/api/routers/` and RAD step 2. | `test_auth.py` and settings regressions. Record independent hardening review separately. | Baseline tested, cutover review planned |
| FR5–9, FR15–16, FR21, NFR2 | Capture and browse analyses offline/live. See `ingest.py`, `live.py`, `logger.py` and RAD steps 3, 11–12. Preserve the current dashboard and PDF. CSV, retention policy and cutover requirements have separate scope. | Upload/replay, page and PDF tests. A06 covers post-commit recovery. Time live visibility separately. | Baseline demonstrated, live recovery and cutover pending |
| FR10–12, NFR5, §§4.4.2–4.4.6 | Case membership, R2 and scoped rule runs use `contextor.py`. Factors and A5.6 use `scorer.py`. I1 is evidence. | A01–A05 and U01. Compare memberships, bands and scores. Track false merges and scan labels separately. | A5.6 tested, A1 wording verified, A2 provenance checked against pinned P1 |
| FR13, FR17, §§4.4.7–4.5.2 | Exact/FTS5 retrieval, intent rubric and package in `rag.py`, `confidence.py` and `prompt_maker.py`. The K1 offline evaluator adds capture-scoped observations. | K01–K03. Test branch cutoffs, provenance, duplicates, relevance at fixed k and sufficiency after truncation. | Offline K01 and reference revision gaps checked. Relevance and post-budget sufficiency pending. |
| FR14, FR18, NFR4, §§4.5.3–4.5.4 | `explain.py` and `verifier.py` provide current checks and cache. A9 governs opt-in. Reviewed action prerequisites and cited-subset validation are planned. | A07 and G01–G03. Reject swapped valid IDs and unsupported actions, preserve failure outcomes and assert no cloud call without opt-in. | Baseline tested, stricter checks and sanitisation pending |
| NFR1, NFR6–7, §§3.4, 5.3–5.4 | Existing target host and prototype. User comprehension, resource limits and independent sufficiency judgements are prospective. | Fixed scenarios, paired outcomes, resource data and consent record. Keep Chapter 5 cells empty until measured. | Replay and participant evaluation pending |

Fixture IDs refer to the report-first plan §6. Paths in the table name source basenames inside `netseer/`. The report and progress record distinguish code tests, synthetic reproduction, previous measurements and future evaluation.

### Source-to-claim register

| Report claim | Source location | Limit |
|---|---|---|
| §2.10, alert compression warrants an error analysis | [Landauer et al. (2022), abstract and evaluation](https://www.skopik.at/ait/2022_tops.pdf) | Learned aggregation in that study. NetSeer uses deterministic ACP. |
| §2.10, distinguish attempts, outcomes and benign triggers | [Yang et al. (2024), abstract and pp. 1525–1542](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin) | One enterprise SOC. Rates do not transfer to small offices. |
| Table 2.12, structured SIEM log selection before retrieval | [Cadet et al. (2026), author manuscript abstract](https://arxiv.org/abs/2603.18196), [implementation overview](https://github.com/neu-nds2/llm-sec-incident-analysis) | Forensic QA over SIEM logs and vector retrieval. |
| Table 2.12, event and knowledge branches | [Zhang et al. (2026), abstract and architecture](https://ietresearch.onlinelibrary.wiley.com/doi/10.1049/cit2.70138) | SOC benchmark and mixed retrieval. No small-office usability finding. |
| Table 2.12, graph and vector retrieval | [Kurniawan et al. (2025), abstract and introduction](https://ceur-ws.org/Vol-4079/paper11.pdf) | Agent and graph architecture. No direct comparison to this case pipeline. |
| Table 2.12, judge context sufficiency before generation | [Joren et al. (2025), abstract and §2](https://proceedings.iclr.cc/paper_files/paper/2025/file/33dffa2e3d2ab74a783d1a8c292f66d9-Paper-Conference.pdf) | QA benchmark. The 0–3 rubric is a NetSeer design. |
| Table 2.12, judge passage relevance and attribution | [Sorodoc et al. (2025), abstract and pp. 17030–17049](https://aclanthology.org/2025.findings-acl.875/) | Human passage annotations inform the method. They provide no alert labels. |
| §2.10, inspect group membership alongside reduction | [Van Heusden et al. (2024), metric discussion](https://link.springer.com/article/10.1007/s10791-024-09436-7), [Binette et al. (2024), preprint abstract](https://arxiv.org/abs/2404.05622) | Clustering and entity-resolution precedents. Neither provides the reference alert partition. |
| §2.10, distinguish claim support, citation correctness and completeness | [Gao et al. (2023), abstract and pp. 6465–6488](https://aclanthology.org/2023.emnlp-main.398/), [Es et al. (2024), abstract](https://aclanthology.org/2024.eacl-demo.16/) | General RAG metrics inform human review here. They do not validate the deployed verifier. |
| §2.10, structured first-line investigation | [Kersten et al. (2023), abstract and pp. 97–111](https://www.usenix.org/conference/soups2023/presentation/kersten) | SOC analyst experiment. Participant comprehension in NetSeer remains unmeasured. |
| §3.4.1, select AIT captures and scope source labels | [AIT V2.1 record, dataset structure, labels and files](https://zenodo.org/records/19483937) | AIT labels identify original logs. Fresh EVE requires separate event matching. |

### CTU-SME-11 merged capture (2026-12-25)
Four device pcaps of 22 February 2023 (`.50`, `.19`, `.105`, `.108`), merged with `mergecap`, ordered with `reordercap`, then `editcap -w 0.001` (Wireshark 4.2.2). 5,060,807 packets in, 2,492,113 identical packets within 1 ms removed, 2,568,694 kept (1,522,400,651 bytes). Input and output hold the same 2,518,495 distinct packet contents. SHA-256 `d7799591a5ef5374dc2fab47e72744b4de5279a24bd78e1d21c79d534e12e884`.

Reason: the publisher's pcaps contain nearly every packet twice, mostly within 10 µs. On single devices, removing the copies cut Suricata alerts from 6,185 to 3,455 (Windows7AD-1) and 1,343 to 1,194 (Echo). Suricata with the NetSeer configuration (`-k none`, HOME_NET 192.168.1.0/24, EXTERNAL_NET any) raises 49,624 alerts on the merged file. ACP has not been run on it.

Limit: a genuine identical packet sent again within 1 ms is also removed.

### Existing AIT run (B0 inventory)

The owner identified `RUSSEL`, offline analysis 15, as the AIT V2.1 `russellmitchell` input. Its PCAP matches the SHA-256 stored in `analysis_files`, and the matching EVE output is already present. The capture spans 2022-01-20 13:17:28 through 2022-01-24 11:17:33 UTC as recorded by NetSeer. Suricata 8.0.7 logged 973,271 alerts, and the stored 973,272 includes one NetSeer port-scan check alert. The database has 26,084 alert groups and 673 cases and shows device attribution pending. The three cases linked by R1 and R2 contain 877,393 alerts (90.1% of the stored alerts). Their size warrants membership review against independent episode labels.

The earlier capture check recorded 15,246 TCP reassembly gaps. The PCAP/EVE hashes and case inventory from that run are stored in `~/netseer-data/evidence/report-first/russel/`.

### B0 · RUSSEL artifact pin and source alignment (2026-12-24)

P0 is pinned to `058d61a` and P1 to `ac55260`. The AIT V2.1 archive lists two webserver Suricata PCAP members. The local PCAP matches `gather/webserver/logs/suricata/log.pcap.1642684648` by byte size and ZIP CRC32. Its SHA-256 matches NetSeer's stored import hash. Its packets cover 2022-01-20 13:17:28.097486 through 2022-01-24 11:17:33.613297 UTC. The second rotation is outside this import. The scenario metadata lists January 21 to 25 without a timezone. The source archive has no labels under a Suricata log path. [AIT V2.1 archive](https://zenodo.org/records/19483937)

| Stored replay | Suricata EVE alerts | Stored alerts | Groups | Cases |
|---|---:|---:|---:|---:|
| Earlier A1 inventory | 973,271 | 973,272 | 26,084 | 673 |
| B0 pinned artifact | 973,273 | 973,274 | 26,086 | 673 |

The B0 artifact pin used the existing Suricata 8.0.7 replay and its database snapshot. The EVE digest differs from the earlier inventory. Keep the two runs separate. The extra stored row relative to each run's EVE is the built-in port-scan check. On the pinned artifact, the group and case alert totals each reconcile to 973,274. The database is awaiting attribution.

The original webserver EVE and the pinned replay share 53,172 unique flow keys using protocol, ordered endpoint addresses and ports, and directional packet and byte counts. All 53,172 matched flow start times are identical after UTC conversion. The anchors span January 20 to 24. This checks the clocks of the two EVE files for those flows. Ground-truth matching still needs source-host clock checks and independently adjudicated episode boundaries, memberships and behavior labels.

The private snapshot, alignment counts and digests are in `~/netseer-data/evidence/report-first/b0/`. The current configuration and rules hashes identify the host files at inspection time. The replay log does not attest the exact invocation, effective configuration or historical rule hashes. Use this rotation as the candidate and the synthetic trace as regression evidence. Before held-out scoring, adjudicate source-log labels, freeze episodes and matching tolerances, and record scoring and resource limits. Chapter 5 result cells stay empty until measured.

### RF-1 eligibility rules for the B0 candidate

The archived ZIP directory contains eight nonempty label files. All 16 label and matching log members passed ZIP size and CRC checks. All 61,862 publisher references point to distinct in-range source lines. The labelled hosts are the firewall, internal share, intranet server, monitoring server and VPN. The archive also includes webserver access, authentication and system logs. Treat those as corroborating observations. The webserver has no publisher label file. A publisher label identifies a record in its own source log. It enters the reference partition only when an independently reviewed match connects it to an observation within the pinned capture. [AIT V2.1 label format](https://zenodo.org/records/19483937)

The private review inputs are in `~/netseer-data/evidence/report-first/b0/source-review/`. The manifest has hashes of the 16 members, the locator inventory has source paths and counts, and the episode sheet is blank for independent adjudication. The source records do not establish cross-host clock offsets by themselves.

1. For the two same-sensor EVE files, use exact UTC flow start as a clock anchor after matching protocol, ordered endpoints and ports, and directional packet and byte counts uniquely. Cross-host associations require independently established clock offsets and residual bounds over the episode and compatible endpoint roles, protocol, ports and event semantics. Leave the tolerance unset for a host until there is clock evidence. Record tied candidates as ambiguous and uncovered or unresolved observations as unknown. Include those counts alongside the evaluated denominators.
2. Before review, give the reviewer source-log locators, independent observations and raw capture locators with NetSeer titles, scores, memberships and explanations hidden. Record episode bounds in UTC, source and destination roles, supporting locators, clock confidence, expected alert partition, scan behaviour and authorisation separately, reviewer and disagreement notes. Retain partially labelled episodes for coverage reporting. Admit only fully adjudicated episodes to pairwise membership scoring.
3. Freeze the development and holdout assignment by episode before running variants. Put related activity, overlapping windows and duplicates in the same split. Use at least one current 30-minute correlation window between splits within this scenario. The current rule can chain farther, so also keep linked activity together and report any predicted cross-boundary merges. Exclude the owner-reported SSDP case and synthetic fixtures from held-out scores. If the reviewed evidence cannot support disjoint splits, report a descriptive replay and leave held-out results blank.
4. Use zero additional missed known scan episodes as the recall gate from RF-1. Keep Table 3.2's existing targets for the 100 MB offline benchmark, live visibility and dashboard latency. Time the larger pinned replay at its own size. Record ACP wall time and peak process RSS separately from EVE ingestion, capture processing, the browser and model work. The target system's 15 GiB usable RAM is a host specification. Candidate limits for per-stage memory and p95 model latency still require comparable baseline runs and owner constraints.

### B0 · Cross-sensor clock check and blinded review

Verified four peer EVE files and 16 rotated syslogs against the archive's member sizes and CRCs. Compared the webserver rotation with each peer's full EVE using TCP or UDP flow records with traffic in both directions. Matched unordered endpoints with their ports and directional packet and byte counts. Excluded keys repeated anywhere in either sensor's EVE. Time was excluded from the join key.

The VPN sensor shared 10,419 candidate flow keys with the webserver across all five UTC dates in the rotation. VPN start time minus webserver start time had a median of −0.625 ms and ranged from −10.655 to +1.537 ms. The firewall, internal share and intranet sensors yielded zero candidates under this join. The archive contains no equivalent monitoring-host EVE member. The syslogs record NTP synchronisation messages, which provide no measured offset or residual bound for these episodes.

The VPN range describes observed EVE flow-start differences. It includes network transit and capture timing. An OpenVPN application log entry still needs its own link to the capture before it can supply a label. Leave matching tolerances unset for publisher-labelled episodes pending independent adjudication. The private `~/netseer-data/evidence/report-first/b0/clock-review/` handoff contains source-log locators, candidate EVE byte offsets, the archive inventory, reviewer instructions and an empty adjudication sheet. Chapter 5 records this as descriptive coverage evidence. The held-out split and result cells remain pending.

### B0 · Controlled P0/P1 comparison

Ingested the pinned EVE once with P0 in a fresh scratch database. The comparison used private IPv4 LAN ranges, a 300-second aggregation gap, a 30-minute correlation window and empty TI state. Both revisions ran their own contextor and scorer on separate copies of those same inputs. Classification used the local Suricata classification file copied into the run directory. The check did not rerun Suricata or include discovery, capture checks, attribution, TI lookups or model calls.

| Revision | Stored alerts | Groups | Cases | Contextor and scorer wall time | Peak process RSS |
|---|---:|---:|---:|---:|---:|
| P0 `058d61a` | 973,274 | 26,086 | 673 | 16.81 s | 446,056 KiB |
| P1 `ac55260` | 973,274 | 26,086 | 673 | 17.52 s | 446,724 KiB |

All 973,273 EVE alert records matched the stored raw JSON in source order after trimming line whitespace. The EVE had zero malformed lines and NetSeer added one separately identified port-scan check alert. The ordered alert, group, case-membership and score digests matched across revisions. Three titles changed from Sweep to the neutral wording. All factor payloads matched, including the stored L3 reasons on this replay. The separate synthetic fixture below exercises the R2 L3 wording change. Relative to stored alerts, the group and case reductions were 97.32% and 99.93% respectively. Ingestion took 98.41 s with peak RSS of 59,936 KiB. The timings are single stage measurements on the project host. They do not establish latency percentiles or a performance difference between revisions. The script, configuration and outputs are private under `~/netseer-data/evidence/report-first/b0/comparison.hejpSg/`.

### B0 · Source-log coverage decision

Used the first webserver rotation to screen three publisher-labelled sources. Joins excluded time. Source data and identifiers stay in the private checkpoint artifacts.

| Source | Publisher-labelled rows screened | Join key | Rows with a candidate |
|---|---:|---|---:|
| Firewall DNS queries | 17,978 | Client address, DNS type and normalised query name against original and replay webserver EVE DNS queries | 0 |
| Intranet Apache access | 7,695 | Virtual host, client address, method, request target and status against the pinned webserver replay HTTP records | 0 |
| OpenVPN application log | 28 | Logged peer endpoint or assigned tunnel address against the 10,419 VPN/webserver candidate flows | 0 |

The DNS screen covers labelled query records. Each webserver EVE file contained 658 DNS queries in the pinned window. The original EVE stores `query` records and the replay stores DNS v3 `request` records. All 28 VPN rows have a peer address and port and a matching assignment record in the OpenVPN logs. None of their assigned tunnel addresses appear as endpoints in the candidate flows. The VPN application timestamps carry no explicit zone on these lines. Address translation, coverage gaps and untested associations can leave records unmatched. These screens do not assess the remaining publisher log types.

Use this rotation for descriptive RF-1 replay evidence. An independent reviewer can reopen holdout eligibility with source-to-capture links, episode labels and a defensible disjoint split. Keep held-out scoring blank in the current report.

### B0 · Repeated ACP resource baseline

Ran five sequential P0/P1 pairs on the target CPU, alternating variant order between pairs. Each run used a fresh copy of the 1,028,435,968-byte pinned ingest database and a new Python process. The timer covered opening the database, alert aggregation, case correlation and scoring. Database copy time, result digests and EVE ingestion were outside the timer. The host file cache was left in its normal state.

| Revision | Runs | Wall time median (range), s | Peak process RSS range, KiB |
|---|---:|---:|---:|
| P0 `058d61a` | 5 | 12.99 (12.53–13.06) | 446,236–446,812 |
| P1 `ac55260` | 5 | 13.08 (12.36–13.40) | 446,128–446,708 |

All runs matched their pinned alert, group, case membership and score digests. The final database file was 1,043,660,800 bytes each time. The input database, EVE and replay script hashes were unchanged. The observed ranges describe this ACP stage on this input. They provide a baseline for candidate comparisons. Agreed limits for candidate stages remain pending. The 100 MB capture-to-ACP requirement in Table 3.2 uses its own benchmark. Runs, input hashes and coverage scripts are private under `~/netseer-data/evidence/report-first/b0/resource-baseline.p6nCOu/`.

### B0 · Repeated local model baseline

The timing input is P1 scratch case 1 from the pinned RUSSEL replay, an R1/R2 case. The benchmark builds the current combined-retrieval evidence once for “What should I do now?” and freezes the evidence, messages and output schema. It sends fresh streamed requests to Ollama 0.40.6 on the local i5-9600T host using `llama3.2:3b` (Q4_K_M), 4 CPU threads, a 4,096-token context, temperature 0.2 and a 900-token generation cap. Each reply goes through the current parser and verifier with the application's single schema retry available. The timer covers the local HTTP and validation path. Evidence assembly, browser interaction and database persistence are outside that measurement. The benchmark allows Ollama to retain the model and reuse the prompt prefix between requests.

| Model state before request | Requests | Wall time, s | Time to first content, s | Output tokens |
|---|---:|---:|---:|---:|
| Unloaded | 1 | 168.75 | 51.13 | 625 |
| Resident, repeated prompt | 3 | 101.38 median (90.01–121.49) | 0.20–0.21 | 487–646 |

Ollama reported 2,080 prompt tokens for each run. All four finished with schema-valid replies on the first attempt and no automated verifier flags. Independent judgment of factual support and guidance remains pending. This single case establishes a fixed-workload comparison point. A p95 latency estimate and stage acceptance limits still require a broader benchmark and agreed targets. The private run directory `~/netseer-data/evidence/report-first/b0/model-baseline.mMBu28/` contains the script, model digest, frozen request, replies and measured outcomes.

### Synthetic defect trace

Raw EVE for SID 700001 contained only the signature “Synthetic policy match”, with category “Potential Corporate Privacy Violation”. The logger preserved the records and mapped the category to `policy-violation`. For four destinations it produced four single cases. For five and six destinations it produced one R2 case each, titled “Sweep”. L3 was 5 with the reason “sweep/scan”. The same title appeared in the generated AI evidence without a model call. The first scan wording appeared in the contextor title. The scorer introduced separate scan wording. A1 now reports “Alerts across 5 destination addresses” and the corresponding six-destination wording, with the same L3 value and case counts. On a cleaned RUSSEL copy, three legacy titles were updated. Case IDs, rules, scores and group memberships matched their baseline digests. A second initialisation produced identical values. The scratch script and log are in `~/netseer-data/evidence/report-first/`.

### A2 · Correlation provenance

Each fired R1–R4 run has a versioned record in the existing case evidence JSON. The record names its rule, scope, reason, first and last member times and exact member group IDs. The case detail links these IDs to the alert group rows. Overlapping rule runs keep their own subsets when union-find merges them into one case. An unknown endpoint is visible separately from the distinct known-address count. Stored cases gain this evidence the next time ACP rebuilds them.

On the pinned RUSSEL input, A2 matched P1's ordered alert and group rows, 673 case memberships, titles, factors and scores. The check reconciled all 26,086 groups and verified 26 scoped rule runs across 14 linked cases. A synthetic live tick retained its case ID and refreshed its links after the database connection reopened and the EVE tail advanced. A separate check committed a rebuild during a case detail read and verified that the detail retained a consistent view of the case, groups and alerts.

A separate synthetic timing check placed five same-signature groups 30 minutes apart. The current quiet-gap rule linked them into one R2 case spanning 120 minutes. A scratch variant with a 30-minute total-span cap produced five single-group cases. A2 retains the existing gap semantics. The synthetic comparison records the membership trade-off without selecting a new production limit.

### A2 repeated on the merged capture (2026-12-26)

Input: the pinned B0 database and EVE, 1,137,942 stored alerts. All comparisons ran on copies. Files: `~/netseer-data/evidence/a2-merged/`.

**The A2 change alone (`7be0320` against P1 `ac55260`).** Alerts, groups, memberships, titles, factors and scores are identical: 29,694 groups and 795 cases. It stored 33 rule runs (29 R1, 4 R2) in 19 linked cases; 776 cases have a single group. Every run's group IDs, first and last times and rule names agree with the stored groups.

**Current code (`395ab62`, model A5-2.0) against P1, same stored alerts.** The results differ by design: A5-2.0 leaves out checksum alerts, makes one case per address pair within 5 hours of its first alert, and scores by the worst Suricata priority. R1–R4 runs no longer exist, and the old factors have no counterpart to compare.

| | P1 | Current |
|---|---|---|
| Alerts in cases | 1,137,942 | 72,235 |
| Alert groups | 29,694 | 86 |
| Cases | 795 | 51 |
| High / Medium / Low / Note | 10 / 79 / 539 / 167 | 2 / 3 / 46 / 0 |

- The 1,065,707 left-out alerts are all checksum alerts (sid 2200074: 1,064,720; sid 2200075: 987).
- Of P1's 795 cases, 677 held only those alerts, 101 map to one current case and 17 are split. Of the current cases, 23 combine several P1 cases.
- Six cases hold identical alerts on both sides; 2 of them keep the same title and 2 the same band. No score matches, because the scales differ.
- Of P1's 10 High cases, 1 stays High, 2 become Medium and 7 become Low. The other current High case, an Nmap scan from 192.168.230.122, was Low in P1.
- All 51 current link records match their groups. Memberships, bands and scores match a separate recalculation from the alerts. No case has the multi-tactic flag.

**Fresh ingest.** Processing the EVE again with current code gives 50 cases. The one alert that differs is NetSeer's own port-scan alert: the new rule places it at 2022-01-24 03:57:02 instead of 2022-01-20 15:30:17, so it joins the Nmap case.

**Limits.** This shows what changed, not which grouping is more accurate; no attack labels were used. The merged-capture reductions reported under B0 (29,694 groups, 795 cases) describe the old model, not the current app.

### K1 · Offline retrieval candidate

The candidate pairs one offline case with a caller-supplied single-run EVE snapshot. It verifies that each eligible representative alert appears once as the same raw record. Additional observations require a matching flow ID, TCP or UDP protocol and endpoint tuple. DNS and HTTP also require a matching transaction ID. The case's last alert sets the cutoff. For flows, the recorded flow end determines whether the observation fits. The evaluator streams the snapshot once and emits up to five distinct observations with the snapshot digest, source line, anchor lines and case scope. It sends typed observations into the prompt and retains source locators in the private evidence export.

The pinned RUSSEL replay case 1 and the “What should I do now?” intent exported five flow observations and retained all 19 mandatory facts. Exact, BM25 and combined retrieval returned 4, 2 and 6 reference items respectively. The six baseline export files matched byte for byte before and after this change. The candidate file digest matched the pinned EVE digest. This single invocation scanned 1,315,712 lines and 889,755,990 bytes, took 14.75 s end to end, and reached 51,924 KiB peak RSS. It includes all three exports and excludes model generation. Private artifacts and the verification script are under `~/netseer-data/evidence/report-first/k1.2JUvrq/`.

The rule KB stores SID without revision. Candidate exports expose that gap and keep the original rubric labeled as knowledge coverage. Capture locators establish where an observation came from. Independent relevance, revision-qualified guidance, token-budget sufficiency and live-run provenance remain open.

### K1 repeated on the merged capture (2026-12-26)

Same exporter and the "What should I do now?" intent, on a database copy of analysis 18 (`RUSSEL merged`) after the owner reanalyzed it with the current rules (model A5-2.0): 86 groups, 50 cases (2 High, 2 Medium, 46 Low). Exported: both High cases and one of the two Medium cases, which tie at 47.

| Case | Band | Mandatory facts | References: exact, BM25, combined | Observations |
|---|---|---:|---|---|
| 5076 Nmap user agent, 172.19.131.174 to 172.19.130.68 | High | 10 | 6, 2, 8 | 3 flow, 1 HTTP |
| 5075 Nmap user agent, 192.168.230.122 to 172.19.130.68 | High | 6 | 4, 2, 6 | 1 flow, 1 HTTP |
| 5074 403 Forbidden, 172.19.130.68 to 192.168.230.122 | Medium | 9 | 4, 2, 6 | 2 flow, 3 HTTP |

- **Facts:** identical across the three methods and equal to the export without observations.
- **Tracing:** a separate script read the EVE lines itself. All 11 observations share flow ID, protocol and endpoints with their alert lines, HTTP ones also the transaction ID, and none is later than the case's last alert. 11 of 12 anchor alerts match their stored records.
- **Gaps shown:** the twelfth anchor is NetSeer's own port scan alert (SID 9000001). It has no Suricata record, so K1 cannot attach observations to it, and the export says so. Case 5074 reached the cap of five observations and says so.
- **Cost:** case 5076 took 16.55 s and 48,440 KiB peak RSS for 1,498,643 lines (1,024,787,063 bytes), three exports, no model. One run.
- **Limits:** this shows that observations are traceable, not that they are relevant or that explanations improve. No DNS observation came up. Case 1 of the first rotation included checksum alerts, which the current rules leave out of cases, so the two runs are not a before and after.
- **Correction:** a first run the same day used the alerts pinned for B0, imported on 2026-12-25 before the per-minute port scan rule. It gave 51 cases, with the scan alert as its own Medium case. It also passed, but do not cite its counts.

Scripts and outputs: `~/netseer-data/evidence/k1-merged/reanalyzed/`; the first run is in the folder above it.

### G1 · Offline checked guidance

The offline evaluator exports a strict selection request and a canonical result for each retrieval method. A context ID binds the selection to the case's alert membership, EVE snapshot, retrieved references, item budget, intent and guidance policy. The reply selects a read-only step and, when required, one admitted observation. NetSeer renders the typed observation, first check, case band and evidence limits. Missing and rejected replies yield a deterministic case-alert check. Rejected text is retained in the private result outside the guidance fields.

On the pinned RUSSEL case 1, all three methods admitted five observations and preserved the same 19 mandatory facts. A canned reply to the combined request selected `O2` and the linked-observation check. Exact and BM25 produced deterministic guidance. All six existing K1 files matched the earlier pinned export byte for byte. Synthetic checks covered stale context IDs, invalid references and actions, cap removal, reverse flow attribution and untrusted reply text. The DOCX reopened with the held-out result cells blank. These checks cover the offline contract. Provider runs, dashboard integration, independent relevance and action-quality review remain open.

### U1 · First check and evidence access

Case Detail and AI show the current case's read-only alert check before model output. Overall Summary and the PDF take their first case from the same score-ranked non-Note sample for the displayed analysis. AI reads content in one database snapshot during live rebuilds. The status and freshness notices stay visible when the model explanation, flags and citations are collapsed.

On an isolated copy, Chromium checked the disputed SSDP case in the list, Case Detail, AI, and Overall Summary. The raw alert drawer showed the original signature and saved AI history still exposed its flagged claims. With the page header set to a different analysis, the summary still led to the case's analysis. The offline and stopped-live PDFs reopened as one A4 page and identified the same case and evidence limit. A simulated live timer paused while the raw alert drawer and model details were open and resumed after close. Hardware live capture and independent evaluation are separate checks.

### E1 · Development preflight (2026-12-24)

Both private episode-adjudication sheets contained headers only. RF-1 still needs independently reviewed episode associations and labels, a disjoint split, and agreed stage limits. Chapter 5 records this preflight separately from its blank held-out result cells. Chapter 6 records the implications for the evaluation objective.

The pinned RUSSEL case 1 combined-method export reproduced the archived G1 request and its canned linked-observation result. The preflight sent the selection schema, allowed steps, context ID and five observation IDs and types to local Ollama. On one initially unloaded `llama3.2:3b` request, the provider returned a valid selection in 16.02 s (215 prompt tokens, 66 reply tokens). It chose `review_case_alerts` with no observation ID. The accepted result cited `E1` and showed the same first check as the deterministic control, with no fallback used. The provider saw no observation content or knowledge passages. The run checks schema and selection compatibility. It supplies no independent first-action judgment or evidence ablation.

The request, model digest, token counts, reply, deterministic control and checked result are archived under `~/netseer-data/evidence/report-first/e1/preflight.AOFJoM/`. The pinned B0 full-explanation latency uses a separate workload.

### E1 · Readiness and run order (2026-12-24)

The imported PCAP and private B0 EVE still match their recorded SHA-256 digests. The analysis-directory EVE differs in size, and the current Suricata log fails its recorded digest. Use the archived B0 EVE and corresponding replay DB copy for RF-1. Retain the original pin and record the log mismatch as a provenance gap. Keep the private artifacts in approved durable storage before the scratch files expire.

The current offline exporter reproduced the combined-method guidance request and candidate evidence byte for byte using the archived A2 replay DB, pinned EVE, case 1 and `what_to_do`. This is a development check for the pinned input. The new export and report preview are under `~/netseer-data/evidence/report-first/e1/ready.5HDXWe/`.

| Gate | Current state | What closes it |
|---|---|---|
| Episode evidence | Both adjudication sheets contain only headers. The direct source-log screens leave this rotation eligible for descriptive replay. | An independent reviewer records source-to-capture associations, clock evidence, UTC boundaries, expected membership, behavior and authorization. Retain ambiguous and unmatched entries for coverage. |
| Dataset freeze | No adjudicated split exists. | Freeze eligible development and holdout episodes and their evidence digests. Keep linked or related activity together and allow at least a 30-minute guard interval. Keep the SSDP case and synthetic fixtures in development. If a defensible split is unavailable, keep held-out ACP results unavailable. |
| Guidance comparison | The offline exporter produces exact, BM25 and combined bundles. The G1 request carries observation IDs, types and allowed steps. The stored preflight does not expose observation content or knowledge passages to the model. | Rehearse the comparison on development data with the admitted branch content visible to the model. Check that base facts, intent, model, schema and token ceiling match and that toggling a branch changes only its admitted content. Review post-budget evidence, rejected drafts and deterministic fallbacks. Freeze the comparison before using holdout. |
| Acceptance and reporting | Table 3.2 sets existing performance targets. The RF-1 default allows zero additional missed known scan episodes. Stage limits and independent first-action judgments are pending. | Agree stage limits for peak memory and p95 latency on the target host. Obtain blind case-intent labels for evidence relevance, required facts and acceptable first actions. Log eligible denominators, uncertainty, failures and cost before updating Chapters 5 and 6. |

Start with the private `b0/clock-review/REVIEWER.md` and its episode worksheet. The eligibility decision comes before held-out execution. If eligible independent episodes remain unavailable, retain the descriptive ACP replay and report any separately reviewed development guidance as such. The owner decided on the `docs/history/update-2-rag-revamp-brief.md` proposals on 2026-12-25 (`docs/CURRENT-PLAN.md` §9). They are outside E1.

### E1 · Development guidance pilot and live coverage

The development pilot pairs the pinned RUSSEL TCP case with the separate SSDP discovery capture. Use the same intent, local model, response schema, generation settings and context ceiling for the base and evidence-bearing calls. The base request has mandatory facts and the case-alert check. The full request also has admitted operational observations and retrieved references, with the linked check available when an observation is admitted. A deterministic result on the full bundle is the control. The comparison measures the combined change in available evidence and steps. Independent review of the shuffled output cards is needed to judge first-action quality.

The verifier accepted both full-bundle selections from local `llama3.2:3b`. The RUSSEL request included five observations and six reference passages. The SSDP request included one observation and zero reference passages. Both base-only replies selected an unavailable step and fell back. All three displayed checks and escalation instructions matched within each case. The four calls took 27.63–89.49 s while other verification work ran. This range describes the pilot and provides no stage limit or p95 estimate. Keep the deterministic first check as the default. The private run folder `~/netseer-data/evidence/report-first/e1/pilot.3hg4VT/` contains the source evidence, six shuffled cards, a blank scoring sheet, and a separate variant key.

For the live check, feed recorded TCP/HTTP and UDP/DNS EVE into the normal live tailer in separate isolated sessions. Each first tick consumed a flow and application record without creating a case. Each second tick consumed one alert, retained its raw record and created a case in that session. Each repeat tick consumed zero records. The shared case-alert check is available for live cases. The richer K1/G1 exporter refused both live cases under its offline-only provenance rule. The check starts at EVE and leaves link-to-dashboard timing open for the physical mirror test.

The stored physical mirror session (analysis 14) used the expected mirror and LAN interfaces and retained TCP, UDP, ICMP and IPv6 ICMP flow records. NetSeer reported 422,638 packets, 11,853 alerts and 36 cases. The committed EVE offset matched the stored file size. One case alert matched an EVE line exactly and appeared in the Chromium raw-alert drawer on a cleaned copy. Chromium also displayed the first check in Case Detail and AI.

A fresh physical mirror session (analysis 16) recorded a 561-packet rise in the NIC receive counter over a 90.05 s observation. Suricata wrote UDP flow and mDNS records, ARP and two alerts in that window. The database gained one alert and one case during the window. One-second polling observed the alert in a committed case 15.0 s after first seeing its EVE record. A second 65.06 s observation recorded 177 additional packets in NetSeer and one alert took 16.01 s from observed EVE to a committed case link. Neither window recorded a TCP flow. Chromium displayed the new case, its raw alert and the shared first check on a cleaned copy. These timings cover EVE observation to committed case membership. Capture-to-browser latency still requires a signed-in browser measurement on the serving session.

For live feature parity, keep the shared first check as the default. Before enabling richer live guidance, qualify observations against a bounded snapshot of committed records from the same capture run. Check the analysis, case membership, flow and transaction anchors, and cutoff at generation and display. On rotation, restart or an evidence change, reject stale or unverified observations and fall back to the case-alert check. Check two sessions, delayed records and partial writes on isolated data first. Then use ordinary authorized traffic on the mirror port to verify packet counts, a known safe alert path, and time to dashboard visibility.

### G1 and the E1 pilot repeated on the merged capture (2026-12-26)

**G1 contract.** Fresh `--guidance` exports of the three K1 cases (5076, 5075, 5074; analysis 18, database copy, same EVE snapshot). Observations, references and gaps equal the K1 export. Only device-type lines differ, because device types were set in the app after K1 ran. A script then sent canned replies to all nine requests (three cases, three retrieval methods): 168 checks passed. The case step and the linked step for every admitted observation were accepted. Malformed JSON, extra, missing or repeated fields, a stale context, an unknown step, an unknown or reference ID, a mismatched step, a smaller observation budget and changed evidence were all rejected. Each malformed or invalid reply gave the deterministic check, with no rejected text in the guidance. One canned linked reply also passed through the command line.

**Pilot.** Same script, model (`llama3.2:3b`), settings and seed as the first pilot, on the three cases plus the unchanged SSDP case. One run each.

| Case | Request | Observations, references | Prompt tokens | Seconds | Result |
|---|---|---|---:|---:|---|
| 5076 | base | 0, 0 | 1,069 | 39.61 | rejected, fell back |
| 5076 | full | 4, 8 | 2,223 | 59.25 | accepted, case-alert check |
| 5075 | base | 0, 0 | 713 | 20.79 | rejected, fell back |
| 5075 | full | 2, 6 | 1,387 | 37.41 | accepted, case-alert check |
| 5074 | base | 0, 0 | 982 | 26.92 | rejected, fell back |
| 5074 | full | 5, 6 | 2,007 | 53.07 | accepted, case-alert check |
| SSDP 1908 | base | 0, 0 | 900 | 25.11 | rejected, fell back |
| SSDP 1908 | full | 1, 0 | 1,074 | 29.62 | accepted, case-alert check |

- **Same pattern as the first pilot:** 4 of 4 full requests accepted, 4 of 4 base requests rejected. Both SSDP replies are identical to those of 2026-12-24.
- **Why base fails:** the model chose the linked-observation step although only the case-alert step was allowed. The fixed system text describes both steps even when one is unavailable. That is a possible cause, not a tested one.
- **No gain shown:** no accepted reply chose an observation. The first check and escalation text are identical in all three variants of every case, so the model added nothing to the displayed guidance. Keep the deterministic first check.
- **Limits:** four development cases, three from one capture, one run each. Not held-out scoring, and not evidence about explanation quality. The 12 reviewer cards are identical within each case, so scoring them cannot separate the variants.

Scripts, exports and pilot outputs: `~/netseer-data/evidence/g1-merged/`.

### K2 network records in the app (2026-12-26)

Offline case explanations now include up to 5 related flow, DNS or HTTP records from the capture's `eve.json`, each with an `E#` ID and its line number. This replaces statements that operational records exist only in the offline export. Live cases have none.

One run on a copy of the database, case 5076, "Explain technically", `llama3.2:3b`:

| Measure | Result |
|---|---|
| Records added | 4 (3 flow, 1 HTTP); 1 of 5 alert groups had none |
| Time to explanation | 96.5 s, of which 86.8 s was the model |
| Slowest page during the job | 0.07 s (25 loads) |
| Claims or actions citing a record | 0 |
| Verifier | 1 flag: an action cited `E#`, which does not exist |

The evidence is available to the model and the reader. This run does not show that the model uses it, or that explanations improve. The same reply advised an SSDP check for an Nmap case, repeating a general rule from the system prompt. The verifier now also flags a claim that names one device and cites evidence about another; this changed the verifier version, so earlier saved explanations stay in history and are regenerated when asked again. Files: `~/netseer-data/evidence/k2-app/`.

### LLM reply length

Date: 2026-12-26. Model `llama3.2:3b`, the frozen request in `b0-merged/model/request.json`. Files: `~/netseer-data/evidence/llm-length/`. No app code changed.

**Cause.** Both 900-token replies stopped at `num_predict` (`done_reason: length`), which cut the JSON and forced a retry. The schema limits how many items a list may hold but not how long a text field may be. Run 3 wrote five actions with reasons of about 205 characters each, and about 1,065 of its 2,365 characters are evidence facts copied word for word. Run 4 wrote reasons of 779 and 525 characters. The word limit in the prompt did not prevent this.

| Option | First replies | Tokens | Cut at 900 |
|---|---|---|---|
| Recorded baseline (no fixed seed) | 4 | 463, 443, 900, 900 | 2 |
| Field limits | 3 | 438, 471, 467 | 0 |
| Field limits and prompt change | 3 | 525, 454, 328 | 0 |

All six new replies were valid and had no verifier flags.

**Field limits:** summary 120 characters, other top-level texts 200, action 100, reason and claim 160; at most 3 actions and 3 claims; `refs` limited to the IDs in the evidence package. **Prompt change:** one short sentence per field, no copied facts, IDs only in `refs`, at most 3 different actions; the SSDP rule removed.

**SSDP advice.** The SSDP rule is in the system prompt of every case (`netseer/ai/prompt_maker.py`). This case is not an SSDP case, yet all three replies with field limits alone repeated the rule as advice, one of them three times. None did after the rule was removed.

**Limits of this result.** One case and three replies per option. A prompt-only option was not run, so its share of the effect is unknown. Shorter is not better advice: some reasons are cut mid-sentence, some only list evidence IDs despite the new rule, and "remove suspicious traffic" is not a usable step. The verifier flagged none of this.

**Applied 2026-12-26 after the owner's approval.** Field limits go to the local Ollama model only; cloud models and the Overall Summary keep the schema without them. The prompt change applies to case explanations on every model, and "What should I do now?" asks for up to 3 steps. The SSDP rule is sent only for SSDP cases.

**Check of the applied code,** one reply each, live database read-only: case 5076 (Nmap) took 100.7 s of model time and gave 3 actions with no SSDP text; case 1908 (SSDP) took 64.2 s and gave the read-only SSDP check. Both were valid with no verifier flags. Advice remains generic ("Verify network segmentation"), and some reasons still name evidence IDs. Explanations saved before this change used the old prompt.

### Output scoring trial

Date: 2026-12-26. Script: `netseer/eval/ai_eval.py`, run on a copy of the six saved case explanations (five `deepseek-flash`, one `llama3.2:3b`). Files: `~/netseer-data/evidence/output-scoring/`. No app code changed.

**Keyword score.** Up to six keywords come from the case evidence: band, alert count, and the source, destination, port and rule of the first listed alert group. Scores: 1.00, 0.83, 1.00, 0.83 and 1.00 for `deepseek-flash`; 0.17 for `llama3.2:3b`, which stated only the band.

**Mutation test.** One injected error per copy, on the five explanations the verifier accepts unaltered. Detected means the keyword score fell or the verifier flagged the copy.

| Error type | Detected / copies |
|---|---|
| Missing fact | 3/5 |
| False IP | 5/5 |
| Wrong band | 5/5 |
| Non-existent citation | 5/5 |
| Unsupporting citation | 0/5 |
| Overclaim | 10/20 |
| Reversed meaning | 0/5 |
| All | 28/50 |

**What it shows.** The checks catch invented addresses, bands and evidence IDs. They do not catch a real evidence ID that does not support its claim, or a sentence whose meaning was reversed. A missing fact is missed when the explanation states it again elsewhere or the deleted sentence held no unique keyword.

**Unaltered copies.** One of six was flagged: explanation 6 says "low-risk activity" about the alert types, and the verifier read "low" as a wrong band. It counts as a false alarm only once a person has checked that explanation as correct.

**Limits of this result.** Nobody has checked these six explanations as correct, which the plan requires, so this is a trial of the script and not a report result. Four overclaim sentences per explanation give that type 20 of the 50 copies, so report the rates per type. The injected errors were written with the verifier's rules known. The explanations were saved before the reply-length change.


### Scoring cases

Date: 2026-12-26. Script: `netseer/eval/scoring_cases.py`, run on a database copy. Files: `~/netseer-data/evidence/scoring-cases/`. Nothing is scored yet.

**Sample.** Analysis 19 (CTU-SME-11, 2023-02-22, model A5-2.0): 10 of 49 High, 10 of 647 Medium and 10 of 495 Low cases, random with seed 20261226, saved before any explanation existed. There were no Critical cases. Equal numbers per band over-represent High, so report results per band. The owner confirmed the even split on 2026-12-26; basis: Baltes & Ralph (2022), §2.3.1. Shares for weighting: High 4.1%, Medium 54.3%, Low 41.6%.

**Runs.** `llama3.2:3b`, question "What should I do now?", one reply per case and variant, alternating which variant ran first. All 60 were usable with no schema retry. The verifier flagged 1 RAG-R0 and 0 RAG-R3 explanations. Median time 49.7 s without retrieval (RAG-R0) and 69.1 s with it (RAG-R3); ranges 38.7–75.3 s and 46.3–141.2 s.

**Limits.**
- No reference answers exist yet. The lecturer writes them in `forme/Answer sheet.md` before reading any explanation, then rates. One person does both, so agreement between reviewers cannot be measured.
- In 3 of 30 cases the RAG-R3 text mentions "the knowledge base", which may reveal the version. The text is unaltered. Report ratings with and without these cases. While checking this, the agent saw short fragments of those three explanations.
- RAG-R3 is explanation A in 19 of 30 cases, by chance.
- The facts shown to the rater come from the RAG-R3 evidence, so they include network records that RAG-R0 did not receive.

### Pre-expert walkthrough


The expert worksheet uses the SSDP discovery capture and one of six AIT HTTP transactions with exact UTC-second Apache and EVE associations. All six HTTP examples connect to checksum alerts in the same broad case. The AIT exercise asks for a scoped judgment about one flow. It is a development review sample. Membership labels and recall remain pending. The [facilitator guide](../forme/Facilitator%20guide.md) and [readiness notes](../forme/Readiness%20and%20scope.md) record the browser rehearsal, the real-capture verifier gap and the remaining hardware check. In that rehearsal the browser uploaded and processed the small demonstration capture in 26.12 s to Awaiting attribution, generated a fresh local explanation in 95.69 s and exported a one-page PDF. These are single measurements on an isolated database copy.

### Owner-reported SSDP case (2026-12-24)

The owner identified the laptop and router and reported ordinary browsing at the time. The stored capture contained 16 unicast SSDP discovery requests from one laptop to one router. All used the UPnP discovery method and search headers. Five packets matched ET Open SID 2019102 rev. 1 in EVE. The capture did not identify the sending application or show a response on the checked SSDP path. This trace provides no packet evidence of a flood or service impact. UPnP supports unicast discovery to a known device. [UPnP Device Architecture §1.2](https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v1.1.pdf#page=37)

The first amplification-scan wording appears in the sensor signature. ACP formed one alert group and applied the `single` case title template, which repeats that signature. R2 did not fire. The cached interpretation turned the `attempted-dos` class into an assertion of intent and suggested blocking if the traffic was confirmed unwanted. The verifier passed the interpretation. Use this as a regression for attributing sensor language, describing observed discovery behavior and avoiding unsupported claims of intent or impact. The private trace records the capture and EVE digests, original records, byte offsets and cached explanation. This case is development evidence and stays outside the AIT holdout.

The targeted correction gives a single-group case matching SID 2019102 on UDP destination port 1900 an observation title. Startup corrects the legacy title. The copied case kept its Medium band, score, group membership and raw evidence. The detail and PDF show the observation title. The case prompt preserves the sensor evidence and asks for read-only checks. The current verifier flags the saved interpretation's unsupported overload claim and blocking advice when opened. The history badge reflects those checks without altering the saved answer. The checks match specific wording patterns. No new model output was generated for this check.

### ACP evaluation sources (2026-12-28)

Table 3.3 now names a source for each ACP measure:
- **Reduction:** adapted from Landauer et al. (2022), who relate the number of meta-alerts to the number of alert groups. NetSeer uses output count over valid input alerts.
- **Grouping:** pairwise precision and recall, Binette et al. (2024). Their field is entity resolution, not security alerts.
- **Severity bands:** Uetz et al. (2026) compare risk scores with true and false alert labels using AUROC. NetSeer's band shares are a descriptive adaptation; AUROC has not been calculated. The paper is an arXiv preprint, so check for a published version before submission.

### Keyword scores, RAG-R0 and RAG-R3 (2026-12-28)

Script: `python -m netseer.eval.scoring_cases compare`, read-only on the 60 replies of "Scoring cases" (2026-12-26, `llama3.2:3b`, 30 cases). File: `~/netseer-data/evidence/model-comparison/results.json`.

| | RAG-R0 | RAG-R3 |
|---|---:|---:|
| Mean keyword score | 0.49 | 0.61 |
| Median | 0.42 | 0.67 |
| Replies at 0.8 or more | 5/30 | 7/30 |
| Mean, High / Medium / Low | 0.37 / 0.57 / 0.55 | 0.53 / 0.72 / 0.57 |

RAG-R3 scored higher in 19 cases, lower in 5 and the same in 6.

**Limits.** The score measures completeness, not correctness. One model and one question. The 0.8 target is the owner's project target, set after these replies existed and without a literature source. Keep these numbers from the lecturer until the blind rating is finished.

### Case prompt states the key facts (2026-12-28)
The keyword score rewards six facts, but the old prompt said "Do not copy facts". The new prompt requires the case's alert total and the largest alert group's source IP, destination IP, port and full rule name in `what_happened`. Scoring is unchanged.

| Same evidence, case 3597, "Explain technically", `deepseek-flash` | Old prompt | New prompt |
|---|---|---|
| Runs | 10 | 10 |
| Mean keyword score | 0.70 | 1.00 |
| Range | 0.33–1.00 | 1.00–1.00 |
| Verifier passed | 10 | 10 |

Local `llama3.2:3b`, one run per prompt: case 3597 0.50 → 0.83, case 2538 0.50 → 0.83, case 2434 0.33 → 0.67. The rule name was missing in all three.

- **Limits:** one case on DeepSeek; the prompt now asks for what the score counts, so the gain shows completeness, not accuracy or understanding.
- **Do not mix:** the RAG-R0 and RAG-R3 scores used the old prompt.
- **Single runs vary:** the old prompt gave 0.33 to 1.00 on identical input. Report means over several runs.
- Evidence: `~/netseer-data/evidence/prompt-facts-2026-12-28/`.

### Three models, old and new case prompt (2026-12-29)

Same 30 cases, question and saved evidence as "Scoring cases"; one run per model, setting and prompt (360 replies, all usable). "Old" is the 28 December prompt, "new" is commit `80e82c1`. Files: `~/netseer-data/evidence/model-comparison-2026-12-29/` and `~/netseer-data/evidence/model-comparison-2026-12-29-prompt2/`.

| Mean keyword score | RAG-R0 old | RAG-R0 new | RAG-R3 old | RAG-R3 new |
|---|---:|---:|---:|---:|
| `llama3.2:3b` | 0.96 | 0.88 | 0.95 | 0.96 |
| `qwen2.5:3b` | 0.95 | 0.88 | 0.94 | 0.85 |
| `deepseek-flash` | 1.00 | 1.00 | 1.00 | 1.00 |

| New prompt | Median seconds, R0 / R3 | R3 against R0: better / worse / same | Replies with cut text, old → new (of 60) | Replies flagged, old → new (of 60) |
|---|---:|---:|---:|---:|
| `llama3.2:3b` | 82.5 / 96.7 | 12 / 1 / 17 | 49 → 14 | 3 → 12 |
| `qwen2.5:3b` | 83.5 / 93.8 | 5 / 10 / 15 | 60 → 1 | 9 → 9 |
| `deepseek-flash` | 5.0 / 6.3 | 0 / 0 / 30 | 0 → 0 | 2 → 5 |

- **Better:** `why_it_matters` copied from the evidence fell from 51 to 0 of 60 for Llama; its fixed summary "Network Security Alert" is gone.
- **Worse:** the local models leave out more facts. Qwen omits the case's alert total in 33 of 60 replies, often giving only the largest group's count (old: 4). Llama omits the rule name in 20 of 60 (old: 11).
- **Flags, read by hand:** 17 of the 26 flagged replies are false alarms. The band check reads "below the threshold for High" as a claim that the band is High; the overclaim check reads "rather than assume it is compromised" as a claim of compromise. The other 9 are real: 6 citation mismatches and 3 wrong years (2022 for 2023), all three by Qwen.
- **Missed by the verifier:** three Llama replies invent a band threshold (20 and 60, 30, 50).
- **Retrieval:** the 26 December gain (0.49 → 0.61) belongs to that day's prompt. With the 28 December prompt Llama showed none (5 better, 5 worse). With the new prompt Llama gains and Qwen does not. Do not claim that retrieval helps in general.
- **Limits:** single runs at temperature 0.2; the score measures completeness, not correctness; DeepSeek is at the maximum, so the score cannot show a difference there. The lecturer's rating forms use replies from an older prompt.

### Three models, second prompt change and verifier 4 (2026-12-29)

Same 30 cases, question and saved evidence as the section above; one run per model and setting (180 replies, all usable). The `what_happened` line now asks for two sentences: the case's alert total, then the largest alert group with its full rule name. "Before" is commit `80e82c1`. Files: `~/netseer-data/evidence/model-comparison-2026-12-29-prompt3/`.

| Mean keyword score | RAG-R0 before | RAG-R0 after | RAG-R3 before | RAG-R3 after |
|---|---:|---:|---:|---:|
| `llama3.2:3b` | 0.88 | 0.98 | 0.96 | 0.98 |
| `qwen2.5:3b` | 0.88 | 0.95 | 0.85 | 0.97 |
| `deepseek-flash` | 1.00 | 1.00 | 1.00 | 1.00 |

| After | Median seconds, R0 / R3 | R3 against R0: better / worse / same | Right alert total in `what_happened`, before → after (of 60) | Replies with cut text, before → after | Replies flagged, before → after (both with verifier 4) |
|---|---:|---:|---:|---:|---:|
| `llama3.2:3b` | 83.4 / 96.9 | 3 / 2 / 25 | 55 → 58 | 14 → 17 | 1 → 4 |
| `qwen2.5:3b` | 85.4 / 98.4 | 7 / 3 / 20 | 17 → 57 | 1 → 5 | 6 → 10 |
| `deepseek-flash` | 7.3 / 8.1 | 0 / 0 / 30 | 60 → 60 | 0 → 0 | 2 → 6 |

- **Verifier 4:** over the 180 replies of the section above, the 17 false-alarm replies clear and the 9 real ones stay flagged; no reply gains a flag. The wordings were taken from those replies, so this is not an independent test.
- **Flags went up:** 20 replies against 9 under the same checks. Most are citation mismatches: an address named in a step or claim that the cited evidence is not about.
- **False alarm found here, fixed in verifier 5:** "192.168.1.108 alert group" and "192.168.1.108 device" were read as a count of 108 (2 replies).
- **Wrong totals:** 4 replies state a wrong alert total (Llama 15 for 13 and 7 for 5; Qwen 6 for 2 and 13 for 1). Verifier 4 flags two; 15 and 13 passed because those digits occur elsewhere in the evidence. Verifier 5 flags all four.
- **Verifier 5 over all 540 saved replies (three prompts):** alert counts are compared only with alert counts. Two replies clear and four more are flagged, 43 to 45; all newly flagged sentences are wrong when read against the evidence. For this run the flagged replies become 5 (Llama), 10 (Qwen) and 5 (DeepSeek). The table keeps verifier 4. The rule was written from these replies, so this is not an independent test.
- **Still missed:** a group's own alert count given as the case total, for example "a total of 1 alert in the case" when the case has 2; and wrong counts written as words.
- **Other wrong facts, flagged:** two Qwen replies give the year 2022 for 2023, and one names an address that is not in the evidence.
- **Retrieval:** no clear gain for any model with this prompt. Do not claim that retrieval helps in general.
- **Limits:** the prompt was changed after reading replies to these same 30 cases, and it names the facts the score counts. The scores show that the instruction is followed, not general quality. Single runs at temperature 0.2. DeepSeek is at the maximum.
- **Pilot:** a first wording with the example "4 alerts were raised." made both local models copy the 4: 6 of 8 replies gave a wrong total. The example was removed before the full run.

### RAG evaluation sources (2026-12-28)

Table 3.3 now names what RAG-R0 and RAG-R3 receive, the no-degradation rate and the status of the 0.80 target:
- **Keyword score:** the ratio follows nugget recall, Pradeep et al. (2025). They match by meaning; NetSeer matches exact text.
- **With and without retrieval:** Islam and Saha (2026) keep the prompt and leave the retrieved text empty.
- **No-degradation rate:** Cao et al. (2026). For the 30 cases above: 25/30, 83%.
- **0.80 target:** Sarmah et al. (2024) support choosing a threshold from risk tolerance and labelled data. They do not support the value 0.80.

Islam and Saha, and Sarmah et al., are preprints. Check for published versions before submission.

### Remaining evaluation sources and Overall Summary removal (2026-12-28)

- **Sources added to Table 3.3:** Fawcett (2006) for false-positive rate, precision and recall; Manning et al. (2008) for precision@k and recall@k; Joren et al. (2025) for sufficiency of context; Rashkin et al. (2023), adapted, for judging claims against their source; Dean and Barroso (2013) for latency percentiles; Charness et al. (2012) for the within-subject design.
- **No source, project choices:** the six required facts, the 0.80 target, unusable replies scoring 0, and the verifier flags.
- **Overall Summary:** the LLM feature described in the next section was removed. Home shows the same tables and steps, written by code. Chapter 4 is updated. Retake the Home and AI screenshots.

### Overall Summary over all cases (2026-12-27)

The earlier summary gave the model at most five cases. In analysis 19 those held 146 of 49,575 alerts and 3 of 11 alert classes. The rebuilt summary counts every case in code; the model only adds prose.

Wording that is safe to use: "The recommendation sequence was adapted from NIST SP 800-61 Rev. 3 (Nelson et al., 2025) and Kersten et al. (2023). The three-outcome structure was designed for this project." Do not call it validated or NIST-compliant, and do not apply Kersten's 2.5 times result to NetSeer.

Limits to report: the 3B model's prose is generic, and score ties are common (279 of 281 cases in analysis 5), so a serious case can rank low. In analysis 5 the first case with a `successful-*` alert ranks 213th.

Not yet in `report/src/`: this text and the references for Nelson et al. (2025) and Kersten et al. (2023). `08-ai.png` shows the old page.

## Objective iii replaced (owner, 2026-12-29)
§1.5, §3.4 and Table 6.1 use the new wording: alert volume reduction, retrieval effectiveness, explanation quality and response time, against the same model without retrieval. "RAG output accuracy" is now "Explanation quality" in Tables 3.3 and 5.x. Injected errors and recommendation quality stay in Table 3.3 as supporting checks.

- **Volume reduction** in Table 6.1: 4,866 alerts to 1,006 cases on the held-out day = 79.3% (computed from Table 5.3).
- **Not measured yet:** retrieval precision and recall, faithfulness, correctness, semantic completeness, citation precision. They need a person to fill the sheets from `python -m netseer.eval.assessment`.
- **Keyword completeness** is an automatic text check. Do not report it as accuracy.
- **Retrieval precision (owner, 2026-12-29):** relevant items / all returned items, replacing precision@k in Table 3.3. Adapted from the context precision of Ru et al. (2024), §3.3.2, where k is the number of all retrieved chunks. Their relevance rule is stricter: a chunk must contain a reference-answer claim. Recall covers only the items listed per case. Checked 2026-12-29 in chapter 8 of the 2009 online edition of Manning et al. (2008): §8.3 defines recall as relevant items retrieved / relevant items (eq. 8.2) and precision as relevant items retrieved / retrieved items (eq. 8.1), both for unranked sets; §8.4 lists drawbacks of precision at k; §8.5 describes judging relevance over a subset (pooling). The printed 2008 page numbers were not checked.
- **Retrieval split (owner, 2026-12-29):** Table 3.3 reports exact lookup, playbooks and network records separately, for RAG-R3 only. In the 30 exported cases: 90 exact items, 55 playbooks and 37 network records retrieved. Recall of network records is not measured.

## Before you submit
1. **Screenshot for Figure 4.12.** Save `13-network-live.png` to `docs/screenshots/`, then rebuild.
2. **Approval page.** Check the supervisor certification wording against the official UniKL template.
3. **Dates.** The cover month is `MONTH` in `report/tools/build_report.py`. Both signature dates are blank for signing.
4. **Figures 3.2 and 3.3** are unchanged from FYP1. Figure 3.2 still shows tshark and p0f. Keep it as the planned design, or redraw it to match the prototype.
5. **References.** Double-check author lists and DOIs in `report/src/07_refs.txt`, including those added in the first revisions: ISO/IEC (2022), Lewis (2018), MITRE (2025), Nelson et al. (2025), NIST (2012), OWASP Foundation (2025 and n.d.), Pressman & Maxim (2020), Temoshok et al. (2025), Munir (2014).

## Rebuild
```bash
python report/tools/build_report.py
```
```bash
powershell -NoProfile -ExecutionPolicy Bypass -File report/tools/finalize.ps1
```
The first command writes the .docx from `report/src/*.txt`. The second updates the table of contents and the lists of tables and figures in Word, then exports the PDF. Close the report in Word before running it.
