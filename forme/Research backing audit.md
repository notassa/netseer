# Research backing audit

Date: 2026-12-28. Scope: NetSeer as built (commit `d1e12e1`, risk model A5-2.2), checked against its cited sources. The audit itself changed nothing in the app, `docs/CONCEPTS.md` or the report. Step 1 of section 9 was fixed afterwards, on 2026-12-28.

**Rewriting the report?** Give the agent `forme/NETSEER_REPORT_REWRITE.md`. It is complete on its own; this audit is the background.

## Verdict

- **The scoring numbers are real.** Almost every ACP and scoring number matches a source I opened today. Most of those sources are vendor documents or rule code, not research papers.
- **The combination is NetSeer's own.** Parts from Elastic, Microsoft and Security Onion were joined and changed. No source tested that combination, and your own measurements are mixed.
- **RAG and the verifier are the least backed parts.** The method is standard, but the limits, the 0–3 confidence score, the playbooks and the verifier rules are project choices.
- **The evaluation measures are well sourced, but mostly not run yet.**
- **The biggest problem is the report.** Chapter 4 still describes the old risk model and cites none of the sources behind the current one.

A source makes a rule defensible. It does not make it accurate.

**Labels used below**

| Label | Meaning |
|---|---|
| **Backed** | The source says this, and NetSeer does the same |
| **Adapted** | The source supports the idea; NetSeer changed something that matters |
| **Own choice** | No source found. Fine if the report says so |
| **Problem** | Wrong, contradicted, or claimed but missing |

## 1. Fix or assess these first

### Problems

| # | Flag | Why it matters | What to do |
|---|---|---|---|
| P1 | **Chapter 4 describes the old model.** It has rules R2–R4, OWASP factors L1–L5 and device risk 0.216. The app uses A5-2.2. | An examiner comparing report and app finds two different systems. | Rewrite §4.4.4–4.4.6 and the worked example (36.44). |
| P2 | **The current model's sources are not in the report.** Valeur, Debar, Microsoft Sentinel and Security Onion appear nowhere in the chapters. Elastic appears only as a compared product. | The scoring looks unsourced, although it is not. | Add E1–E5, S1, M1, M2, M4, W1, S2, D1 and V1 from `rules.py` to the reference list. |
| P3 | **Fixed 2026-12-28.** **Wrong DOI for Liu et al. (2022), RAPID.** `10.1145/3564625.3567993` opens a paper on reverse engineering tools. | It looks like an invented citation. | Change it to `10.1145/3564625.3567997` (checked on Crossref). |
| P4 | **Fixed 2026-12-29** (wording). **Faithfulness score is claimed but not built.** CONCEPTS A8 item 6 says it is "run in evaluation only". No code in `netseer/` computes it. | A claimed feature with no evidence. | Say it is a manual reviewer measure, not yet done, or build it. |
| P5 | **Fixed 2026-12-29** (wording). **"Rule variety beats severity" does not hold for Suricata.** CONCEPTS A5.4 cites Uetz et al. for this. See the table below. | The device score's main change (each rule counts once) rests on it. | Reword the claim. Rely on your own measurement and state its limits. |
| P6 | **Fixed 2026-12-29** (code and test). **The live port scan check is not the cited rule.** Elastic counts ports over one minute. Live mode sees only one interval at a time (30 s by default), so a scan can be split and missed. | Live and offline can give different results for the same traffic. | Keep counts between intervals, or state the limit in the report. |

Uetz et al. (2026), Table 4, AUROC on their three Suricata datasets (0.5 = chance):

| Method | AIT-ADS | SOCBED | APT29 | Mean of the three (my calculation) |
|---|---:|---:|---:|---:|
| Severity level | 0.81 | 1.00 | 0.50 | 0.77 |
| Rule variety, 1 hour | 0.96 | 0.69 | 0.53 | 0.73 |

Over all eight datasets variety does win, 0.87 against 0.72. The paper tested windows up to one day and scored alerts. NetSeer uses 30 days and scores devices.

### Needs assessment

| # | Flag | Evidence | What to do |
|---|---|---|---|
| A1 | **Case band uses severity only.** | Uetz found severity alone weaker (0.72) than combined signals (0.92). Your UNSW check gave 0.50, which is chance. On the held-out day all 632 Medium cases tie at 47. | State it as the main limitation. |
| A2 | **Most rules map to High.** | In your knowledge base, 80,826 of 98,316 rules with a known class (82%) have a priority 1 class. | Report it beside the band results. This counts rules, not alerts. |
| A3 | **Device level cut-offs were made for a different count.** | Elastic counts every alert; NetSeer counts each rule once but keeps 20/40/70/90. One High rule gives 28 (Low). Medium needs 3 High rules; High needs 250. | Test the cut-offs on new labelled data, or call them uncalibrated. |
| A4 | **"Info" replaces Elastic's "Unknown" below 20.** | One Medium rule gives 18, shown as Info. Elastic says "Unknown"; "Info" can read as harmless. | Consider "Unknown", or keep the on-screen note that Info does not mean safe. |
| A5 | **The 5-hour case window has weak backing.** | It is Sentinel's default, but grouping there is optional and covers alerts from one analytics rule. Valeur used **120 seconds** for the same attacker and target. | Compare several windows on labelled episodes. Cite Valeur as the differing value. |
| A6 | **Grouping correctness was never measured.** | Reduction is measured; false merges and splits are not. No pairwise precision/recall code exists. | Needs the independent episode labels. |
| A7 | **The keyword score does not measure the value of retrieval.** | It counts six case facts that both RAG-R0 and RAG-R3 already receive. The new prompt also asks for most of them directly. | Call it completeness only. Use the expert ratings to judge RAG. |
| A8 | **The verifier misses meaning errors.** | In your trial it caught 0 of 5 wrong but existing citations, 0 of 5 reversed meanings and 10 of 20 overclaims. | Report detection per error type. Never call it "hallucination-proof". |
| A9 | **The 0–3 retrieval confidence is not validated.** | It checks that the right kinds of items exist, not that they are relevant. | Compare it with a reviewer's judgement, as Table 3.3 plans. |
| A10 | **Playbooks have no source per step.** | All 8 are project-written. NIST SP 800-61r3 is a general profile and points to CISA's playbooks for examples. | Map each step to CISA or NIST, or have an expert review them. |
| A11 | **Only one ATT&CK mitigation is shown, the lowest ID.** | For brute force (T1110) that is "User Account Management"; "Multi-factor Authentication" is never shown. | Choose by relevance, or show more than one. |

## 2. ACP: grouping and correlation

| Feature | Label | Source and check |
|---|---|---|
| Pipeline order (normalise, aggregate, correlate, prioritise) | Backed | Valeur et al. (2004) use a similar staged process. The report cites Kotenko et al. (2022) and Albasheer et al. (2022), which I did not re-read |
| Alert group key (source, destination, rule, protocol, port) | Adapted | Debar & Wespi (2001), Situation 1: same source, target and class. NetSeer is stricter |
| Case = same source and destination | Backed | Debar & Wespi, Situation 2-1; Valeur §4.7. Better sources than Sentinel for this rule |
| Case window, 5 hours | Adapted | Microsoft Sentinel default. See A5 |
| Shared-host finding | Adapted | Debar & Wespi, Situations 2-2 and 2-3; Valeur §4.9. Both confirmed |
| Finding limits: 2 peers, priority 1–2, internal only, 5 hours | Own choice | Already stated in `rules.py` |
| Multi-tactic host: 2 rules, 3 tactics, 8 hours, score 73 | Adapted | Matches Elastic's rule exactly, but that rule is tagged for endpoint alerts. Only 28,040 of 109,263 rules (26%) carry an ATT&CK tactic, so it often cannot fire |
| Port scan: 50 ports or 5 sensitive ports in 1 minute, Low | Backed offline | Matches Elastic's rule, including the port list. Elastic marks it "Noise: High". Live counts now carry over between intervals (P6) |
| Checksum alerts left out | Adapted | Wireshark and Suricata explain the cause. Leaving them out is your choice, already stated |
| ET SCAN rules read as `attempted-recon` | Own choice | No source given |
| SSDP title and wording rules | Own choice | Built for one reported case |
| Detect attacks from inside the LAN (`EXTERNAL_NET = any`) | Own choice | Reason and cost are measured in CONCEPTS A3 |

## 3. Risk scoring

| Feature | Label | Source and check |
|---|---|---|
| Priority 1/2/3 to High/Medium/Low | Backed | Security Onion 2.4 `common.nids` |
| Scores 73/47/21 | Backed | Elastic guideline ranges; these are the top of each range |
| Case band = highest alert severity | Backed | Microsoft Defender. That page is now marked legacy, so save a dated copy |
| Device formula, power 1.5 | Backed | Elastic documentation and Kibana source |
| Each rule counts once | Adapted | NetSeer's change. See P5 |
| Highest 10,000 alerts | Backed by Kibana 9.0.0 | The Elastic documentation says 10,000, but Kibana's `main` code now defaults to **500**. The effect is small: the example gives 36.44 or 37.44. Cite Kibana 9.0.0: its code has the divisor 2.5924 for 10,000 inputs, the same as NetSeer (checked 2026-12-29) |
| 30-day look-back | Backed | Elastic default |
| Levels 20/40/70/90 | Adapted | Numbers from Elastic, names from OCSF 1.2.0. See A3 and A4 |
| Worked example, 36.44 | Backed | Recalculated. Elastic prints 36.16 because its example divides by the full series (2.612) |
| Order of "Cases Need Review" | Own choice | Signals from an Elastic guide; the order is yours, already stated |
| Device type values (9, 8, 6, 5, 3) | Own choice | Not used in any score. Consider removing them |
| Threat intelligence shown, not scored | Own choice | Safe: it cannot distort a score |

**Your own device-risk results** (AUROC, from `report/REVISION-NOTES.md`): UNSW 0.09 → 1.00, CTU 20 Feb 0.72 → 0.74, CTU 22 Feb 0.96 → 0.95. That is one large gain and two results with almost no change, on 16 to 36 devices each.

## 4. RAG

| Feature | Label | Source and check |
|---|---|---|
| Retrieval to ground explanations | Backed | Alhuzali (2025), Cadet et al. (2026) and Zhang et al. (2026), per your source register; not re-read |
| Exact ID lookup, then BM25 | Backed | Standard method, SQLite FTS5 |
| BM25 field weights (2, 1, 5, 1) | Own choice | No source or tuning record found |
| BM25 over **8** playbooks, top 2 | Own choice | A very small collection. The tags hold the class names, so it works almost like a lookup table |
| Limits: 3 rules, 3 techniques, 1 mitigation, 2 playbooks, 250 characters each | Own choice | Set to fit the model's 4,096-token window. See A11 |
| Related network records, up to 5 | Own choice | In the one measured run, the local model cited none of them |
| Confidence 0–3 | Own choice | Joren et al. (2025) support judging sufficiency, not this scale. See A9 |
| ATT&CK knowledge | Backed | Official MITRE data, but I found no recorded ATT&CK version. Record it |
| Plain-language alert classes | Own choice | Project-written. Include them in the expert review |

## 5. AI explanation and verifier

| Feature | Label | Source and check |
|---|---|---|
| Model `llama3.2:3b` | Own choice | I found no comparison supporting the choice. The practical reason is CPU-only hardware |
| Temperature 0.2, 900-token reply | Own choice | No source found |
| Fixed JSON output | Backed | Ollama feature |
| Every claim cites evidence | Backed | Gao et al. (2023) |
| Verifier checks 1–5 | Own choice | Rule-based text checks. See A8 |
| Code-written numbers on Home | Adapted | Kramer et al. (2025) motivate it; only the abstract was read |
| "What was seen" text | Own choice | Written by code from stored alerts, so there is no hallucination risk |

## 6. Evaluation methods

| Measure | Label | Source and check | State |
|---|---|---|---|
| Alert reduction | Adapted | Landauer et al. (2022) divide meta-alerts by groups, a different ratio. Valeur et al. (2004) report a percentage reduction in alerts, which is closer | Measured |
| Pairwise precision and recall | Adapted | Binette et al. (2024), from another field | Not built |
| Bands against labels | Adapted | Uetz et al. (2026) use AUROC | Partly measured |
| Precision@k, recall@k | Backed | Manning et al. (2008), standard | Needs relevance labels |
| Faithfulness | Backed | Es et al. (2024): supported statements / all statements | Not done (P4) |
| Correctness, completeness | Backed | Ru et al. (2024) | Needs reference answers |
| Citation precision | Adapted | Gao et al. (2023) | Needs reviewer |
| Keyword score | Adapted | Same ratio as Pradeep et al. (2025), who match by meaning; NetSeer matches exact text | Measured. See A7 |
| The six keywords | Own choice | Already stated in the notes | – |
| 0.80 target | Own choice | Set after the first results. Sarmah et al. (2024) support the process, not the number | Do not use as pass/fail |
| RAG-R0 against RAG-R3 | Backed | Islam & Saha (2026) also leave the retrieved text empty | Measured, 30 cases |
| No-degradation rate | Backed | Cao et al. (2026) | 25 of 30 |
| Mutation score | Adapted | Jia & Harman (2011) cover software testing. The errors were written knowing the verifier's rules | Trial only |
| Expert rating 0–4 | Adapted | Jüttner & Buchmann (2025) use this scale with **7** dimensions; NetSeer uses 3. Say so | Not done |
| Usability (SUS) | Adapted | Brooke (1996) is the original; Lewis (2018) calls 68 an average score. Both cited in the report since 2026-12-28 | Not done |

**RAG-R0 against RAG-R3 so far:** mean 0.49 against 0.61; RAG-R3 better in 19 cases, worse in 5, equal in 6. A sign test gives p ≈ 0.007 (my calculation). It assumes independent cases, but all 30 come from one capture. It shows that more case facts are repeated, not better advice.

**Three evaluation risks**
1. **One rater.** With one lecturer you cannot measure agreement. A second rater, even for 10 cases, would help.
2. **Used-up test data.** The CTU 20 Feb day has now informed several decisions, so it is no longer unseen data.
3. **Preprints.** Uetz, Islam & Saha, Sarmah, Jüttner and Binette are cited as arXiv papers. Check for published versions before submission.

## 7. Security, capture and network features

| Feature | Label | Source and check |
|---|---|---|
| 15-character password, blocklist, no composition rules | Backed | NIST SP 800-63B-4 |
| Lock after 5 failures for 5 minutes | Own choice | NIST requires a limit of at most 100 consecutive failures. Yours is stricter per window, but I saw no total cap |
| Argon2id | Backed | The code uses the library's RFC 9106 low-memory profile. Cite the RFC |
| 10-minute session, 60-minute and 12-hour limits | Own choice | Well inside NIST's 30-day limit for its lowest level (AAL1). The report calls it an "idle timeout", but browsing does not extend it (wording fixed 2026-12-28) |
| ISO 27001 and OWASP ASVS mapping | Needs assessment | The mapping exists. The ASVS walk-through is planned, and I found no completed record |
| Reading Suricata logs for device and network context | Backed | Suricata documentation |
| Capture checks (60 s gap, 1 s overlap, 5 silent minutes) | Own choice | Reasonable engineering limits |
| Subnet and gateway discovery (3 hosts, 20% share, .1/.254) | Own choice | Rules of thumb. Accuracy not measured |
| Live scan: `arp-scan`, `nmap` top 100 ports | Backed | Standard tools |
| Pages, charts, filters, accounts, PDF, settings | Not applicable | Ordinary software features. They need user testing, not papers |

## 8. Reference list check

- 67 references. All 43 with a DOI were looked up: 42 match and 1 is wrong (P3).
- Of the 24 without a DOI, 12 opened correctly. Sebastian (2026) and Tahir (2024) do have DOIs you can add: `10.64091/atics.2026.000285` and `10.37058/innovatics.v6i2.11187`.
- **Not checked (10):** Elastic (2024), FIRST, Hdidou, Ish, ISO/IEC, Mattila, MITRE, OWASP (both) and Pressman.

## 9. Suggested order

| Step | Work | Who |
|---|---|---|
| 1 | **Done 2026-12-28.** Fix the Liu DOI, the "idle timeout" wording and the missing SUS citation | Agent, small |
| 2 | Rewrite the report for A5-2.2 and add its sources (P1, P2), using `NETSEER_REPORT_REWRITE.md` | Agent, then you review |
| 3 | **Done 2026-12-29.** Correct the claims in CONCEPTS A5.4 and A8 (P4, P5) | Agent |
| 4 | Add a limitations table to the report from A1–A11 | Agent |
| 5 | Episode labels, reference answers, expert ratings | Independent reviewer |
| 6 | Playbook review or mapping (A10) and mitigation choice (A11) | Expert, then agent |
| 7 | **Done 2026-12-29.** Live port scan fix (P6) | Agent |
| 8 | Window and cut-off tests (A3, A5) on a **new** labelled capture | Later, or future work |

To start one, write for example `- next: audit step 2` in `dump.md`.

**A sentence you can use with examiners:** "The scoring values come from published vendor practice and the correlation rules from intrusion detection research. Combining them is my design, and I measured where it works and where it does not."

## 10. What this audit did not cover

- Papers were searched for the specific claims, not read in full.
- **Not opened:** Kramer, Redmiles, Nadeem, Vaarandi, and the Wireshark and Suricata checksum pages. Kersten §5.2–5.3 and Munir Ch. 5 were not checked against what NetSeer takes from them.
- "Own choice" means I found no source in the project. A suitable one may exist.
- Measured results were taken from `report/REVISION-NOTES.md` and its evidence files, not rerun. No tests were run, because no code changed.

## Main sources opened today

[Elastic entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring) · [Kibana constants](https://github.com/elastic/kibana/blob/main/x-pack/solutions/security/plugins/security_solution/server/lib/entity_analytics/risk_score/constants.ts) · [Elastic rule settings](https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings) · [Elastic multi-tactic rule](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_risky_host_esql.toml) · [Elastic port scan rule](https://github.com/elastic/detection-rules/blob/main/rules/network/discovery_potential_port_scan_detected.toml) · [Sentinel scheduled rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview) · [Defender incidents](https://learn.microsoft.com/en-us/defender-xdr/manage-incidents) · [Security Onion common.nids](https://github.com/Security-Onion-Solutions/securityonion/blob/2.4/main/salt/elasticsearch/files/ingest/common.nids) · [OCSF 1.2.0](https://schema.ocsf.io/1.2.0/objects/device) · [Debar & Wespi 2001](https://doi.org/10.1007/3-540-45474-8_6) · [Valeur et al. 2004](https://doi.org/10.1109/TDSC.2004.21) · [Uetz et al. 2026](https://arxiv.org/abs/2609.02465) · [Landauer et al. 2022](https://doi.org/10.1145/3510581) · [Cao et al.](https://arxiv.org/abs/2505.21870) · [Jüttner & Buchmann 2025](https://arxiv.org/abs/2505.22435) · [Pradeep et al. 2025](https://arxiv.org/abs/2504.15068) · [Es et al. 2024](https://arxiv.org/abs/2309.15217) · [Ru et al. 2024](https://arxiv.org/abs/2408.08067) · [Gao et al. 2023](https://arxiv.org/abs/2305.14627) · [Islam & Saha 2026](https://arxiv.org/abs/2605.17960) · [Sarmah et al. 2024](https://arxiv.org/abs/2412.12148) · [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) · [NIST SP 800-61r3](https://doi.org/10.6028/NIST.SP.800-61r3)
