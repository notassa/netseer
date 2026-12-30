# Report handoff: revise the NetSeer FYP2 report with CTU-SME-11 as the main dataset

Date: 2026-12-30. Written for the Claude agent in the owner's IDE. You can do the job from this file alone. It holds the exact text to find, the replacement text, the references and the figures.

## 1. Task

Produce `docs/FYP2_Report_W11.docx` from `docs/FYP2_Report_W10_revised.docx` by applying Parts 3 to 6. CTU-SME-11 becomes the dataset of the study everywhere. UNSW-NB15 and AIT stay only as labelled supplementary checks.

**Finished when** every edit in Part 3 is applied, the references match the citations, the figures are replaced, and every check in Part 7 passes. Then report what you changed, what you could not do, and the open questions in Part 8.

**Rules**
- Never edit or overwrite the two W10 Word files. They are the owner's and are not in git.
- Do not invent numbers, citations or results. Every number you may use is in this file or already in the revised W10.
- Leave pending work pending: expert ratings, retrieval relevance, faithfulness, UAT, SUS and UTAUT have no results yet.
- Do not call the CTU results "accuracy", "detection rate" or "false positives". They compare case bands with flow labels.
- Never describe 22 February 2023 as test data. It is the design day.
- Keep the report's fonts, styles, numbering and British spelling. Change only what is listed.
- Do not change application code, and do not start or stop the app.

## 2. Source documents, newest first

If two sources disagree, the higher row wins.

| Source | Use it for |
|---|---|
| This file | The edits |
| `docs/FYP2_Report_W10_revised.docx` (29 December 2026, 22:26) | The base document. Chapter 4 already describes the current case and scoring rules |
| `report/REVISION-NOTES.md` | Evidence behind every measured result |
| `docs/CONCEPTS.md`, `docs/GROUND-TRUTH-2023-02-20.md` | System behaviour, and what the CTU labels mean |
| `docs/history/decisions.md` | Choices the owner has already made |
| `FYP_2_Evaluation_Guide_UAT__SUS__UTAUT_and_Model_Metrics.docx`, `NetSeer_RAG_Checking_Sheet.xlsx` in `~/.claude/uploads/local_0a956b90-6faf-4e30-bc05-9d33a6ddf116/` | The supervisor's evaluation guide and RAG sheet. Section 3.4 already covers both, so no edit is needed |
| `forme/NETSEER_REPORT_REWRITE.md` | Background only. It is older: it says verifier version 3, and the code is at version 5 |

**Do not use as a base:** `docs/FYP2_Report_W10.docx` (old scoring model) and `report/src/02_ch2.txt` (old Chapter 2). `forme/NETSEER_REPORT_REWRITE_2.md` is folded into this file.

### CTU-SME-11 facts you may use

| Fact | Value |
|---|---|
| Publisher | Stratosphere Laboratory, Czech Technical University in Prague. Zenodo, 25 May 2023, version 1.0.0, CC BY 4.0 |
| Recording | 11 devices, seven days, 20 to 26 February 2023, 99 million labelled flows |
| Used here | Raspberry Pi honeypot (192.168.1.19), Amazon Echo honeypot (.50), two Windows 7 hosts (.105, .108) |
| Design day | 22 February 2023, also the source of the 30-case explanation sample |
| Held-out day | 20 February 2023: 37,991 flows, of which 12,591 malicious, 25,278 benign and 122 unknown |
| Preparation | The source captures record almost every packet twice, so a merged, de-duplicated capture is used |

| Held-out result | Value |
|---|---|
| Alerts → groups → cases | 4,866 → 1,659 (65.91% fewer) → 1,006 (79.33% fewer) |
| Case bands | High 7, Medium 632, Low 367 |
| Malicious cases at Medium or above | 611 of 638 (95.8%) |
| Medium-or-above cases that are malicious | 611 of 639 (95.6%), against 63.4% of all cases |
| High cases that are malicious | 2 of 7. The other five are Dropbox rules with priority 1 |
| Cases with one alert | 587 of 1,006 (58.3%) |

These counts were reproduced on 30 December 2026 with the current code (A5-2.2) on a copy of the stored alerts. Evidence: `~/netseer-data/evidence/ctu-rerun-2026-12-30/`.

## 3. Text edits

There are 38 edits. Each "Find" string was checked against the extracted text of the revised W10: it occurs exactly once in the body, after the table of contents.

- **Replace text**: replace only the quoted words and keep the rest of the paragraph.
- **Replace paragraph**: "Find" shows how the paragraph starts. Replace all of it. A blank line in the new text means a new paragraph.
- **Insert after**: add a new paragraph after the paragraph that contains the "Find" text.
- **Delete paragraph**: remove it completely.

Word splits sentences across several runs, so match on the full paragraph text and keep the formatting of the first run. Compare with curly and straight apostrophes treated as equal.

### Abstrak and Abstract

**A1. Abstrak: replace text**

Find:
```text
Pengesahan amaran Suricata berkenaan dengan kebenaran asas UNSW-NB15, pengurangan jumlah amaran oleh ACP, kesetiaan dan kegunaan tafsiran berbantukan AI, dan pemahaman pengguna.
```
Replace with:
```text
perbandingan jalur keterukan kes dengan label aliran set data CTU-SME-11, pengurangan jumlah amaran oleh ACP, dan perbandingan penjelasan model bahasa yang sama dengan dan tanpa RAG. Pada hari ujian 20 Februari 2023, ACP mengurangkan 4,866 amaran kepada 1,006 kes (79.33%). Penilaian pakar dan ujian pengguna masih belum selesai.
```

**A2. Abstract: replace text**

Find:
```text
Suricata alert validation with respect to the UNSW-NB15 ground truth, reduction of alert volume by ACP, faithfulness and usefulness of AI-assisted interpretation, and user comprehension.
```
Replace with:
```text
comparison of case severity bands with the flow labels of the CTU-SME-11 dataset, reduction of alert volume by ACP, and comparison of explanations from the same language model with and without RAG. On the held-out day of 20 February 2023, ACP reduced 4,866 alerts to 1,006 cases (79.33%). Expert rating and user testing are pending.
```

### Chapter 1

**B1. §1.3 Problem Statement: replace text**

Find:
```text
(Manzoor et al., 2024). Lastly, AI language models can put together explanations but the lack of structured evidence might end up creating explanations that seem incorrect or hallucinate.
```
Replace with:
```text
(Manzoor et al., 2024). Lastly, AI language models can write explanations, but without structured evidence these explanations may be incorrect or hallucinated (Alhuzali, 2025).
```

**B2. §1.6 Scope: replace paragraph**

Find:
```text
The initial evaluation uses public packet-capture (PCAP) data
```
Replace with:
```text
The evaluation uses CTU-SME-11, a public labelled dataset recorded in a network that mimics a small-medium enterprise (Bendl et al., 2023). Packet captures from four of its devices on two days are replayed through Suricata. Dataset flow labels are matched with Suricata alerts using timestamp, addresses, ports and protocol. UNSW-NB15 and AIT captures are used only for supplementary checks.
```

**B3. §1.7 Significance: replace paragraph**

Find:
```text
By keeping all processing on-premises, the proposed approach the privacy
```
Replace with:
```text
By default, all processing stays on-premises, which keeps sensitive network data private compared with cloud-based alternatives. Cloud language models, threat-intelligence lookups and the online MAC-vendor lookup are off until an administrator turns them on.
```

**B4. §1.7 Significance: delete paragraph**

Find:
```text
+ add security implementation advantage, external ip
```

### Chapter 2

**C1. §2.1: replace text**

Find:
```text
Section 2.8 discusses datasets used in previous studies, with a focus on UNSW-NB15.
```
Replace with:
```text
Section 2.8 discusses datasets used in previous studies, with a focus on CTU-SME-11.
```

**C2. §2.3.2: replace text**

Find:
```text
This is particularly important with datasets such as UNSW-NB15, in which host identities and operating systems are not always available or reliable.
```
Replace with:
```text
This is particularly important when public captures are replayed, because host identities and operating systems are not always visible in the recorded traffic.
```

**C3. §2.3.3, after Table 2.7: replace text**

Find:
```text
The proposed system applies both techniques in ACP by first grouping repeated Suricata alerts and then correlating related groups to support clearer AI-assisted interpretation.
```
Replace with:
```text
The proposed system applies both in ACP. It collects alerts between the same two addresses into a case, groups repeated alerts inside that case, and links related cases on one host without merging them.
```

**C4. §2.3.4, OWASP and Munir paragraph: replace text**

Find:
```text
Munir's work predates the five-year window adopted for this review, so it is used here as methodological precedent alongside current standards.
```
Replace with:
```text
Munir's work predates the five-year window adopted for this review and is discussed here as background. An early NetSeer prototype adapted both methods. The current scoring model does not use them, because the factor values had to be chosen by the author.
```

**C5. §2.3.4, last paragraph before Table 2.8: replace text**

Find:
```text
The proposed system therefore combines these approaches: OWASP-style likelihood and impact factors are derived automatically from alert evidence and combined through the severity matrix, device and network risk are aggregated with a rank-damped probabilistic union adapted from the inclusion-exclusion method of Munir (2014), in which each incident's contribution is damped by its rank so that the network figure does not rise merely because the same alerts are split into more incidents, asset criticality is counted once inside the impact of each incident in line with NIST SP 800-30 and OWASP, and the network health value is reported as a reproducible, decomposable triage index rather than a calibrated probability of compromise (ISACA, 2017), and the factor breakdown is kept so that the interpretation layer can explain why an incident was classified as note, low, medium, high or critical risk.
```
Replace with:
```text
The proposed system therefore uses a simple model in which every value can be traced to a stored alert. A case takes the severity of its most severe alert, which follows a convention documented by Microsoft Defender (Microsoft, n.d.-a). Device risk is calculated separately by adapting Elastic entity risk scoring, in which each further score counts less (Elastic, n.d.-a). Both sources are vendor documentation, not peer-reviewed studies. Uetz et al. (2026) report in a preprint that the variety of alert types can indicate risk, which motivated counting each Suricata rule once per device. The resulting scores order cases and devices for review. They are not probabilities of compromise.
```

**C6. §2.3.4, after Table 2.8: replace text**

Find:
```text
The proposed system applies this idea through ACP so that alerts can be prioritised, with a traceable breakdown, before they are explained to users.
```
Replace with:
```text
The proposed system uses a narrower basis. Only alert severity and the variety of rules on a device affect its scores, while asset and threat context are shown as evidence. This keeps the breakdown traceable, but it means that the importance of a device does not raise its score.
```

**C7. §2.3.5: replace text**

Find:
```text
and prioritisation orders incidents by risk (NIST, 2012; OWASP Foundation, n.d.; Jalalvand et al., 2024).
```
Replace with:
```text
and prioritisation orders incidents so that analysts see the most important ones first (Jalalvand et al., 2024).
```

**C8. §2.3.5: replace text**

Find:
```text
Third, aggregation combines repeated alerts. Fourth, correlation connects related groups into possible incidents. Fifth, incident-level enrichment adds context at the incident level.
```
Replace with:
```text
Third, aggregation combines repeated alerts into groups. Fourth, correlation collects the alerts between the same two addresses into a case and links related cases on one host. NetSeer runs these two stages together and forms the case before the groups inside it. Fifth, case-level enrichment adds context to each case.
```

**C9. Table 2.9, Risk prioritisation row, References cell: replace text**

Find:
```text
NIST (2012); OWASP Foundation (n.d.); Munir (2014); Jalalvand et al. (2024)
```
Replace with:
```text
Gelman et al. (2023); Jalalvand et al. (2024)
```

**C10. Table 2.9, Risk prioritisation row, next column: replace text**

Find:
```text
Likelihood, impact and prioritisation criteria order alerts by importance.
```
Replace with:
```text
Prioritisation criteria order alerts by importance, because investigation time is limited.
```

**C11. §2.8.1: replace text**

Find:
```text
used for evalluating detection and correlation, including older scenario datasets and newer labelled datasets.
```
Replace with:
```text
used for evaluating detection and correlation, including older scenario datasets and newer labelled datasets. UNSW-NB15 is a widely used example, with labelled normal and attack traffic across several attack categories (Moustafa & Slay, 2015).
```

**C12. §2.8.2 heading: replace paragraph**

Find:
```text
2.8.2 UNSW-NB15
```
Replace with:
```text
2.8.2 CTU-SME-11
```

**C13. §2.8.2: replace paragraph**

Find:
```text
UNSW-NB15 is a network intrusion dataset which contains labelled
```
Replace with:
```text
CTU-SME-11 is a labelled network dataset published by the Stratosphere Laboratory of the Czech Technical University in Prague (Bendl et al., 2023). It was recorded over seven days, from 20 to 26 February 2023, in a real network of 11 devices that mimics a small-medium enterprise. The devices include Internet of Things, desktop and mobile systems. Some were infected with malware or exposed to attacks from the Internet, while others produced normal traffic. The dataset provides packet captures and network flows labelled as benign, malicious or background.

CTU-SME-11 is the main dataset of this study for three reasons. Its network is close in size and type to the small networks that the proposed system targets. Its packet captures can be replayed through Suricata, so the whole post-detection pipeline is tested on real traffic. Its flow labels allow case severity bands to be compared with an independent source. This study uses four of the 11 devices on two days. The capture of 22 February 2023 was used for design, and the capture of 20 February 2023 was held out for evaluation.

The dataset also has limits. On 20 February, the labels mark all malicious flows of these four devices as discovery traffic involving two honeypots, with no command-and-control or malware traffic. The labels follow rules with a default for each device, so a malicious label shows unexpected traffic at a honeypot and not a confirmed compromise.
```

**C14. §2.8.3: replace text**

Find:
```text
In the proposed system, Suricata alerts generated from UNSW-NB15 are validated against the dataset ground truth using attributes such as timestamp, source and destination addresses, ports, protocol, and attack category where available, and each alert is classified as a true positive, a false positive, or uncertain.
```
Replace with:
```text
In this study, Suricata alerts generated from CTU-SME-11 are matched with the labelled flows by protocol, source and destination addresses, ports and time. Each case takes the label held by most of its matched alerts, and this label is compared with the case severity band. This checks the ordering of cases. It does not measure the detection accuracy of Suricata, which is outside the scope of this study.
```

### Chapter 3

**D1. §3.4: replace text**

Find:
```text
The CTU-SME-11 capture of 20 February 2023 supplied the held-out inputs for the sourced ACP comparison.
```
Replace with:
```text
CTU-SME-11 is the main evaluation dataset (Bendl et al., 2023). Its capture of 20 February 2023 supplied the held-out inputs for the sourced ACP comparison.
```

**D2. §3.4: replace text**

Find:
```text
The UNSW-NB15 check is a supplementary match against its attack-only label file.
```
Replace with:
```text
The UNSW-NB15 check (Moustafa & Slay, 2015) is a supplementary match against its attack-only label file.
```

**D3. §3.4: replace text**

Find:
```text
The AIT Log Data Set RUSSEL webserver replay is a supplementary engineering baseline
```
Replace with:
```text
The AIT Log Data Set V2.1 (Landauer et al., 2026) RUSSEL webserver replay is a supplementary engineering baseline
```

### Chapter 4

**E1. §4.2, text about Figure 4.1: replace paragraph**

Find:
```text
Figure 4.1 records the early prototype architecture.
```
Replace with:
```text
Figure 4.1 shows the current pipeline. Table 4.1 and Sections 4.4–4.5 describe each stage.
```

**E2. Figure 4.1 caption: replace text**

Find:
```text
Alert-Context Processing and Interpretation Pipeline (Early Design)
```
Replace with:
```text
Alert-Context Processing and Interpretation Pipeline
```

**E3. §4.4.2: insert after**

Find:
```text
Preliminary enrichment adds direction and internal or external address roles
```
New paragraph:
```text
NetSeer adds one check of its own, for port scans. From flow records, an internal source that contacts at least 50 different ports, or at least five sensitive ports, on one host within one clock minute raises an alert with SID 9000001. The thresholds follow an Elastic detection rule (Elastic, n.d.-d). The alert has priority 3 and is therefore rated Low. A scan slower than these thresholds is not raised by this check.
```

**E4. §4.4.3: replace text**

Find:
```text
The configured checksum-error SIDs 2200073–2200079 remain in the alert store and are excluded from cases and device risk.
```
Replace with:
```text
The configured checksum-error SIDs 2200073–2200079 remain in the alert store and are excluded from cases and device risk, because checksum offloading can make valid outgoing packets look invalid at the capture point (Wireshark Foundation, n.d.).
```

**E5. §4.4.4: replace text**

Find:
```text
Table 4.3 describes the conditions that the current Contextor and Linker apply.
```
Replace with:
```text
Table 4.3 describes the conditions that the current Contextor and Linker apply. The five-hour case window adapts the default grouping period of Microsoft Sentinel (Microsoft, n.d.-b, n.d.-c). The shared-host finding adapts published alert correlation methods (Debar & Wespi, 2001; Valeur et al., 2004), and the multi-tactic flag adapts an Elastic detection rule (Elastic, n.d.-c). ATT&CK tactics do not decide which alerts belong to a case. The flag also depends on rule metadata, which 28,040 of the 109,263 rules in the knowledge base of 29 December 2026 (26%) carry.
```

**E6. §4.4.6: replace text**

Find:
```text
The implementation draws on Security Onion’s Suricata severity mapping, the severity bands documented by Elastic and the highest-member principle documented by Microsoft Defender.
```
Replace with:
```text
The implementation draws on Security Onion’s Suricata severity mapping (Security Onion Solutions, n.d.), the severity bands documented by Elastic (n.d.-b) and the highest-member principle documented by Microsoft Defender (Microsoft, n.d.-a). These are vendor sources, not peer-reviewed studies, and their combination is specific to NetSeer.
```

**E7. §4.4.6: replace text**

Find:
```text
The formulation adapts Elastic entity risk scoring by retaining one score per Suricata rule per device.
```
Replace with:
```text
The formulation adapts Elastic entity risk scoring (Elastic, n.d.-a, 2025) by retaining one score per Suricata rule per device, a change motivated by a preprint on the variety of alert types (Uetz et al., 2026).
```

**E8. §4.4.6, before Table 4.6: replace text**

Find:
```text
Table 4.6 gives the device risk levels.
```
Replace with:
```text
Table 4.6 gives the device risk levels. Their boundaries come from Elastic (n.d.-a) and their names from the Open Cybersecurity Schema Framework (n.d.).
```

**E9. §4.7 dashboard: replace text**

Find:
```text
Figures 4.2–4.11 are archived development screenshots. Their controls and layout reflect the captured build.
```
Replace with:
```text
Figures 4.2–4.11 were taken on 30 December 2026. Figures 4.3–4.9 show the CTU-SME-11 capture of 20 February 2023, scored with A5-2.2.
```

**E10. Figure 4.3 caption: replace text**

Find:
```text
Home Page in the Development Build
```
Replace with:
```text
Home Page with the CTU-SME-11 Capture
```

**E11. Figure 4.7 caption: replace text**

Find:
```text
Case Detail in the Development Build
```
Replace with:
```text
Case Detail Page
```

### Chapter 5

**F1. §5.1 introduction: replace text**

Find:
```text
The revision used read-only checks of the archives and performed no application tests or experiments.
```
Replace with:
```text
The report revision used read-only checks of the archives and one rerun of the case stages on a copy of the stored alerts, described after Table 5.1.
```

**F2. §5.1, after Table 5.1: insert after**

Find:
```text
The stored-input comparison controls the input while changing the ACP rules and scorer.
```
New paragraph:
```text
Chapter 4 describes model A5-2.2, while Table 5.1 reports A5-2.0. Versions A5-2.1 and A5-2.2 added findings and changed device risk. They did not change how cases are formed or scored. A rerun of the same stored alerts with A5-2.2 on 30 December 2026 gave the same 1,659 groups and 1,006 cases, and the same counts as Table 5.2. Of the 1,006 cases, 587 (58.3%) contain a single alert.
```

**F3. §5.3.1: replace text**

Find:
```text
Of the 639 cases at Medium or above, 611 (95.6%) were malicious by the majority rule.
```
Replace with:
```text
Of the 639 cases at Medium or above, 611 (95.6%) were malicious by the majority rule. For comparison, 638 of all 1,006 cases (63.4%) were malicious by the same rule.
```

### Chapter 6

**G1. §6.4 limitations: insert after**

Find:
```text
The primary ACP comparison covers one held-out CTU day with the same four devices as the design day.
```
New paragraph:
```text
The correlation windows and device risk levels were adapted from vendor documentation and published detection rules. They were not tested against independently labelled attack episodes. One case can contain unrelated alerts between the same two hosts, and a scan of many hosts produces one case per host. The multi-tactic flag depends on ATT&CK metadata, which only 26% of the rules in the knowledge base carry.
```

**Also in Section 2.4.1:** remove the yellow highlight from the paragraph that starts "Previous research shows that artificial intelligence can help with this task". Keep its text.

**Leave as they are**, because they already say "supplementary": the UNSW-NB15 and AIT passages in Sections 3.4, 5.3.2 and 6.4, and the UNSW row in Table 5.3.

## 4. References

**Add these 19 entries** in alphabetical order. Edits in Part 3 or existing text cite each of them. Brooke, Manning and Landauer (2022) were already cited in Chapter 3 but missing from the list.

Bendl, Š., Valeros, V., & Garcia, S. (2023). CTU-SME-11: A labeled dataset with real benign and malicious network traffic mimicking a small medium-size enterprise environment (Version 1.0.0) [Data set]. Zenodo. https://doi.org/10.5281/zenodo.7958259

Brooke, J. (1996). SUS: A “quick and dirty” usability scale. In P. W. Jordan, B. Thomas, I. L. McClelland, & B. A. Weerdmeester (Eds.), Usability evaluation in industry (pp. 189–194). Taylor & Francis.

Debar, H., & Wespi, A. (2001). Aggregation and correlation of intrusion-detection alerts. In Recent Advances in Intrusion Detection (RAID 2001), Lecture Notes in Computer Science (Vol. 2212, pp. 85–103). Springer. https://doi.org/10.1007/3-540-45474-8_6

Elastic. (n.d.-a). Entity risk scoring. Elastic Docs. Retrieved December 28, 2026, from https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring

Elastic. (n.d.-b). Common rule settings. Elastic Docs. Retrieved December 28, 2026, from https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings

Elastic. (n.d.-c). multiple_alerts_risky_host_esql.toml [Detection rule]. GitHub. Retrieved December 28, 2026, from https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_risky_host_esql.toml

Elastic. (n.d.-d). discovery_potential_port_scan_detected.toml [Detection rule]. GitHub. Retrieved December 28, 2026, from https://github.com/elastic/detection-rules/blob/main/rules/network/discovery_potential_port_scan_detected.toml

Elastic. (2025). Kibana (Version 9.0.0) [Source code: entity risk score constants]. GitHub. https://github.com/elastic/kibana/blob/v9.0.0/x-pack/solutions/security/plugins/security_solution/server/lib/entity_analytics/risk_score/constants.ts

Landauer, M., Skopik, F., Frank, M., Hotwagner, W., Wurzenberger, M., & Rauber, A. (2026). AIT Log Data Set V2.1 [Data set]. Zenodo. https://doi.org/10.5281/zenodo.19483937

Landauer, M., Skopik, F., Wurzenberger, M., & Rauber, A. (2022). Dealing with security alert flooding: Using machine learning for domain-independent alert aggregation. ACM Transactions on Privacy and Security, 25(3), Article 18. https://doi.org/10.1145/3510581

Manning, C. D., Raghavan, P., & Schütze, H. (2008). Introduction to information retrieval. Cambridge University Press. https://doi.org/10.1017/CBO9780511809071

Microsoft. (n.d.-a). Manage incidents in the Microsoft Defender portal (legacy). Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/defender-xdr/manage-incidents

Microsoft. (n.d.-b). Create scheduled analytics rules in Microsoft Sentinel. Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules

Microsoft. (n.d.-c). Scheduled analytics rules in Microsoft Sentinel. Microsoft Learn. Retrieved December 28, 2026, from https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview

Open Cybersecurity Schema Framework. (n.d.). Device object (Version 1.2.0). Retrieved December 28, 2026, from https://schema.ocsf.io/1.2.0/objects/device

Security Onion Solutions. (n.d.). common.nids (Version 2.4) [Ingest pipeline]. GitHub. Retrieved December 28, 2026, from https://github.com/Security-Onion-Solutions/securityonion/blob/2.4/main/salt/elasticsearch/files/ingest/common.nids

Uetz, R., Bönninghausen, P., Hackländer-Jansen, L., & Henze, M. (2026). Can risk-based alerting mitigate cybersecurity alert fatigue? arXiv. https://doi.org/10.48550/arXiv.2609.02465

Valeur, F., Vigna, G., Kruegel, C., & Kemmerer, R. A. (2004). A comprehensive approach to intrusion detection alert correlation. IEEE Transactions on Dependable and Secure Computing, 1(3), 146–169. https://doi.org/10.1109/TDSC.2004.21

Wireshark Foundation. (n.d.). Checksums. In Wireshark user's guide (Section 7.10). https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html

**Remove ISACA (2017).** Edit C5 removes its only citation.

**Five entries are never cited in the text:** Chidukwani et al. (2022), Nelson et al. (2025), Pan (2024), Pressman and Maxim (2020), Tetteh (2024). Remove them unless the owner wants to cite them (question 4). Do not add a citation without opening the source.

Then sort the whole list. Digital Policy Office, Moustafa, Munir and Pan are out of order now.

## 5. Figures

### Screenshots: replace the pictures
The current pictures show the old likelihood and impact scores (for example "4.94") on demo data. New ones are in `docs/screenshots/ctu-sme-11/`. Keep the present width and set alt text.

| Figure | Picture in the Word file | New file |
|---|---|---|
| 4.2 Login | `image10.png` | `fig-4.02-login.png` |
| 4.3 Home | `image11.png` | `fig-4.03-home.png` |
| 4.4 Network and upload | `image12.png` | `fig-4.04-network-upload.png` |
| 4.5 Alerts | `image13.png` | `fig-4.05-alerts.png` |
| 4.6 Cases | `image14.png` | `fig-4.06-cases.png` |
| 4.7 Case detail | `image15.png` | `fig-4.07-case-detail.png` |
| 4.8 Devices and attribution | `image16.png` | `fig-4.08-devices-attribution.png` |
| 4.9 AI explanation | `image17.png` | `fig-4.09-ai-explanation.png` |
| 4.10 User management | `image18.png` | `fig-4.10-accounts.png` |
| 4.11 First-launch setup | `image19.png` | `fig-4.11-setup.png` |

The 125 seconds visible in Figure 4.9 is one run on a busy machine. Do not quote it as a result. New pictures may have other proportions, so set the height from the width.

### Diagrams: redraw
| Figure | Picture | What is wrong | Correct content |
|---|---|---|---|
| 3.2 System architecture | `image2.png` | Shows tshark and p0f, which the system does not use | Use `mergecap`, `capinfos` and `tcpdump`. Add live mirror-port capture beside the PCAP file, the verifier after the language model, and "cases" for processed alerts. Mark cloud AI and threat intelligence as optional |
| 3.4 Block diagram | `image4.png` | Shows Flask, and a PCAP file as the only input | FastAPI, Jinja2 and Chart.js. Add live capture, and a verifier after RAG and LLM. Correct the spelling of "Prioritization" |
| 3.5 Use case | `image5.png` | Lets a normal user upload captures; says "incidents" and "create/delete admin" | Uploading, live capture, settings, audit log and managing the one user account belong to the administrator. Both roles view alerts, cases and devices, request AI explanations, save case reviews and export CSV |
| 3.6 Misuse case | `image6.png` | Same role errors, and "Encrypt data (https & database)" | Same roles as Figure 3.5. Only stored API keys are encrypted, and TLS is configurable, so write "Encrypt API keys; TLS through a reverse proxy" |
| 4.1 Pipeline | `image9.png` | Shows the 300-second gap, rules R1 to R4, the OWASP matrix and the union | Draw the diagram below |

Figure 4.1:

```mermaid
flowchart LR
  A[PCAP upload or live mirror port] --> B[Suricata alerts]
  B --> C[1. Normalise]
  C --> D[2. Enrich]
  D --> E["3-5. Cases: same source and destination, 5 hours<br/>Alert groups inside each case<br/>Case-level enrichment"]
  E --> F[Findings and multi-tactic flag]
  F --> G["6. Case band and score<br/>Device risk"]
  G --> H[7. Evidence package]
  H --> I[Retrieval and language model]
  I --> J[Verifier]
  J --> K[Web dashboard]
```

If you cannot produce a clean diagram, leave the old picture, keep the old caption and text for Figure 4.1 (skip edits E1 and E2), and say so in your report.

Figure 3.7 is not mentioned in the text. Add "Figure 3.7 shows the machine." to the hardware paragraph in Section 3.5.1.

## 6. How to edit the Word file

1. Copy the revised W10 to `docs/FYP2_Report_W11.docx` and edit only the copy.
2. Use a Word skill if you have one. Otherwise use `python-docx` in a temporary environment outside the repository. It is not installed in the project's `.venv`, and it should not be added there.
3. Apply Part 3 with a script. Stop if a "Find" string matches zero or several paragraphs. Skip the table of contents when matching.
4. The table of contents, list of figures and list of tables must be updated in Word: Ctrl+A, then F9. If you cannot open Word, ask the owner to do this.
5. If you can convert to PDF, look at every changed page. If not, say that the layout was not checked.

## 7. Checks before you report

- [ ] All 38 edits applied, each exactly once.
- [ ] `UNSW` appears only in Sections 1.6, 2.8.1, 3.4, 5.3.2 (with Table 5.3) and 6.4, and in the Moustafa reference.
- [ ] No match in the text for: `rank-damped probabilistic union`, `ISACA`, `Early Design`, `Development Build`, `+ add security`.
- [ ] `R1–R4` appears once in Section 4.4.4, as history. If you skipped E1, it also appears before Figure 4.1.
- [ ] Every citation has a reference, and every reference is cited.
- [ ] Figures 4.3 to 4.9 show "CTU-SME-11, 20 February 2023" in the header.
- [ ] The numbers in the Abstrak and the Abstract match Table 5.1.
- [ ] Both W10 files are unchanged (compare checksums from before and after).
- [ ] The Malay text in edit A1 has been read by the owner.

## 8. Questions for the owner

Use the default and list the question in your report.

1. **Aim (Section 1.4).** It says "in Oriental Tech's network environment". The recorded decision of 26 December 2026 is that the report targets small networks in general, with Oriental Tech as the industrial partner. *Default: leave it, because the aim may be the approved wording. Suggested: "in small network environments".*
2. **Section 3.3.1.** It says requirements came from "discussions with Oriental Tech" and that its administrators represent the primary user. *Default: leave it. The owner must confirm that this happened.*
3. **Supplementary UNSW-NB15 and AIT results.** *Default: keep them, labelled supplementary. Removing them also removes the capture with the clearest device-risk improvement.*
4. **The five uncited references.** *Default: remove.*
5. **The deleted note in Section 1.7** ("add security implementation advantage, external ip"). *Default: no new point.*
6. **Nginx 1.24 in the software table.** Nginx is not installed on the development machine. *Default: leave it, because the text calls TLS configurable. The owner should confirm or mark it as optional.*
