# NetSeer report rewrite 2: correlation and risk scoring

Date: 2026-12-30. This is replacement text for `docs/FYP2_Report_W10_revised.docx`, checked against the current code (scoring model A5-2.2).

**How it fits with the other files**
- `NETSEER_REPORT_REWRITE.md` is still the full brief for the whole report. This file only covers correlation and risk scoring, with text that is ready to paste.
- `report/src/04_ch4.txt` has the same Chapter 4 text as Part 2. `report/WRITEUP.md` §3 and §4 have been updated as well.
- The Word files were not edited.

## What is wrong in the W10 report

`FYP2_Report_W10.docx` still describes the old system. Work from the **revised** file, which already corrects most of Chapter 4. These problems remain in it:

| Where | Problem | Fix |
|---|---|---|
| §2.3.4, last paragraph | Says NetSeer combines OWASP factors with a Munir roll-up, asset criticality and a network health value. This contradicts Chapter 4 | Part 1 |
| §2.3.3 and §2.3.4, text after Tables 2.7 and 2.8 | Describe the old order (groups first, then links) and likelihood × impact | Part 1 |
| §4.4.4 and §4.4.6 | Microsoft, Elastic and Security Onion are named without a citation, or not named at all | Part 2 |
| §4.4.2 | NetSeer's own port-scan check is not described | Part 2 |
| §4.4.4 | Does not say that ATT&CK tactics no longer form cases, or how few rules carry ATT&CK data | Part 2 |
| References | All 14 sources behind the current rules are missing | Part 4 |
| Figure 4.1 | Shows the old design. The text under it says so, but a current figure would be clearer | Part 3 |
| Chapter 5 | Does not say how model A5-2.0 in the results relates to A5-2.2 in Chapter 4 | Part 3 |

---

# Part 1. Chapter 2 replacements

## §2.3.3, paragraph after Table 2.7

> Table 2.7 shows that previous studies use aggregation to reduce repeated alert volume and correlation to identify relationships between different alerts. The proposed system applies both in ACP. It collects alerts between the same two addresses into a case, groups repeated alerts inside that case, and links related cases on one host without merging them.

## §2.3.4, last sentence of the OWASP and Munir paragraph

Replace the sentence that starts "Munir's work predates the five-year window" with:

> Munir's work predates the five-year window adopted for this review and is discussed here as background. An early NetSeer prototype adapted both methods. The current scoring model does not use them, because the factor values had to be chosen by the author.

## §2.3.4, last paragraph before Table 2.8

Keep the sentences on Jalalvand et al. (2024) and Gelman et al. (2023). Replace everything from "The proposed system therefore combines these approaches" with:

> The proposed system therefore uses a simple model in which every value can be traced to a stored alert. A case takes the severity of its most severe alert, which follows a convention documented by Microsoft Defender (Microsoft, n.d.-a). Device risk is calculated separately by adapting Elastic entity risk scoring, in which each further score counts less (Elastic, n.d.-a). Both sources are vendor documentation, not peer-reviewed studies. Uetz et al. (2026) report in a preprint that the variety of alert types can indicate risk, which motivated counting each Suricata rule once per device. The resulting scores order cases and devices for review. They are not probabilities of compromise.

## §2.3.4, paragraph after Table 2.8

> Table 2.8 shows that previous research supports risk-based prioritisation using likelihood, impact, asset context and threat context. The proposed system uses a narrower basis. Only alert severity and the variety of rules on a device affect its scores, while asset and threat context are shown as evidence. This keeps the breakdown traceable, but it means that the importance of a device does not raise its score.

---

# Part 2. Chapter 4 replacement, §4.4.2 to §4.4.6

Replace the whole of these five sections, including Tables 4.3 to 4.7. The table numbers stay the same.

## §4.4.2 Preliminary Enrichment

Preliminary enrichment adds context at the alert level. Network context is the traffic direction and whether each address belongs to the local network, based on the LAN ranges of the analysis. Device context covers internal addresses and includes, where observed, the MAC address and vendor, the host name and the observed services. The vendor is looked up in local lists first. An optional online lookup sends only the vendor prefix of the MAC address and is off by default. Threat-intelligence enrichment from AbuseIPDB and VirusTotal is optional, applies only to external addresses and requires the user's own API keys. Context that cannot be determined from the capture is recorded as unknown.

The administrator can assign a type to each discovered device. Device type, direction, destination port, signature severity and threat-intelligence results are shown as evidence. None of them changes a score, so the scoring clause of FR10 remains unmet.

NetSeer adds one check of its own, for port scans. From flow records, an internal source that contacts at least 50 different ports, or at least five sensitive ports, on one host within one clock minute raises an alert with SID 9000001. The thresholds follow an Elastic detection rule (Elastic, n.d.-d). The alert has priority 3 and is therefore rated Low. A scan slower than these thresholds is not raised by this check.

Suricata's seven invalid-checksum alerts (SIDs 2200073 to 2200079) are stored and remain visible, but they are left out of cases and scores. Checksum offloading can make valid outgoing packets look invalid at the capture point (Wireshark Foundation, n.d.). Leaving these alerts out is a design choice of NetSeer, and a real checksum problem will not raise a case.

## §4.4.3 Aggregation

NetSeer assigns each alert to a case, as described in Section 4.4.4, and then groups the alerts inside that case. Alerts with the same source address, destination address, SID, protocol and destination port form one alert group. There is no separate time gap between groups. Each group stores its first and last time, alert count, highest priority, a representative alert and the identifiers of all member alerts. Consistent with Section 2.3.3, aggregation is reported as a reduction in alert volume and not as false-positive removal.

## §4.4.4 Correlation

Correlation uses the three deterministic rules in Table 4.3. A case is a set of related alerts for review and does not confirm an attack.

**Table 4.3: Case, Finding and Tactic Rules**

| Rule | Condition | Effect | Adapted from |
|---|---|---|---|
| Case | Same source and destination address, within five hours of the first alert in the case. The signature does not matter. | Forms one case. The reverse direction is a separate case, and a later alert starts a new case. | Microsoft (n.d.-b, n.d.-c) |
| Shared-host finding | Priority 1 or 2 alerts that share an internal host in the same role and the same Suricata category, within five hours of the first such alert, with at least two different peers. | Links existing cases. It does not merge cases or change their band or score. | Debar and Wespi (2001); Valeur et al. (2004) |
| Multi-tactic host flag | One internal host with priority 1 or 2 alerts from at least two rules covering at least three ATT&CK tactics within eight hours, in any order. | Marks the cases of that host and adds one score of 73 to its device risk. It does not merge cases or change their band or score. | Elastic (n.d.-c) |

ATT&CK tactics therefore do not decide which alerts belong to a case. When a host is flagged, its case pages list the mapped tactics in the order in which they were first observed. The order is descriptive and does not prove a multi-stage attack. The flag also depends on rule metadata: 28,040 of the 109,263 rules in the knowledge base of 29 December 2026 (26%) carry ATT&CK information. A capture whose alerts come from other rules cannot raise the flag.

The time windows were taken from the cited sources and were not tested against independently labelled attack episodes. An earlier prototype linked alert groups with four rules (R1 to R4) inside a 30-minute window. It was replaced on 26 December 2026 so that each threshold could be traced to a published source.

## §4.4.5 Case-Level Enrichment

Each case keeps its hosts, directions, signatures, classifications, alert groups and any available ATT&CK tactics and techniques. Its title names the most frequent signature and the two addresses. One exception applies to single-group SSDP discovery cases, which are titled as observations because the signature shows a discovery pattern and does not prove abuse. All of this is evidence for the reader and does not change the score.

## §4.4.6 Risk Prioritisation

The current scoring model, A5-2.2, rates cases and devices separately. Most of its sources are vendor documentation and published rule code, not peer-reviewed studies, and their combination is specific to NetSeer.

A case takes the severity of its most severe alert, a convention documented by Microsoft Defender (Microsoft, n.d.-a). Table 4.4 lists the values. The mapping from Suricata priority to severity follows Security Onion (Security Onion Solutions, n.d.), and each score is the top of the matching Elastic severity range (Elastic, n.d.-b).

**Table 4.4: Case Band and Score**

| Best Suricata priority in the case | Case band | Score |
|---|---|---|
| 1 | High | 73 |
| 2 | Medium | 47 |
| 3 | Low | 21 |
| 4 or missing for all alerts | Note | Unscored |

The alert that decides the band is the one with the highest priority. Ties are broken by the earliest time and then the smallest alert ID. The case stores this alert, its severity and score, the rules that applied and the model version, so the question "why is this case High?" can be answered from stored evidence. The number of alerts does not raise the band. No case can be Critical, because the highest Suricata priority maps to High.

Device risk adapts Elastic entity risk scoring (Elastic, n.d.-a). Table 4.5 lists its inputs. The scores of a device are sorted from highest to lowest as s₁, s₂ and so on, and each further score counts less:

```
Device risk = Σₖ (sₖ / k^1.5) ÷ Σₖ₌₁..₁₀₀₀₀ (1 / k^1.5)
```

The divisor is 2.5924, the constant used in Kibana 9.0.0 (Elastic, 2025). It is the same for every device, however few scores the device has.

**Table 4.5: Inputs to Device Risk**

| Input | Treatment |
|---|---|
| Rule score | Each Suricata rule counts once per device, with the highest score it produced while the device was the source or the destination. Checksum and unscored alerts are left out. |
| Look-back | The last 30 days, ending at the last alert (offline) or at the current time (live). |
| Multi-tactic flag | Adds one score of 73 when present. |
| Limit | At most 10,000 scores. |

Counting each rule once is NetSeer's own change, because Elastic counts every alert. It prevents one repeating rule from raising the score of a device by volume alone. The idea was motivated by a preprint on the variety of alert types (Uetz et al., 2026). Table 4.6 gives the levels. The boundaries come from Elastic (n.d.-a) and the names from the Open Cybersecurity Schema Framework (n.d.). The boundaries were designed for a model that counts every alert and were not recalibrated.

**Table 4.6: Device Risk Levels**

| Level | Device risk score |
|---|---|
| Info | Below 20 |
| Low | 20 to below 40 |
| Medium | 40 to below 70 |
| High | 70 to 90 |
| Critical | Above 90 |

No input exceeds 73, so a device cannot reach Critical. The level Info means that there is little alert evidence. It does not mean that the device is safe. The score ranks observed rule evidence and is not a probability of compromise.

Table 4.7 shows both calculations on invented inputs. Case A has more alerts but a lower band, because volume does not decide the band.

**Table 4.7: Illustrative Case and Device Scoring Example**

| Item | Case A | Case B |
|---|---|---|
| Alerts | 60 alerts from one priority 2 rule | One alert from a priority 1 rule and 11 alerts from one priority 3 rule |
| Case band and score | Medium, 47 | High, 73 |
| Scores counted for the device | 47 | 73 and 21 |
| Device risk, if each case is on a different device | 18.13 (Info) | 31.02 (Low) |
| Device risk, if both cases are on the same device | 36.13 (Low), from 73, 47 and 21 | Same device as Case A |

A device can therefore be Low while one of its cases is High, and the dashboard shows both values. The implementation is also tested against the example published by Elastic. Scores of 70, 45, 21, 21 and 21 give 36.44 in NetSeer. Elastic prints 36.16, which matches division by the infinite sum.

NetSeer no longer calculates a network health score, so that part of FR12 remains unmet. The case and finding windows, the tactic window, the look-back and the score values are fixed in the code. The parts of FR16 and NFR7 that ask for configurable time windows and scoring weights therefore remain unmet.

---

# Part 3. Smaller corrections

**Figure 4.1.** Redraw it with these boxes, and remove the note about the superseded design:

> Suricata alerts → Normalise → Enrich → Cases (same source and destination, 5 hours) → Alert groups inside each case → Findings and multi-tactic flag → Case band and device risk → Evidence package → Retrieval and language model → Verifier → Dashboard

**§5.1, after Table 5.1.** Add:

> Chapter 4 describes model A5-2.2. Versions A5-2.1 and A5-2.2 added findings and changed device risk. They did not change how cases are formed or scored, so the case results for A5-2.0 also describe the case rules in Chapter 4.

**§6.4, limitations.** Add:

> The correlation windows and device risk levels were adapted from vendor documentation and published detection rules. They were not tested against independently labelled attack episodes. One case can contain unrelated alerts between the same two hosts, and a scan of many hosts produces one case per host. The multi-tactic flag depends on ATT&CK metadata, which only 26% of the rules in the knowledge base carry.

**Words to use**

| Avoid | Use |
|---|---|
| Correlates ATT&CK tactics into one case | Flags a host whose alerts cover at least three ATT&CK tactics |
| Attack chain, kill chain | Mapped ATT&CK tactics, in the order first observed |
| Attacker and victim | Source and destination |
| Confirmed incident | Possible case |
| Probability of compromise | Risk score for ordering reviews |

---

# Part 4. References to add

None of these are in the reference list of the revised W10 report. After Part 1 is applied, ISACA (2017) is no longer cited, so remove it unless you cite it somewhere else.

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

Security Onion Solutions. (n.d.). common.nids (Version 2.4) [Ingest pipeline]. GitHub. Retrieved December 28, 2026, from https://github.com/Security-Onion-Solutions/securityonion/blob/2.4/main/salt/elasticsearch/files/ingest/common.nids

Uetz, R., Bönninghausen, P., Hackländer-Jansen, L., & Henze, M. (2026). Can risk-based alerting mitigate cybersecurity alert fatigue? arXiv. https://doi.org/10.48550/arXiv.2609.02465

Valeur, F., Vigna, G., Kruegel, C., & Kemmerer, R. A. (2004). A comprehensive approach to intrusion detection alert correlation. IEEE Transactions on Dependable and Secure Computing, 1(3), 146–169. https://doi.org/10.1109/TDSC.2004.21

Wireshark Foundation. (n.d.). Checksums. In Wireshark user's guide (Section 7.10). https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html

---

# Part 5. Check before you submit

- [ ] Paste into the revised W10 file, not the older one.
- [ ] Set the formula in §4.4.6 with Word's equation editor.
- [ ] Update the table of contents, list of tables and list of figures in Word.
- [ ] Open each web reference once. The pages were last checked on 2026-12-29, and Microsoft marks the Defender page as legacy, so save a copy of it.
- [ ] Search the finished report for `R1`, `R4`, `300 seconds`, `30-minute`, `likelihood`, `network health` and `union`. In Chapter 4, only the sentence about the earlier prototype should mention the old rules.

**Not checked here:** the other results in Chapter 5, the Abstract and Chapters 1 and 3. One thing noticed: the Abstract still names UNSW-NB15 as the main evaluation data, while Objective III and Chapter 5 use CTU-SME-11.
