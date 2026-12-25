> **Status (2026-12-25): mostly built.** §1 is the supervisor-approved scope. The state of each §2 item and the open work are in `docs/CURRENT-PLAN.md` §9. Kept as the original text.

# NetSeer master list

This consolidates the approved scope, remaining fixes, evaluation plan, report deliverables, and references from the conversation.

## 1. Supervisor-approved scope

NetSeer is a **post-Suricata alert interpretation system for non-expert small-office administrators**. These capabilities are required:

1. **Suricata** produces EVE records from offline PCAP replay and live capture.
2. **ACP normalisation** converts alert records into consistent fields and preserves links to source evidence.
3. **ACP aggregation** groups repeated alerts while retaining the member alerts.
4. **ACP correlation** links related groups into candidate cases and records the reason for each link.
5. **SQLite** stores analyses, alerts, cases, scores, and evidence references. SQLite FTS5 supports BM25 retrieval.
6. **Dashboard visualisation** shows traffic, alerts, case severity, and drill-down to evidence.
7. **Case severity scoring** assigns a score and band and displays the contributing factors.
8. **BM25 RAG and Prompt Maker** retrieve case-relevant knowledge and construct the prompt from the case, retrieved records, and selected intent.
9. **Retrieved-evidence confidence scoring** assesses whether the returned context is sufficient for the intent before generation.
10. **Separate local and cloud LLM modes** consume the completed prompt and summarise the case. Cloud use requires opt-in.
11. **Summary verification** checks evidence references and factual support separately from retrieval confidence.

**Supporting features.** Local asset enrichment supplies context when available. External threat-intelligence lookups have a separate opt-in evaluation. Network health roll-ups were outside the confirmed required list. Enterprise SIEM replacement, cross-sensor expansion, and claims of improved Suricata detection accuracy are outside the current study.

## 2. What to fix in NetSeer

| Priority | Work | Evidence of completion |
|---|---|---|
| **1** | Complete the **BM25-to-Prompt Maker handoff**. Return a bundle with source IDs, versions, match method, rank, raw BM25 values where available, confidence, and reasons. Carry those source IDs and any evidence gaps into the prompt. | Show the evidence bundle and completed prompt with **both LLMs disabled**. Demonstrate sufficient, partial, and missing context. |
| **2** | Implement and test the **0–3 retrieval confidence rubric**. Define required evidence and acceptable sources for each intent. | Evaluate against independently labelled held-out bundles. Report insufficient bundles scored high and sufficient bundles scored low. |
| **3** | Freeze and run the **AIT offline benchmark**. Record selected PCAPs, timestamps, sensor vantage point, build, configuration, ruleset, and EVE output. | Trace a sample case from the dashboard back through its groups to the original EVE records. |
| **4** | Fix or document **replay and restart consistency**. The reviewed build commits alert batches before saving the live cursor, then saves the cursor before refreshing cases. | Compare clean and interrupted ingestion. Count duplicates, missing events, and stale cases. |
| **5** | Test **aggregation and correlation quality**. The current gap windows and transitive linking can merge unrelated groups or stretch a case beyond an individual rule window. | Report reduction alongside false merges, false splits, and case membership. Include shared-host and time-boundary fixtures. |
| **6** | Reconcile **severity and device attribution**. The original report mentions device type as a factor, while the reviewed impact function uses service and classification inputs. | Confirm the final build, reproduce the band from its stored factors, and align the report with the implementation. |
| **7** | Add provenance and freshness to **threat intelligence**. Record provider-native results and distinguish stale, unavailable, and no-match outcomes. | Compare opt-in off and on with the same initial cases. Record coverage, disagreement, latency, and effects on priority. |
| **8** | Tighten **summary verification**. Check each factual claim against the specific record it cites. Include model, prompt, and verifier versions in the summary cache key if you retain generated results across versions. | Compare deterministic, local LLM, and cloud LLM summaries on the same evidence. Record unsupported claims, omissions, and verification flags. |
| **9** | Test **dashboard and live operation**. Confirm the user can locate a case, see its priority and affected asset, and open supporting evidence. | Repeat the controlled live check with timestamps and counts if you want to report delay or throughput. |

The static project review used public commit [`d8b0b5e`](https://github.com/notassa/netseer/commit/d8b0b5e598d19b110959b87a7a0cd09cb5254f5d). The review also identified two implementation improvements to consider after the core tests are in place: indexed event-to-group membership instead of JSON member arrays, and moving case rebuilds out of dashboard GET requests.

## 3. Evaluation checklist

### Offline and live inputs

- **Primary offline benchmark:** Replay selected PCAPs from **AIT Log Data Set V2.1 `russellmitchell`** through the project’s Suricata and NetSeer build. Define timestamp, endpoint, protocol, and port matching rules before evaluation. Keep supported, ambiguous, and unmatched associations separate. Source-log line numbers do not transfer to freshly generated EVE. [AIT V2.1 dataset](https://doi.org/10.5281/zenodo.19483937)
- **Preliminary work already completed:** UNSW-NB15. Keep its evidence and results separate from AIT. [UNSW-NB15 dataset paper](https://doi.org/10.1109/MilCIS.2015.7348942)
- **Live work already completed:** You observed controlled network traffic appear on the working dashboard. Session duration was not standardised. This supports basic dashboard visibility. No latency, throughput, or detection-accuracy measurement was supplied.
- **ACP evaluation:** Record raw alert, group, and case counts. For non-empty inputs, group reduction is `100 × (1 − groups / alerts)`. Also report false merges and splits. Report pairwise precision and recall where the fixture labels cover the relevant pairs.

### Retrieval and evidence confidence, before the LLM

1. Freeze the SQLite knowledge snapshot, case evidence, query rules, and result limit `k`.
2. For each **case and Prompt Maker intent**, label the relevant source IDs and the evidence needed to answer the intent. Keep development cases separate from held-out cases.
3. Compare **exact lookup only**, **BM25 only**, and **exact lookup plus BM25**. Use the same inputs and maximum `k`. Deduplicate by source ID.
4. Report **precision@k and recall@k** for cases with known relevant records. On cases without relevant records, report no-hit and irrelevant-hit counts separately.
5. Independently label the returned bundle **sufficient or insufficient**. Include complete evidence, partial evidence, no match, and plausible but wrong-version or mismatched records.
6. Evaluate the proposed rubric:

   | Score | Retrieved evidence |
   |---|---|
   | **0** | No applicable context |
   | **1** | Related but weak or unverifiable context |
   | **2** | Admissible evidence covers part of the intent |
   | **3** | Admissible evidence covers the required facts with no known conflict |

7. Count both important errors: **insufficient bundles scored 3** and **sufficient bundles scored below 3**. Inspect whether the constructed prompt contains the right case facts, source IDs, and explicit evidence gaps.
8. Save the completed prompt **without invoking either LLM**. The rubric is a proposed NetSeer design. Raw FTS5 BM25 rank and the 0–3 score serve different purposes.

### Separate LLM comparison

- Compare a **deterministic case summary**, a **local LLM summary**, and an **opt-in cloud LLM summary**.
- Give both LLMs the same approved, sanitised evidence, retrieved context, prompt template, and output schema.
- Record model identifiers, latency, failures, cost where available, unsupported claims, critical omissions, and verification flags.
- Report target-user comprehension or usability outcomes only when there are participant and task records.

## 4. Report deliverables

- [chapter2and3.pdf](<C:/#LOCAL/#UNIKL/SEM6/FYP2/codex/output/pdf/chapter2and3.pdf>) — Revised literature review and methodology. Sections **2.4.3** and **3.4.3** cover the latest RAG research and the LLM-disabled evaluation. Table **2.5** retains the original four-column format. Chapter 3 also records the required deliverables and confirmed evaluation paths.
- [reportfixes.pdf](<C:/#LOCAL/#UNIKL/SEM6/FYP2/codex/output/pdf/reportfixes.pdf>) — Change log, implementation priorities, proposed changes for other chapters, disposition of the original 45 papers, and the targeted RAG reference addendum.
- The **source report and chapters outside 2 and 3 were left untouched**. The notes propose aligning Chapter 1 with the approved scope, checking Chapter 4 against the final build, putting actual results in Chapter 5, tying Chapter 6 conclusions to those results, and refreshing the bibliography and front matter.

## 5. Five targeted papers for completing RAG

1. **Joren et al. (2025), Sufficient Context** — Main reference for deciding whether retrieved context can answer an intent. [ICLR paper](https://proceedings.iclr.cc/paper_files/paper/2025/hash/33dffa2e3d2ab74a783d1a8c292f66d9-Abstract-Conference.html)
2. **Chen et al. (2026), Relevance Is Not Sufficient Evidence** — Pre-generation evidence-gap tests, including plausible but insufficient context. **Preprint.** [Paper](https://arxiv.org/abs/2609.37469)
3. **Yousuf et al. (2026), Utilizing Metadata for Better RAG** — Supports testing whether identifier and source metadata help distinguish similar records. Its dense-retrieval results supply a rationale for testing the effect in NetSeer’s lexical implementation. [ECIR paper](https://people.cs.vt.edu/naren/papers/ecir-metadata-2026.pdf)
4. **Lee and Choi (2026), TechDocRAG** — Distinguishes finding the correct identifier from retrieving the full supporting evidence bundle. [Paper](https://doi.org/10.3390/ai7050161)
5. **Sorodoc et al. (2025), GaRAGe** — Passage-level human annotations for constructing your retrieval evaluation set. [ACL Findings paper](https://aclanthology.org/2025.findings-acl.875/)

**Industry and benchmark references for RAG**

- [SQLite FTS5 BM25](https://sqlite.org/fts5.html#the_bm25_function) — Ranking behaviour of the actual retrieval tool.
- [NIST TREC 2025 RAG Track](https://pages.nist.gov/trec-browser/trec34/rag/overview/) — Relevance judgments and retrieval evaluation.
- [Microsoft Foundry RAG evaluators](https://learn.microsoft.com/en-us/azure/foundry/concepts/evaluation-evaluators/rag-evaluators?view=foundry) — Industry example of separating document retrieval quality from response groundedness.

## 6. Earlier standards, guidance, and implementation references

| Area | References |
|---|---|
| **Suricata and normalisation** | [OISF Suricata 8.0.9 EVE format](https://docs.suricata.io/en/suricata-8.0.9/output/eve/eve-json-format.html), [EVE schema and field index](https://docs.suricata.io/en/suricata-8.0.9/appendix/index.html), [OCSF 1.10.0](https://github.com/ocsf/ocsf-schema/releases/tag/1.10), [Tenzir’s Suricata mapping](https://tenzir.com/product/library/). Use the EVE contract for the version deployed. OCSF and Tenzir are mapping references. |
| **Flow linkage and correlation** | [Community ID](https://github.com/corelight/community-id-spec), [Sigma Correlation Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html), [Apache Flink event-time semantics](https://nightlies.apache.org/flink/flink-docs-stable/docs/concepts/time/). Reference grouping keys, distinct counts, bounded windows, and late-event behaviour. |
| **Threat intelligence and severity** | [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html), [TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html), [MITRE ATT&CK](https://attack.mitre.org/resources/versions/), [CISA KEV](https://github.com/cisagov/kev-data), [FIRST EPSS](https://www.first.org/epss/), [AbuseIPDB](https://docs.abuseipdb.com/api/v2), [VirusTotal IP objects](https://docs.virustotal.com/reference/ip-object). STIX/TAXII are interchange references. KEV and EPSS apply to CVE context where the vulnerability is applicable. |
| **Storage and dashboard** | [SQLite WAL](https://sqlite.org/wal.html), [SQLite FTS5](https://sqlite.org/fts5.html), [Security Onion Alerts](https://docs.securityonion.net/en/2.4/alerts.html), [EveBox](https://evebox.org/docs/), [Elastic Suricata integration](https://www.elastic.co/docs/reference/integrations/suricata), [Wazuh network IDS integration](https://documentation.wazuh.com/current/proof-of-concept-guide/network-ids-integration.html), [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). |
| **LLM guidance** | [NIST AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence), [OWASP LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/). Treat log text and retrieved passages as untrusted input and keep the summariser without tools or write access. |

## 7. Original 45-paper reading list

These are the original five papers per module. The targeted RAG list supplements this register.

| Module | Five papers |
|---|---|
| **Normalisation** | 1. [Semantic-Aware Parsing for Security Logs](https://arxiv.org/abs/2506.17512) · 2. [Large-Scale Evaluation for Log Parsing Techniques](https://doi.org/10.1145/3650212.3652123) · 3. [A Semantic-aware Parsing Approach for Log Analytics](https://conf.researchr.org/details/icse-2023/icse-2023-technical-track/104/A-Semantic-aware-Parsing-Approach-for-Log-Analytics) · 4. [Decoding Log Parsing Challenges](https://doi.org/10.1145/3639478.3643523) · 5. [Adaptive and Efficient Log Parsing as a Cloud Service](https://tieyingzhang.github.io/home/files/sigmod25_LogParsing.pdf) |
| **Aggregation** | 1. [Dealing with Security Alert Flooding](https://doi.org/10.1145/3510581) · 2. [Processing of IDS Alerts in Multi-step Attacks](https://doi.org/10.1016/j.simpa.2024.100622) · 3. [Transformer-based Framework for Alert Aggregation and Attack Prediction](https://doi.org/10.1016/j.cose.2023.103533) · 4. [Introducing a New Alert Data Set for Multi-Step Attack Analysis](https://doi.org/10.1145/3675741.3675748) · 5. [AlertBERT](https://arxiv.org/abs/2602.06534) |
| **Correlation** | 1. [Alert-Driven Attack Graph Generation Using S-PDFA](https://doi.org/10.1109/TDSC.2021.3117348) · 2. [Discovering Coordinated Groups of IP Addresses Through Temporal Correlation of Alerts](https://www.ics.muni.cz/en/research/publications/2210838) · 3. [AGCM](https://doi.org/10.1016/j.comcom.2024.06.016) · 4. [A Graph-Based Approach to Alert Contextualisation in SOCs](https://doi.org/10.1007/978-3-032-08124-7_24) · 5. [From Logs to Tactics](https://doi.org/10.1007/s10207-026-01254-w) |
| **Local enrichment** | 1. [Reliable Identification of IoT Devices from Passive Network Traffic Analysis](https://doi.org/10.1109/WF-IoT58464.2023.10539470) · 2. [Unveiling Behavioral Transparency of Protocols Communicated by IoT Networked Assets](https://arxiv.org/abs/2404.07408) · 3. [Identification of IoT Devices Using Neural Networks and Passive DNS Traffic](https://doi.org/10.3233/ATDE250715) · 4. [DI4IoT](https://doi.org/10.1016/j.iot.2025.101599) · 5. [From Lookup to Lockdown](https://discovery.ucl.ac.uk/id/eprint/10223583/) |
| **Threat intelligence** | 1. [Evaluating Cyber Threat Intelligence](https://doi.org/10.1109/ACCESS.2025.3606477) · 2. [Improving Quality of Indicators of Compromise Using STIX Graphs](https://doi.org/10.1016/j.cose.2024.103972) · 3. [Quality Dimensions for Automatic Assessment of Structured CTI Data](https://doi.org/10.3390/app15084327) · 4. [Evaluating IP Blacklists Effectiveness](https://research.ibm.com/publications/evaluating-ip-blacklists-effectiveness) · 5. [Enhancing Vulnerability Prioritization](https://arxiv.org/abs/2302.14172) |
| **SQLite and persistence** | 1. [SQLite: Past, Present, and Future](https://www.vldb.org/pvldb/vol15/p3535-gaffney.pdf) · 2. [Introducing a Query Acceleration Path for Analytics in SQLite3](https://www.vldb.org/cidrdb/papers/2022/p56-prammer.pdf) · 3. [A Survey on Transactional Stream Processing](https://doi.org/10.1007/s00778-023-00814-z) · 4. [Detecting Logic Bugs in Database Engines via Equivalent Expression Transformation](https://www.usenix.org/conference/osdi24/presentation/jiang) · 5. [ALEX](https://doi.org/10.3390/app16020672) |
| **Dashboard** | 1. [A Security Alert Investigation Tool Supporting Tier 1 Analysts](https://www.acsac.org/2024/program/final/s442.html) · 2. [True Attacks, Attack Attempts, or Benign Triggers?](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin) · 3. [Critical Path Prioritization Dashboard for Alert-driven Attack Graphs](https://arxiv.org/abs/2310.13079) · 4. [Testing SOAR Tools in Use](https://impact.ornl.gov/en/publications/testing-soar-tools-in-use/) · 5. [A Usability Evaluation Method for SOC Tools Using a Simulated Operational Environment](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-04.pdf) |
| **RAG and Prompt Maker** | 1. [BERGEN](https://aclanthology.org/2024.findings-emnlp.449/) · 2. [Utilizing Metadata for Better RAG](https://people.cs.vt.edu/naren/papers/ecir-metadata-2026.pdf) · 3. [TechDocRAG](https://doi.org/10.3390/ai7050161) · 4. [RAGChecker](https://proceedings.neurips.cc/paper_files/paper/2024/hash/27245589131d17368cccdfa990cbf16e-Abstract.html) · 5. [Enabling Large Language Models to Generate Text with Citations](https://aclanthology.org/2023.emnlp-main.398/) |
| **LLM summarisation** | 1. [Integrating Large Language Models into Security Incident Response](https://www.usenix.org/conference/soups2025/presentation/kramer) · 2. [Let the Alerts Speak](https://doi.org/10.1007/978-3-032-35579-9_19) · 3. [FActScore](https://aclanthology.org/2023.emnlp-main.741/) · 4. [AlignScore](https://aclanthology.org/2023.acl-long.634/) · 5. [Beyond the Hype: Evaluating LLM Integration and Practical Limitations in SOCs](https://arxiv.org/abs/2608.17154) |

**First milestone for your supervisor:** Pick one Prompt Maker intent and three cases with sufficient, partial, and missing context. Run all three retrieval variants, show the returned records and why each bundle received its score, then export the three prompts **with both LLMs disabled**. That directly demonstrates the part of NetSeer your supervisor asked you to complete.