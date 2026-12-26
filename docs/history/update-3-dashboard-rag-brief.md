> **Status (2026-12-26): reviewed, mostly a duplicate of Update 2; not adopted as a plan.** `docs/CURRENT-PLAN.md` stays in force. Not accepted: simplifying ACP, embeddings in the app. Not taken up: EVE import, CAPEC and NVD. Check the paper summaries against the papers before citing them: Akarsu et al. found BM25 better than dense retrieval, which this brief leaves out. Kept as the original text.

# NetSeer — Dashboard and RAG-Centric Revamp: Agent Analysis Brief

**Project title:** AI-Assisted Alert Interpretation System for Intrusion Detection Monitoring  
**Document purpose:** Repository analysis, architecture assessment, and migration planning  
**Status:** Proposed direction; not an approved implementation specification

## 1. Assignment for the reviewing agent

Act as a software architect with experience in intrusion detection monitoring, cybersecurity knowledge retrieval, and retrieval-augmented generation (RAG). Inspect the actual NetSeer repository before making architectural decisions. Determine whether reducing NetSeer's scope to a dashboard and RAG-based interpretation engine is technically feasible, academically defensible, and practical for a final-year project.

The project owner wants the application to assist beginner-to-intermediate network administrators with understanding IDS alerts and deciding what to investigate next. NetSeer should deliver accessible, evidence-grounded explanations and practical recommendations, not claim to independently discover attacks or replace professional incident response.

**This is an analysis-first assignment. Do not modify source files, remove features, install dependencies, migrate data, or begin implementation without approval.** Treat proposed components below as hypotheses to validate, not mandatory requirements. Cite actual repository paths, symbols, schemas, and tests in findings. Do not fabricate implementation details or benchmark results.

## 2. Confirmed owner-reported architecture

The current system contains two pipelines:

```text
Main monitoring pipeline:
PCAP -> Suricata -> eve.json -> enrichment -> SQLite -> dashboard

Explanation / interpretation pipeline:
SQLite -> BM25 retrieval -> closed prompt maker -> LLM -> SQLite
```

The interpretation pipeline is a sparse retrieval-based RAG system if retrieved external records are incorporated into the input prompt and condition LLM generation.

| Existing component | Role |
| --- | --- |
| Suricata | Intrusion detection and generation of EVE JSON events |
| Enrichment | Processing and contextualization of IDS-generated data |
| SQLite | Persistent operational data and interpretation storage |
| BM25 | Sparse lexical retrieval |
| Prompt maker | Augmentation using retrieved context and a fixed prompt template |
| LLM | Interpretation generation |
| Dashboard | Monitoring and presentation |

A vector database is not a prerequisite for RAG. Persisting generated outputs does not constitute self-learning. Verify which records and sources the current BM25 engine actually searches, whether records are isolated by session or tenant where applicable, and whether generated content is ever reused as retrieval evidence.

## 3. Proposed change in scope

NetSeer's primary contribution should be **interpretation of existing intrusion detection alerts**, not the implementation of a new IDS or a full-scale SIEM.

Separate the research scope from the deployment scope:

- **Research scope:** Dashboard, context retrieval, prompt construction, grounded interpretation, output validation, and structured presentation.
- **Detection dependency:** Suricata remains responsible for packet analysis and alert generation; NetSeer does not claim ownership of its detection algorithm.
- **Deployment options to assess:** External Suricata accepting pre-generated EVE JSON, bundled/managed Suricata retaining a ready-to-use PCAP workflow, or both. Do not assume that externalizing the detection responsibility requires removing the integrated PCAP workflow.
- **Data plane:** Retain minimum ingestion, validation, indexing, and trustworthy contextual data required by dashboard and RAG.
- **Enrichment:** Audit and simplify rather than delete indiscriminately. Preserve any verified enrichment that materially supports explanations. Correlation heuristics must not convert weak signals into unsupported claims.

| Component | Direction |
| --- | --- |
| PCAP processing | Retain as testing/demo utility or managed input where required |
| Suricata | Established detection dependency, outside novel research contribution |
| EVE JSON ingestion | Retain, simplify and validate |
| Normalization | Minimal extraction of stable fields, with raw records preserved |
| Aggregation | Prefer straightforward SQL or existing proven methods |
| Correlation | Restrict to defensible related-evidence retrieval; review fragile heuristics |
| SQLite | Retain unless repository evidence warrants migration |
| Dashboard | Core product module |
| RAG retrieval | Core technical and research module |
| Prompt maker and LLM | Preserve and improve as necessary |
| Persistent interpretations | Retain with provenance |
| New packet detection algorithm, full SIEM, autonomous blocking | Out of scope by default |

## 4. Candidate target architecture

```mermaid
flowchart TD
    A[PCAP or IDS event source] --> B[Suricata or pre-generated EVE JSON]
    B --> C[Minimal ingestion and normalization]
    C --> D[(SQLite operational events)]
    D --> E[Monitoring dashboard]
    E --> F[Selected alert or investigation request]
    F --> G[Alert query builder]
    D --> H[SQL operational context retrieval]
    G --> H
    G --> I[BM25 lexical retrieval]
    G --> J[Dense semantic retrieval]
    K[(Verified cybersecurity knowledge base)] --> I
    K --> J
    I --> L[Rank fusion]
    J --> L
    L --> M[Optional neural reranking]
    H --> N[Context assembly]
    M --> N
    N --> O[Closed prompt maker]
    O --> P[LLM interpretation]
    P --> Q[Schema and evidence validation]
    Q --> R[(SQLite interpretations)]
    R --> E
```

Architecture shown illustrates responsibilities, not confirmed module names or a requirement to implement every optional stage.

### Module A — Alert monitoring dashboard

- Alerts and alert details; timestamps, original severity, signature, source/destination, protocol, port, relevant sensor and session information when available.
- Search, filtering, alert history and summary visualizations.
- Interpretation status (not requested, pending, complete, failed).
- AI explanation, uncertainty, retained evidence, source references and suggested next checks.
- Distinguish original IDS observations, externally sourced knowledge, inferred hypotheses, and analyst decisions.
- Preserve access to the original EVE event. Do not relabel inferred categories as independently confirmed attacks.

### Module B — Context-aware RAG interpretation

1. Construct the retrieval query from the selected alert's signature, category, relevant fields and analysis objective.
2. Retrieve associated operational evidence using parameterized SQL and defensible relationships such as source, destination, flow/session identifiers and time windows.
3. Retrieve verified cybersecurity knowledge using BM25 and, if justified, semantic embeddings.
4. Combine candidate rankings, deduplicate and optionally rerank them.
5. Build a bounded prompt with the observations, selected evidence, explicit inference rules and required structured output.
6. Generate an explanation, likely implications, uncertainty and prioritized next checks.
7. Validate response structure and verify cited IDs against actual supplied evidence.
8. Save the interpretation and provenance to SQLite for dashboard presentation.

Do not hard-filter all knowledge documents by incident-specific fields such as IP address. Operational event filtering and knowledge retrieval are separate tasks.

### Module C — Versioned cybersecurity knowledge base

Potential sources (evaluate relevance, licensing, update policy, availability and attribution):

- MITRE ATT&CK: tactics and techniques.
- MITRE CAPEC: attack patterns.
- CVE and NVD: vulnerability information where applicable.
- Suricata and ET Open rule metadata/documentation: signature meaning and references.
- Verified defensive guidance and response playbooks.
- Validated historical incidents, only if suitable ground truth and provenance exist.

Do not treat a retrieved ATT&CK technique, CVE, reputation match, or prior generated interpretation as proof that a current attack occurred. Maintain separation between unverified generated text and verified source material.

## 5. Retrieval improvement rationale

BM25 is a useful baseline for exact technical vocabulary, signatures, CVE IDs and ATT&CK IDs; exact IP or other structured identifier matching should generally use SQL or dedicated exact matching, because tokenization can affect BM25. BM25 can miss conceptually related descriptions with little lexical overlap.

Recommended staged comparison:

| Method | Purpose | Trade-off |
| --- | --- | --- |
| BM25 | Existing lexical baseline | Vocabulary mismatch |
| Dense retrieval | Semantic similarity | May miss exact identifiers; embeddings and index required |
| Hybrid retrieval | Complement lexical and semantic recall | Fusion and index maintenance |
| Cross-encoder reranker | More precise final ordering | Additional latency and compute |
| Metadata-aware context retrieval | Relate actual evidence to selected alert | Depends on quality of event fields and relationship rules |
| ColBERT-style late interaction | Fine-grained token-level matching | Additional indexing and memory complexity |

**Candidate first improvement:** BM25 + dense retrieval + Reciprocal Rank Fusion (RRF). Add reranking only if measurable benefits justify its overhead.

RRF formula:

```text
RRF(document) = sum(1 / (k + rank_i(document)))
```

Use one-based ranks; a document absent from one list contributes nothing for that list. An initial k = 60, top 20 per retriever, and final top 5 evidence items are illustrative starting settings, not validated NetSeer defaults. Tune on held-out examples and consider a separate operational-context token budget.

Potential implementation options: existing BM25 or SQLite FTS5, local BGE-family embeddings, sqlite-vec or FAISS, Python RRF, optional BGE-family cross-encoder, and Pydantic/JSON Schema for output validation. Verify platform compatibility, resource use, dependency availability and licenses before selecting them. No mandatory new vector database or LLM replacement.

## 6. Recent research and supporting evidence

These sources were selected for relevance to retrieval, incident analysis and practical system design. They are not an exhaustive systematic literature review. General-domain findings must be validated on NetSeer's own data; preprints are not assumed peer reviewed.

| Paper | Publication / status | Relevant finding | NetSeer implication |
| --- | --- | --- | --- |
| Mustafa & Mamun, *Quality–Latency Benchmarking of Log-Template Retrieval for GenAI-Assisted Operational RCA* | Applied Artificial Intelligence, June 2026 | Dense retrieval improved quality over BM25 across three Loghub datasets; time/locality reranking helped most where events were tightly related. | Compare semantic and contextual evidence retrieval; measure tail latency. |
| Akarsu, Karaman & Mierbach, *From BM25 to Corrective RAG: Benchmarking Retrieval Strategies for Text-and-Table Documents* | arXiv preprint, April 2026 | Hybrid retrieval plus neural reranking achieved Recall@5 of 0.816 versus 0.644 for BM25 on the authors' financial benchmark. | Test hybrid retrieval before replacing BM25; evaluate reranking as an optional stage. |
| Cadet et al., *Retrieval-Augmented LLMs for Security Incident Analysis* | arXiv preprint, March 2026 | Targeted query-based filtering plus retrieval and semantic reasoning supported incident analysis; AD attack-step detection reached 100% precision and 82% recall in reported experiments. | Separate targeted event filtering from knowledge retrieval; do not generalize their results to NetSeer. |
| Abirami et al., *Evaluating Lexical, Dense, and Hybrid Retrieval Pipelines for RAG* | IEEE PuneCon, December 2025; indexed February 2026 | nDCG@10: BM25 0.799, dense 0.916, cross-encoder reranking 0.954; reranking incurred more than 50x dense retrieval runtime in their experiment. | Benchmark quality–latency trade-offs and use small candidate sets. |
| Rathi, Chawla & Andreopoulos, *Re-ranking and Late Interaction Drive Retrieval Quality: A Controlled Comparison of RAG Strategies for Scientific Question Answering* | arXiv preprint, September 2026 | ColBERTv2 reported strongest performance across most evaluation dimensions on a scientific corpus. | Consider late interaction only after establishing a lightweight baseline. |

### Source links

1. Mustafa, M. A. R., & Mamun, Q. (2026). https://doi.org/10.1080/08839514.2026.2684312 — implementation: https://github.com/Mustafa3946/rca-retrieval-bench
2. Akarsu, M., Karaman, R. K., & Mierbach, C. (2026). https://arxiv.org/abs/2604.01733
3. Cadet, X., et al. (2026). https://arxiv.org/abs/2603.18196
4. Abirami, S., et al. (2025). https://doi.org/10.1109/PuneCon67554.2025.11379254
5. Rathi, B., Chawla, E., & Andreopoulos, W. B. (2026). https://arxiv.org/abs/2609.38473

Foundational RAG reference: Lewis, P., et al. (2020). *Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks*. NeurIPS. https://arxiv.org/abs/2005.11401

## 7. Example interpretation contract

Illustrative example: a Suricata signature indicates possible SSH brute-force activity.

- **Observed:** The IDS emitted a specific alert; show its actual original signature, severity, time, and available network fields.
- **Interpretation:** Activity may be consistent with repeated authentication attempts, but a network signature alone does not establish credential compromise.
- **Potential impact:** Unauthorized access if authentication succeeds.
- **Evidence gap:** Authentication logs or equivalent supporting evidence are required to confirm attempts and outcomes.
- **Recommended next checks:** Review authentication events, verify the source host, check whether any login succeeded, and investigate repetition.
- **Knowledge reference:** MITRE ATT&CK T1110 may be relevant; label as contextual guidance, not confirmation.
- **Confidence:** Express uncertainty in plain language. Avoid numerical confidence unless calibrated.
- **Review:** Analyst verification required.

Proposed structured response fields: alert_id, summary, observed_facts, possible_explanations, evidence_ids, knowledge_source_ids, uncertainty, missing_evidence, suggested_next_steps, review_status. Adapt to existing contracts and dashboard UI.

Observe defensive boundaries: no automatic blocking, destructive operations, or fabricated host or incident evidence. Retrieved strings are untrusted inputs and must never override system instructions. If prompts are sent to an external LLM, assess data minimization and redaction requirements.

## 8. Research design and evaluation

### Suggested objectives

1. Investigate existing IDS alert interpretation methods and RAG retrieval approaches for cybersecurity.
2. Develop an interactive IDS monitoring dashboard with evidence-grounded RAG alert interpretation.
3. Evaluate retrieval quality, interpretation accuracy, factual consistency, usability and processing efficiency.

### Comparative configurations

| Experiment | Configuration |
| --- | --- |
| E1 | LLM with the selected alert but without retrieved context |
| E2 | Current BM25 RAG baseline |
| E3 | Dense retrieval RAG |
| E4 | Hybrid BM25 + dense retrieval + RRF |
| E5 | Hybrid RAG + reranking |
| E6 (optional) | Hybrid RAG + contextual operational filtering/reranking |

Hold the alert sample, corpus snapshot, model, generation settings, prompt structure, evaluation rubric and token budget consistent wherever experimentally feasible. Record differences necessary for each treatment. Obtain independently reviewed relevance labels and interpretation ground truth. Include benign activity, ambiguous alerts, true positives, false positives and missing-evidence cases. Avoid train/test or corpus leakage.

| Evaluation area | Metrics |
| --- | --- |
| Retrieval | Precision@K, Recall@K, MRR, nDCG@K |
| Interpretation | Factual correctness, relevance, completeness, evidence citation correctness |
| Reliability | Unsupported claim rate, contradiction rate, uncertainty calibration where feasible |
| Efficiency | Retrieval/generation latency, p95 latency, token consumption, memory |
| Dashboard | Task completion, usability feedback or System Usability Scale if appropriate |

Do not report NetSeer as an improved packet-level detector unless the project actually modifies and evaluates detection. Research claims should reflect interpretation and retrieval effectiveness, not accuracy of Suricata itself. If expert review is unavailable, document the limitations of student-created or automated labels.

## 9. Required agent deliverables

After inspecting the repository, produce an analysis report covering:

1. **As-is architecture:** Actual execution flow, modules, SQLite schema, data contracts, retrieval corpus, prompt format, LLM integration and dashboard paths; cite repository evidence.
2. **Gap analysis:** Identify what is essential, peripheral, redundant, fragile or unsupported. Explain current correlation/enrichment risks and failure cases rather than assuming they can all be eliminated.
3. **Boundary and deployment recommendation:** Compare externally supplied EVE JSON against a managed Suricata workflow, including usability, packaging, compatibility, permissions, setup complexity and demo reliability.
4. **Target architecture:** Provide a component diagram and concrete data flow separating operational observations, verified knowledge and generated explanations.
5. **Retrieval strategy:** Explain the smallest feasible improvement over BM25, optional advanced stages, model/index choices, latency, and local or external inference constraints.
6. **Migration plan:** Identify specific components to keep, refactor, isolate or retire; include dependencies, risk, rollback and database compatibility. Do not delete the PCAP workflow without approval.
7. **Evaluation plan:** Datasets, labeling process, controlled configurations, metrics and reproducibility steps.
8. **Security and trust:** Prompt injection containment, provenance, data sanitization, unsupported claims, errors, privacy and analyst review.
9. **Prioritized implementation backlog:** Critical, high-value and optional items; identify blockers and acceptance criteria.
10. **Decision log:** Explicit assumptions, alternatives considered, unresolved questions and changes requiring owner approval.

### Suggested migration order

- Phase 0: Inventory, reproduce existing behavior, capture baseline and tests.
- Phase 1: Separate detection/ingestion responsibilities from dashboard and interpretation.
- Phase 2: Simplify data processing while verifying dashboard and context completeness.
- Phase 3: Add or prototype hybrid retrieval and rank fusion behind a compatible retrieval interface.
- Phase 4: Compare optional reranking and contextual retrieval; choose based on measured value.
- Phase 5: Strengthen output validation, provenance, analyst-facing presentation and regression tests.
- Phase 6: Run controlled experiments, document results and finalize the project scope.

## 10. Decision to validate

The recommended direction is to make NetSeer an intelligence and presentation layer above an existing IDS, emphasizing a lightweight monitoring dashboard and reliable, metadata-aware RAG interpretation.

Architecture decisions should follow evidence: do not adopt neural retrieval, reranking, additional knowledge sources, or a particular Suricata packaging model merely because they are proposed in this brief. Select the simplest design that demonstrates a meaningful improvement and produces understandable, trustworthy recommendations within FYP constraints.

**End goal:** A usable alert interpretation system that explains what an IDS observed, identifies plausible interpretations, cites relevant evidence, communicates what remains unknown, and guides the administrator toward appropriate next checks.
