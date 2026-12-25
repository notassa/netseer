> **Status (2026-12-25): partly accepted by the owner.** Accepted parts, conflicts and new tickets are in `docs/CURRENT-PLAN.md` §9. Work from that file. Kept as the original text.

# NetSeer — RAG-Centric Revamp Analysis Brief

## 1. Agent assignment

Act as a senior software architect, cybersecurity engineer, and RAG systems engineer. Inspect the actual NetSeer repository before proposing changes. Produce an evidence-based revamp analysis and incremental migration plan, not an immediate rewrite.

**Project title:** AI-Assisted Alert Interpretation System for Intrusion Detection Monitoring

**Primary goal:** Deliver a ready-to-use IDS monitoring and AI-assisted alert interpretation application, while concentrating original development on context retrieval, RAG and interpretation rather than creating a new IDS or a full SIEM.

### Constraints
- This is an undergraduate FYP; prioritize demonstrable, testable functionality and realistic scope.
- Avoid positioning NetSeer as merely an interface requiring a separately installed, configured IDS. A bundled/managed Suricata component is preferred if feasible.
- Do not build a custom packet detection engine, universal normalization framework, streaming aggregation engine, or full SIEM correlation engine unless repository evidence demonstrates an essential requirement.
- Preserve useful existing functionality and avoid unnecessary dependencies or a ground-up rewrite.
- SQLite and existing BM25, prompt maker and LLM integration are preferred starting points, not mandatory architectural assumptions.
- Make recommendations traceable to repository evidence. Do not invent files, modules, schemas, capabilities or benchmarks.
- Treat the proposed architecture as a hypothesis; identify simpler or safer alternatives where appropriate.
- Analysis only: do not alter files, remove features, migrate data, or add dependencies until the owner approves a plan.

## 2. Current known architecture (owner-reported; verify in repository)

```text
Main pipeline:
PCAP → Suricata → eve.json → enrichment → SQLite → dashboard

Interpretation pipeline:
SQLite → BM25 retrieval → closed prompt maker → LLM → SQLite
```

The existing interpretation pipeline qualifies as sparse retrieval-based RAG if retrieved records actually condition generation. Storing LLM responses does not make the system adaptive or self-learning.

### Problem statement
The current enrichment layer may entail substantial normalization, aggregation and correlation development that is peripheral to the research title. Removing the IDS altogether would simplify scope but risk leaving an integration-only application dependent on an external deployment.

The desired compromise is self-contained deployment with a lightweight data plane and a context-aware RAG intelligence layer.

## 3. Proposed target architecture

```mermaid
flowchart TD
    A[PCAP upload; optional live capture] --> B[Bundled or managed Suricata]
    B --> C[EVE JSON ingestion]
    C --> D[Minimal parsing and validation]
    D --> E[(SQLite operational events)]
    E --> F[Dashboard and alert selection]
    F --> G[Alert query builder]
    G --> H[Operational context retrieval: SQL]
    E --> H
    G --> I[Knowledge retrieval: BM25 and dense]
    K[(Versioned security knowledge base)] --> I
    I --> J[Rank fusion and optional reranking]
    H --> L[Context assembler]
    J --> L
    L --> M[Closed prompt maker]
    M --> N[LLM interpretation]
    N --> O[Response and evidence validation]
    O --> P[(Interpretations and provenance)]
    P --> F
```

### System boundary and ready-to-use requirement
NetSeer should present a unified setup and workflow: start the application, select/upload a PCAP, process it with managed Suricata, view alerts, and request interpretation. No separately configured IDS should be necessary for the primary supported mode.

Suricata remains the detection component (not a novel detection algorithm). Evaluate whether containerized deployment, a managed subprocess, or the current packaging is most suitable for the actual target OS and repository. Specify rule availability, initial setup, version pinning, health checks, errors, resource requirements, licensing obligations, and offline/online assumptions. Consider live capture separately: network interface permissions, capture privileges, platform limitations and configuration may be necessary. Do not promise zero configuration or real-time capture unless demonstrated. An external EVE import path may be useful but should not be the only way to operate NetSeer.

### Responsibilities and scope
| Area | Proposed status |
|---|---|
| Suricata packet analysis and detection | Retain as managed dependency |
| PCAP processing | Retain end-to-end as primary demonstrable input |
| Live capture | Optional; evaluate feasibility |
| EVE ingestion | Retain or simplify |
| Normalization | Minimal, Suricata-specific field extraction |
| Aggregation | SQL queries, with indexes or cached summaries where justified |
| Correlation | On-demand related-event retrieval; no full SIEM claim |
| Dashboard | Core product |
| Context-aware RAG | Core research contribution |
| Structured interpretation and validation | Core product |
| Universal multi-IDS adapters | Out of scope unless justified |
| Automatic blocking or response | Out of scope |

## 4. Data processing redesign

### 4.1 Minimal parsing
Prefer storing original EVE records together with commonly queried fields. Example logical schema (adapt to real schema):

```text
events:
  id, ingestion_batch_id, sensor_id, timestamp, event_type, flow_id,
  src_ip, dest_ip, src_port, dest_port, protocol, signature_id,
  signature, severity, raw_json
```

Not all EVE event types have all fields. Define null handling, timestamp normalization, schema validation, malformed-record handling, record provenance, deduplication/idempotency and ingestion lifecycle. Inventory which alert, flow, DNS, HTTP, TLS or other event types are actually emitted and which are necessary; do not assume all are available. Avoid retaining unnecessary sensitive payloads. Design indexes against measured access patterns and preserve original data where appropriate.

### 4.2 SQL aggregation
Use ordinary SQL for alert counts, severity distributions, repeated signatures, source/destination activity, and time-window summaries. For example:

```sql
SELECT src_ip, signature_id, COUNT(*) AS alert_count
FROM events
WHERE event_type = 'alert'
GROUP BY src_ip, signature_id;
```

Scope queries to the correct capture/sensor and time window. Benchmark before introducing materialized summaries or background workers.

### 4.3 On-demand contextual retrieval instead of eager enrichment
When a user selects an alert, compute only the related evidence needed for that interpretation:
- Same flow ID, scoped to relevant capture/sensor.
- Events sharing relevant source/destination hosts or endpoints.
- Configurable temporal windows around the selected alert.
- Repeated signature IDs, relevant protocols and alert counts.
- Related flow or application-layer evidence when available.

Define explicit inclusion criteria, time bounds, caps, deterministic ordering and provenance. Matching a host, flow or time window is evidence of a relationship candidate, not proof of causality or attack success. Preserve the useful pieces of existing enrichment that cannot be recovered on demand, such as essential stateful transformations if any are found. Compare eager vs on-demand latency and correctness. Consider selective caching if repeated requests are costly.

## 5. Dual-branch RAG architecture

### 5.1 Operational context retrieval — what was observed?
Use deterministic SQL retrieval for the selected alert and relevant network evidence, with structured aggregation. Exact identifiers and temporal/flow relationships should not rely solely on BM25 or dense similarity.

### 5.2 Knowledge retrieval — what could the alert mean?
Retrieve appropriate vetted cybersecurity reference material by signature, protocol, behavior and relevant identifiers. Candidate sources include Suricata rule documentation, MITRE ATT&CK, MITRE CAPEC, CVE/NVD entries where applicable, and defensive response guidance. Use curated, versioned and source-attributed records. Do not map ATT&CK techniques or CVEs merely because an alert has a similar description.

Candidate retrieval stages:
1. Build a grounded query from the alert and selected metadata.
2. BM25 baseline (existing SQLite-backed retrieval; investigate FTS5).
3. Dense retrieval using an appropriate embedding model and local vector index (candidate options: sqlite-vec or FAISS).
4. Fuse results using Reciprocal Rank Fusion (RRF).
5. Optionally rerank the limited candidate set with a cross-encoder.
6. Apply relevance thresholds, deduplication, token budget and evidence-selection rules.

RRF: score(d) = sum over retrieval methods of 1 / (k + rank(d)); omit contributions from lists not containing d. k=60, lexical/dense top-20 and final top-5 are illustrative starting parameters, not established optimums. Tune empirically. Candidate embedding/reranker options include BGE-family models; check actual model compatibility, resource use, licensing and dependency burden before choosing.

Hybrid retrieval is a research hypothesis, not a guaranteed improvement. Stay with BM25 or a simpler dense/hybrid variant if measurements do not justify reranking or additional infrastructure. Do not migrate away from SQLite without a demonstrated need.

### 5.3 Context assembly and generation
Assemble distinct sections:
- Selected IDS alert (authoritative observation).
- Structured operational evidence and event IDs.
- Retrieved reference passages and source IDs.
- Instructions and output schema from the existing closed prompt.
- Explicit limitations and missing evidence.

Do not let alert text or retrieved content override system instructions; network/log content is untrusted. Prevent unintended sensitive-data transfer to external LLM services; disclose external dependencies and define redaction/consent as appropriate. Do not allow generated interpretations to enter the trusted knowledge corpus automatically.

Suggested structured response:
- Plain-language alert explanation.
- Observed facts, with event references.
- Possible threat/technique, with knowledge references and caveats.
- Potential impact (conditional when unconfirmed).
- Recommended defensive investigation and mitigation.
- Missing evidence and uncertainty.
- References and validation status.

Use JSON schema or equivalent validation, verify that referenced IDs exist, and distinguish an IDS alert from a confirmed compromise. Record prompt/model/retrieval versions, timestamps, evidence IDs and failure states. Schema validation is not factual validation; analyst review and groundedness evaluation remain necessary. Do not allow the LLM to execute arbitrary SQL, shell commands or network actions.

## 6. Dashboard and user workflow
The dashboard must remain functional even if the LLM or embedding model is unavailable:
- PCAP upload and processing state; actionable failure handling.
- Alert list, raw details, filtering and operational statistics.
- Select alert; request interpretation; view progress/retry status.
- View interpretation, cited evidence, limitations, and history associated with that alert.
- Clearly separate IDS severity and AI-generated assessments.
- Display loading/unavailable/insufficient-evidence states rather than fabricated results.

Prefer explicit on-demand interpretation for MVP; consider background/batch interpretation only if requirements and latency measurements warrant it.

## 7. Research evaluation plan

### Suggested objectives
1. Investigate existing IDS alert interpretation and retrieval-augmented generation methods.
2. Develop a deployable intrusion detection monitoring system with context-aware RAG-based alert interpretation.
3. Evaluate retrieval effectiveness, interpretation quality, groundedness, and processing efficiency.

### Experiment A: ablate evidence sources
| Variant | Alert itself | Operational context | Knowledge context |
|---|---|---|---|
| A0: LLM only | Yes | No | No |
| A1: knowledge RAG | Yes | No | Yes |
| A2: operational context | Yes | Yes | No |
| A3: combined context | Yes | Yes | Yes |

Keep the model, task, reference set and prompt structure as constant as possible; measure context budgets and latency.

### Experiment B: compare retrieval methods
With operational context held fixed, compare BM25, dense-only, BM25+dense/RRF, and hybrid+reranking (if practical). Include the existing pipeline as a baseline where possible. Use held-out representative alerts and human-labeled relevant evidence, avoid leakage from test cases and tuning on final evaluation data.

### Metrics
- Retrieval: Precision@k, Recall@k, MRR, nDCG@k (requires relevance labels).
- Interpretation: factual correctness, relevant evidence use, completeness, unsupported-claim rate, attribution validity, uncertainty calibration where feasible; use a clear analyst-reviewed rubric.
- Efficiency: retrieval/generation/end-to-end latency (p50/p95), token cost, CPU/RAM/storage, ingestion throughput as applicable.
- Product: successful clean deployment and PCAP-to-interpretation workflow, dashboard availability on inference failure, usability if feasible.
- Detection accuracy is not the primary contribution; do not attribute Suricata detection performance to NetSeer. Classification metrics only make sense for explicitly labeled classification tasks.

Suggested research question: How does combining operational network context and retrieved cybersecurity knowledge affect the accuracy, groundedness and latency of LLM-generated IDS alert interpretations, compared with BM25-only or no-RAG baselines?

Literature workstream: Verify recent peer-reviewed studies and clearly label preprints on hybrid retrieval, contextual log retrieval, reranking, and RAG for security incident analysis. Do not claim evidence from unverified citations or extrapolate benchmark results across domains as measured NetSeer improvements.

## 8. Required repository audit
Before recommending changes, inspect project instructions and relevant files. Trace:
- Entrypoints, packaging, supported OS, runtime dependencies, Suricata invocation/config/rules and PCAP workflow.
- EVE schema and lifecycle, ingestion mechanism, storage migrations/indexes, sample events, ownership of raw versus enriched data.
- Every enrichment stage (normalization, aggregation, correlation): inputs, outputs, dependencies, cost, tests, dashboard consumers, retrieval consumers.
- RAG corpus: what BM25 actually searches, query construction, ranking, candidate count, evidence provenance.
- Prompt templates, LLM client, structured results, persistence, security and failure handling.
- Dashboard routes/components/API contracts and their dependencies on enriched fields.
- Test fixtures, tests, benchmarks and current technical debt.

For each finding cite actual repository paths and line ranges where available. Mark owner-reported claims, verified findings, assumptions and unknowns separately. Do not execute untrusted scripts or process live traffic without authorization.

## 9. Required analysis deliverables
Produce a revamp report with:

1. Executive recommendation: retain current architecture, simplify incrementally, or redesign; explain why.
2. As-is architecture grounded in repository evidence.
3. Proposed to-be architecture and data-flow diagrams; identify system boundaries.
4. Module-by-module table: current module/file, responsibility, retain/refactor/replace/remove, rationale, dependencies, risk and verification.
5. Enrichment dependency matrix: fields/behaviors produced, downstream consumers, how to preserve them, safe deletion conditions.
6. Storage/data migration plan, including backwards compatibility and no data loss; determine if existing DB can be preserved.
7. Retrieval and prompt design with concrete model/index decisions only when justified.
8. Deployment plan: primary self-contained PCAP mode, Suricata management, optional live capture, LLM availability, setup documentation, health checks.
9. Phased migration with estimated effort, prerequisites, acceptance tests, rollback points and explicit scope exclusions.
10. Research evaluation design and datasets/ground truth requirements.
11. Risks and open decisions for project owner/supervisor, including the FYP prohibition on superficial integration.
12. Go/no-go recommendation and a minimal MVP implementation backlog.

### Suggested migration sequence (adjust after audit)
- Phase 0: baseline current end-to-end workflow and record existing outputs/tests.
- Phase 1: decouple minimal ingestion from eager enrichment without breaking dashboard contracts; preserve original JSON and needed fields.
- Phase 2: introduce operational context retrieval and compare evidence with current enriched results.
- Phase 3: add curated knowledge retrieval; compare baseline BM25, optional dense, fusion and reranking.
- Phase 4: integrate structured evidence-aware interpretation and dashboard presentation.
- Phase 5: package managed IDS, test fresh installation and failure paths.
- Phase 6: run controlled research evaluation and document trade-offs.
- Remove old modules only after their consumers have migrated and regression criteria are satisfied.

## 10. Acceptance criteria
- A clean supported installation can process an authorized test PCAP using bundled/managed Suricata and display genuine alerts without requiring an independently configured IDS.
- Minimal ingestion preserves required evidence; existing critical dashboard functionality remains available.
- Selecting an alert obtains bounded, traceable context and produces a validated interpretation, with graceful degradation on insufficient evidence or model failure.
- Operational and reference knowledge remain distinguishable and generated output is not treated as verified knowledge.
- Tests cover duplicate/malformed events, missing fields, capture isolation, related-event scope, retrieval relevance, response validation and dependency failure.
- Research baselines and reproducible evaluation are documented, without unsupported superiority claims.
- The migration reduces unnecessary enrichment complexity without silently sacrificing essential functionality.

## 11. Key decisions to validate with owner
- Is PCAP-only MVP sufficient or is live network monitoring mandatory?
- What deployment platform and compute budget are available, including GPU and external LLM access?
- Which enrichment outputs are required by assessment, dashboard and retrieval?
- What interpretation latency is acceptable?
- What corpus and evaluation data are permitted and available?
- Does the supervisor accept Suricata as a bundled detection dependency and the novel contribution as context-aware alert interpretation?

**Architecture principle:** Do not reinvent the IDS, and do not make NetSeer dependent on a separately managed IDS for its primary workflow. Reduce unnecessary preprocessing complexity and invest in a defensible, measurable interpretation engine.

---
Prepared from the project owner's architecture discussion. No repository inspection, benchmark, deployment test or supervisor-rubric verification has been performed yet. All proposed changes require validation against the codebase.
