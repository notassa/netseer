# NetSeer | Report-first implementation and evaluation plan

**Agent handoff · 24 December 2026 · AI-Assisted Alert Interpretation System for Intrusion Detection Monitoring**

> **Plan in force.** Written 24 December 2026; §§1–8 are as handed over; §9 adds the accepted parts of the owner's two updates. Ticket status: `docs/README.md`. `UPDATE.md` is now `docs/history/update-1-supervisor-scope.md`, `WRITEUP.md` is in `report/`, and the RAD build record is `docs/history/build-record.md`. Repository links were changed to local paths on 25 December; read the local files, never GitHub.

## Start here

Work from the root of this local checkout. The target user is a beginner or intermediate administrator responsible for a small network. Success means they can explain the observation, name a sensible first check and recognise when to ask for help. Preserve access to technical details. Keep all recommendations advisory.

**First work package** — inventory the checkout read-only, then revise the report source and methods. Complete the report consistency checks below before changing executable code, tests, production settings, schema or rules. Continue to implementation once the report describes the intended work coherently. Keep measurements blank until collected. Never sign off on behalf of a supervisor, reviewer or participant.

Read applicable AGENTS.override.md, AGENTS.md and CLAUDE.md, then docs/README.md and the sections it names for the ticket. Respect the repository's orchestrator and worker boundaries. Reconcile later changes against this snapshot. Record git HEAD, dirty paths and actual versions. Preserve unrelated work. Keep evidence and secrets out of public commits. Use the existing RAD structure and build record. This document extends the existing work.

**First return to the owner** — give the report diff, regenerated preview or exact build limitation, source-to-claim register, unresolved conflicts, test plan and first reproducible defect trace. No deployment or live network changes are part of this handoff.

## 1. Findings that change the plan

Browser review of selected files on main, not an executed checkout. Line numbers date from 24 December and may have moved. Compare the observed latest commit prefix 1ff0573 with HEAD. Recheck any changed lines.

| Evidence | Consequence for the agent |
|---|---|
| `docs/history/update-1-supervisor-scope.md` §§1–4 and `docs/RAD-PLAN.md` | Supervisor scope retains ACP, severity with factors, offline and live operation, separate local/cloud modes, evidence confidence and verification. Preserve these. Device/network roll-ups remain secondary. |
| `docs/progress.md`, 21–24 Dec | Bundle metadata, 0–3 evidence rubric, atomic ingestion changes, versioned caching and bundle export have recorded work. Test these before opening duplicate tickets. Include overall summary and PDF in regressions. |
| `netseer/src/engine/contextor.py` lines 58, 94–95, 136–162, 187–188 | Group key includes source, destination, SID, protocol and destination port. R2 buckets by source and SID, then counts destinations in a run. R2 can link non-recon records. The title says Sweep. A high destination count alone cannot establish scanning. |
| `netseer/src/engine/scorer.py` lines 28, 147 and constants.py | R2 explanation says sweep/scan and feeds L3. Fixing only the case title leaves another route to overstatement. Audit every consuming surface and measure score changes separately. |
| `report/src/04_ch4.txt` lines 46, 52 | The report itself interprets five destinations as a sweep and gives a scan example. Its table also omits the same-SID constraint. Fix this before coding. |
| `netseer/ai/rag.py` lines 38, 97 and retrieve wrapper | Existing identifier lookup and FTS5 playbook ranking already form a knowledge branch. Preserve exact, BM25 and combined modes. Distinguish extra operational retrieval from case facts already supplied. |
| `netseer/ai/verifier.py` lines 57–105 | Valid citations and entity presence anywhere in the evidence can still permit a fact attributed to the wrong record. Add a deliberately swapped citation fixture. |
| `netseer/eval/acp_metrics.py` lines 21–30 | Reduction and band counts are useful. Add correctness and error analysis to detect over-merging. |
| report/src/01_front_ch1.txt lines 19–24, 03_ch3.txt, docs/history/update-1-supervisor-scope.md | Existing objectives include user comprehension. Chapter 3 still describes UNSW validation. Separate that preliminary work from the planned CTU-SME-11 study and measured user work. |

A plausible false label path is established. The owner's specific incident remains unresolved without its evidence. It might start with the sensor signature, ACP, a cached explanation or UI text. Keep these separate in the defect ledger.

## 2. Report revision sprint

Use the report toolchain and preserve table syntax, citations, university formatting, bilingual abstracts where present, figure references and numbering. Locate any newer chapter2and3.pdf and reportfixes.pdf mentioned in UPDATE. Check revisions against source files. Mark missing files and continue from available sources. Do not assume the PDFs have been merged.

### Proposed text for Chapter 1

**Problem.** Small offices face issues in understanding their IDS alerts. While low-cost intrusion detection is now available for small networks, it is still quite a challenge for non-expert users to interpret intrusion detection alerts. Suricata and other tools generate technically detailed alerts, which are suitable for the trained analyst and not the home office, small business or educational laboratory administrator. This means that the user might not know which alerts to act on, how related alerts are connected, or how to take appropriate action. There are a few reasons behind this issue.

First, raw alerts are presented as stand-alone and devoid of context, which makes them hard to understand. The high volume of alerts and false alerts adds to this, leading to alert fatigue and missed alerts (Bhusal & Rastogi, 2022; Albasheer et al., 2022). Secondly, although there are existing dashboards and Security Information and Event Management (SIEM) platforms, small network administrators may find them difficult to use, as they need to be configured and require a certain level of expertise to operate (Manzoor et al., 2024). Lastly, AI language models can put together explanations, but without structured evidence these explanations may be incorrect or hallucinated (Alhuzali, 2025).

Thus, it is necessary to have a solution that creates structured, contextualised alerts and presents understandable, evidence-based explanations to non-expert users, without trying to replace the detection engine or become a complete SIEM.

**Aim.** This project aims to develop an AI-assisted explainable alert interpretation system that improves the understanding and usability of intrusion detection outputs for non-expert users in small network environments.

1. To investigate the difficulties of interpreting intrusion detection alerts and the post-detection processing methods relevant to small-network contexts.
2. To develop a web-based system that applies Alert-Context Processing (ACP), Retrieval-Augmented Generation (RAG) and LLM-assisted interpretation in order to present Suricata alerts as understandable explanations for users.
3. To evaluate the developed system in terms of alert volume reduction, retrieval effectiveness, explanation quality (faithfulness, factual correctness, completeness and citation precision), and response time using alert cases generated from the CTU-SME-11 dataset, by comparing RAG-assisted interpretations against the same language model without retrieval.

**Scope.** Target small networks in general. Oriental Tech is the iFYP industry partner, not the target network or a data source. Distinguish intended deployment, controlled evaluation and any actual field observations. Retain PCAP replay and live monitoring. Exclude automated enforcement, automatic attribution of intent and claims that NetSeer improves the sensor's detection rate.

### Chapter-by-chapter patch list

| Source | Required edit | Completion evidence |
|---|---|---|
| 01_front_ch1.txt | Align abstract, problem, aim, §1.5 objectives, §1.6 scope and chapter outline. Define beginner/intermediate by duties and experience. | Each objective has a question and a measurable outcome below. |
| 02_ch2.txt | Preserve the four-column Table 2.5. In §2.4.3 or equivalent distinguish case facts, operational retrieval, lexical/identifier knowledge retrieval and generation. Compare substantive prior work [1–10]. Keep NetSeer's proposal in the final gap paragraph. | Every comparison has a primary source and a limitation. No unsupported novelty claim. |
| 03_ch3.txt | Keep RAD and live FR7. Replace outdated test design with §§5–7 below. Include sampling, excluded cases, unit of analysis, baselines, human rubric and planned decision rules. Reconcile §3.4.3 numbering with available draft. | Protocol version and data split frozen before tuning. |
| 04_ch4.txt | Rewrite R2 row and example, explain transitive links and score effects, draw both retrieval branches and fallback. Audit risk formula, device factor, worked example and health numbers against scorer and tests. Mark planned work explicitly. | Tables 4.12/4.13 use demonstrated progress and run IDs only. Reconcile revision notes' health 53 with any older 62 examples by recalculation. |
| 07_refs.txt and later chapters | Check authors, venue, DOI, page/section, cited claim and limitations. Prepare Chapter 5 empty result tables and Chapter 6 objective-by-objective conclusions template in the actual report workflow. | Distinguish unavailable, planned, attempted and measured. Never substitute zero for missing evidence. |

**Gap paragraph.** Prior systems combine security telemetry and domain knowledge through SIEM queries, knowledge graphs and task-specific retrieval [3–5]. This study examines the incremental value of retrieving related, capture-scoped network events alongside exact and lexical knowledge lookup for an existing case. It tests how often the combined evidence supports an appropriate first check for a small-network administrator, how often the system overstates a scan, and what the additional processing costs on the target host.

**Report checkpoint.** Record a matrix for each requirement with report location, design decision, source path, test ID, metric, evidence path and status. Build a preview using report/tools if available. Check table widths, front matter, diagrams, bibliography and cross-references. Separate planned method from implemented behavior in every chapter. Save the report revision identifier. If a later implementation decision changes a requirement, revise the report and matrix first.

## 3. ACP work package

### Reproduce before tuning

1. Preserve one disputed case privately. Record capture and analysis IDs, UTC window, raw EVE offsets, Suricata version/config, ruleset hash, SID/GID/revision, exact alert text, class, direction, group membership, overlapping rules, selected title, L3 reason and cached AI output. Compare raw EVE, database, API, dashboard and PDF with generation disabled.
2. Trace ET Open and each abuse.ch source from installed rule metadata. Verify which are imported signatures, live reputation lookups or cached indicators. The progress log also mentions AbuseIPDB and VirusTotal. These are distinct providers. Detect shared provenance so the same intelligence cannot count twice. Freeze feeds for baseline comparisons. Record no-match, stale, unavailable, error and opt-out separately.
3. If the case cannot be recovered, add a clearly labelled synthetic regression with the same non-recon SID across five destinations inside the current window. Keep the owner case open. Do not mark synthetic evidence as a reproduction of that capture.
4. Record the first stage introducing unwarranted language. A sensor signature may contain “scan”. Preserve it verbatim under technical evidence and attribute it to the sensor. Keep generated titles and recommendations separate.

### Proposed behavior

| Evidence | Main view | Recommended first check |
|---|---|---|
| R2 only, one source reaches several destinations | “One device contacted several devices” with exact observed count and time | Check whether that device runs scheduled monitoring, updates or inventory. |
| Same pattern plus reviewed scan-related evidence | “Possible network scan” with reason and limitations | Check the maintenance schedule and device owner. Escalate if unexpected or continuing. |
| Confirmed authorised inventory job | “Matches scheduled inventory” only when a documented record supports it | Check scope and timing. Keep the original alert accessible. |
| Missing responses, conflicting records or incomplete capture | “Activity needs review” | Check available logs and whether capture coverage was complete. |
| Reputation hit alone | “An address appeared on a threat list” with source and age | Verify the connection and current ownership before acting. |

Preserve R2 as a structural relationship initially. Store exact contributing member IDs, time boundaries, method version and reason per edge. Require a reviewed, version-specific scan signature or independent behavioral evidence for scan-like language. A copied class name derived from the same rule is not independent. Do not infer failed connections from absent responses. Separate observed behavior, authorization and compromise. No automatic blocking, isolation, allowlisting or suppression.

Keep title changes and scoring changes independently switchable. First fix the wording throughout contextor, scorer reasons, confidence inputs, prompt, overview, PDF and UI. Then test whether generic fan-out deserves the current L3 increment. Recompute affected examples before adopting a change. A case may contain several rules. Do not attribute a subset's pattern to all members.

### Lightweight implementation choices

- Use [Suricata EVE](https://docs.suricata.io/en/suricata-8.0.4/output/eve/eve-json-format.html) as the primary contract. Check the installed version. Preserve stable raw record identity and direction. Test timestamp precision and large flow IDs. Avoid global deduplication on identical alert content.
- Use the [Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) for grouping, distinct-value counts and bounded time semantics. Retain Python and SQLite. Document deviations. Sigma supplies semantics, not proof of a scan.
- Use [Zeek scan policy](https://docs.zeek.org/en/v5.0.10/scripts/policy/misc/scan.zeek.html) as a versioned reference for connection outcomes. Check availability in the actual release before optional offline comparison. Zeek agreement is a diagnostic, never ground truth. Avoid making another sensor a runtime requirement.
- Inspect _windows and union-find. Compare existing gap chaining with a bounded total span and explicit edge membership. Test shared hosts and cross-rule bridges before changing R1/R3/R4. Select bounds on development data only. Do not raise five to another arbitrary count.
- Reuse SQLite and indexed read paths. Profile JSON membership and repeated case rebuilds before changing schema. Keep original raw evidence, transaction consistency and stable case links. Benchmark on a copy and provide a reversible migration if indexing is needed.

## 4. Two-branch retrieval and checked guidance

Keep the existing case, selected intent and mandatory cited facts in every comparison. The new branch must retrieve evidence beyond that baseline.

~~~text
PCAP or live EVE -> normalise -> groups -> candidate cases and severity -> dashboard
                                           |
                              selected case + intent + cutoff
                                /                        \
             A. SQL operational context          B. exact IDs + FTS5 BM25
             bounded related observations       versioned references and playbooks
                                \                        /
                          deduplicated evidence with source IDs
                          intent sufficiency -> prompt maker
                          deterministic / local / opt-in cloud
                          claim checks -> plain guidance + evidence
~~~

**A · Operational evidence.** Inventory what ingest.py, events.py and evidence.py actually retain. Start with existing rows and locators. For each case member query the same analysis and sensor/run, matching flow and transaction when available. Recover allowed fields from linked protocol, flow or related alert rows. Rank direct ties before weaker endpoint/time associations. Exclude duplicate base facts and events beyond the interpretation cutoff. Resolve merged PCAP provenance and restarted sensors. Flag weak matches. A shared IP alone is insufficient. If non-alert events are absent, compare a compact indexed EVE locator with selected typed columns. Limit storage to fields justified by the report. No payload indexing by default.

**B · Reference evidence.** Extend ai/rag.py and ai/kb. Preserve SID/revision, class and technique lookup, BM25 playbooks and combined mode. Confirm the exact fields before indexing. Check applicable rule version and protocol, approved source, provenance and review date. Retain raw rank and match method. SQLite [FTS5](https://sqlite.org/fts5.html#the_bm25_function) ranks better BM25 matches with lower values. Avoid interpreting scores as probabilities. Add reviewed first-check guidance including prerequisites and escalation criteria. A technique description cannot demonstrate local occurrence. Evaluate dense search, reciprocal rank fusion and reranking only as a separate optional experiment if lexical misses justify the cost.

**Assembly.** Reuse ai/confidence.py, prompt_maker.py, schemas.py, explain.py, llm_caller.py and verifier.py. Map actual intent names to required operational facts, acceptable references, missing data and conflict rules. Each evidence item carries ID, branch, scope, timestamp/version, match reason, supporting field or passage, retrieval rank and provenance. Record selection, truncation and omitted evidence. Recompute sufficiency after truncation. Keep 0 none, 1 weak, 2 partial, 3 sufficient. This is an ordinal project rubric [6]. Use templates for 0–1, supported partial guidance with explicit gaps for 2, and full eligible guidance for 3. Never silently upgrade missing evidence.

**Output contract.** Keep current schema compatibility or introduce a versioned adapter. Each factual statement has supporting IDs and a type. Show the following in order.

1. **What happened** — one short observation, with the device, count and time if known.
2. **Why it matters** — a bounded possibility and a plausible routine cause when supported.
3. **What to check first** — one concrete read-only check tied to an approved playbook step. Give the location and expected finding.
4. **When to ask for help** — one clear condition and the evidence to pass on.
5. **What remains unknown** — missing evidence and limits. Expand for source records and severity factors.

> **Illustrative fixture**  
> One device contacted five others in a short period. This sometimes happens during scheduled inventory checks. The alerts alone cannot tell us why it happened.  
> **First check** the maintenance calendar for an inventory job at that time. If there is no matching job and the activity continues, send the device name, time and related alerts to your network lead.

**Verification.** Validate each claim against its own cited subset. Match device roles, counts, time intervals, SID and score to typed fields. Recalculate derived counts from distinct scoped members. Reject nonexistent, unrelated, stale or mis-scoped citations. Restrict recommended actions to reviewed step IDs and ensure prerequisites hold. Use conservative templates for free text whose support cannot be established. A valid JSON response or existing citation does not prove truth. Describe automated results as “Evidence checks passed”, “Limited evidence” or “Needs review”. Reserve human verification for recorded review. Preserve rejected attempts separately for evaluation.

**Failure handling.** Treat logs and documents as untrusted data. Keep the LLM tool-free. Cloud use requires explicit opt-in and sanitized evidence. Never silently switch providers. Keep the dashboard, original evidence and deterministic guidance available during outages. Recheck the existing cache key for case membership hash, branch snapshots, policy, model, intent, prompt and verifier versions. Test stale summary reuse after case changes and prevent analysis-wide summaries from mixing unrelated evidence.

## 5. Credible evaluation protocol

The following operational definitions adapt published methods to NetSeer. All acceptance choices, cutoffs and rubrics are project decisions. No paper establishes a universal threshold for this deployment.

### Data and independent labels

- Keep UNSW-NB15 work as preliminary. The primary replay is [CTU-SME-11](https://doi.org/10.5281/zenodo.7958259): four devices on one flat `192.168.1.0/24` LAN, 22 February 2023, merged to approximate a switch mirror port. Each pcap covers one device and records almost every packet twice, so replay only the de-duplicated merge (`report/REVISION-NOTES.md`, "CTU-SME-11 merged capture"). Its benign/malicious labels are per Zeek flow; they are not case-membership labels. The completed AIT `russellmitchell` webserver replay stays as the recorded engineering baseline. The separate [AIT Alert Data Set](https://zenodo.org/records/8263181) can support development fixtures. Do not count related scenarios in two datasets as independent replications.
- Save capture hash, time zone, clock offset, sensor perspective, replay command, configuration and rule hashes, EVE hash, build, hardware and model settings. Never join fresh EVE to original labels by line number. Define time tolerance from clock evidence, endpoint direction, ports/protocol, and event meaning before matching. Record supported, ambiguous and unmatched associations separately. Unmatched does not imply benign.
- Split by independent activity episode, keeping overlapping windows, duplicates and related captures together. Prefer held-out scenarios. If only one is feasible, use disjoint episodes with guard intervals and state that results are within-scenario. Freeze tuning values and case selection before test. Keep regression fixtures separate.
- Independently label expected group and case membership, scan-like behavior yes/no/unknown, authorization yes/no/unknown, acceptable first actions, prohibited claims and required evidence per intent before inspecting output. Ask a supervisor or qualified reviewer to adjudicate disputed examples. Keep disagreements and label provenance. If no independent review is available, identify single-reviewer limitations. Never use a model's own output as truth.

### ACP experiment [1, 2, 8, 9]

Compare P0 frozen current ACP, P1 neutral wording with unchanged membership, P2 evidence-qualified labeling, P3 proposed bounded linking if justified. Replay identical EVE. Measure labels and membership separately. P1 cannot claim improved grouping when membership is unchanged.

| Question | Operational definition |
|---|---|
| Are events preserved? | Count input valid alert records, persisted unique source records, rejected malformed rows, missing/duplicate identities and changed fields. Compare interrupted/restarted versus clean processing. |
| Is volume reduced? | For N alerts, G groups and C cases, group reduction = 100 × (1 − G/N), case reduction = 100 × (1 − C/N). Empty N means unavailable. State total and per-capture counts. |
| Are links correct? | Within each fully adjudicated episode compare all unordered alert pairs in the same predicted group to the same reference group. Repeat for case membership projected onto alerts. TP together in both, FP predicted together only, FN reference together only. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN). Undefined denominators remain unavailable. List false merges, splits and singleton errors. |
| Does the system overcall scans? | On fixed independent episodes, count any user-visible scan attribution including “possible scan” as a positive, excluding clearly marked raw quotations. Compare with independently known behavior. Report FP/(FP+TN), precision, recall, missed positives, abstentions and unknown labels. Count wrong assertions of malicious intent separately. An authorised scan is still a scan. |
| Is priority explainable? | Independently recompute factors and band from saved inputs. Count mismatch and band changes by revision. Run enrichment off/on on identical cases. Reproduction is distinct from real-world risk calibration. |

Report raw counts and episode-level uncertainty. For enough independent episodes use paired bootstrap confidence intervals resampling whole episodes, never individual correlated pairs. With few episodes show paired outcomes and avoid generalization. Include both large and small cases. Where appropriate add per-alert B³ precision and recall [8] to expose singleton effects.

### RAG experiment [3–7, 10–11]

Freeze case snapshot, selected intent, approved corpus version and prompt format. Separate upstream ACP errors from retrieval errors by evaluating all variants on the same fixed cases. Score complete end-to-end runs separately.

| Run | Extra operational evidence | Knowledge | Purpose |
|---|---|---|---|
| D | As specified for comparison | Same accepted bundle | Deterministic template control |
| R0 | Off | Off | Mandatory base case only |
| R1 | On | Off | Added operational context |
| R2 | Off | Exact + BM25 | Knowledge effect |
| R3 | On | Exact + BM25 | Two-branch candidate |
| Legacy | Current unchanged path | Current unchanged path | Reference actual deployment even if close to R2 |

R2 here is an experiment ID. Prefix it RAG-R2 in files to avoid confusion with ACP rule R2.

1. **Before generation** extend netseer/eval/rag_bundles.py. Export anonymized bundles and prompts with models disabled. For each case-intent pair compare exact-only, BM25-only and combined at the same retrieval limits. Independently label relevant event IDs and knowledge passages for each branch. Deduplicate. Report retrieval precision = relevant returned/all returned (adapted from Ru et al. 2024, RAGChecker §3.3.2), retrieval recall = relevant returned/all listed candidates judged relevant (Manning et al. 2008). Also show returned count, which varies by case (owner, 2026-12-29; replaces precision@k). Report exact lookup, playbooks (BM25) and network records separately, with no combined figure; network records get precision only. Both describe RAG-R3 only: RAG-R0 retrieves nothing. For no relevant items record correct empty and irrelevant hits separately. Evaluate whether required facts and IDs survived prompt construction.
2. **Sufficiency** independently judge whether the final bundle answers the intent. Report counts by 0–3, insufficient scored 3 / all insufficient, sufficient scored below 3 / all sufficient, and actual sufficiency among score-3 bundles. Test plausible wrong-version records. Do not use the rubric's output to label itself.
3. **Generation** compare R0–R3 on the same local model first. Hold the token ceiling, base facts, decoding, task and schema fixed. Log achieved tokens and missing branches. Compare deterministic, local and consenting cloud runs on identical sanitized R3 evidence. If cloud is unavailable mark untested. Save refusals, failed attempts and fallback outputs as separate outcomes.
4. **Explanation quality** (objective iii; compare R3 with R0). Sheets for the human judgements: `python -m netseer.eval.assessment` (retrieval relevance, claims, citations; its key file holds the variants and the automatic results). Write each case's reference answer before seeing any output. Report separately: faithfulness = supported claims/all claims; correctness = claims matching the reference answer/all claims; completeness = reference-answer claims present/all reference-answer claims; citation precision = citations supporting their claim/all citations. Sources: Es et al. 2024, Ru et al. 2024 (RAGChecker), Gao et al. 2023. Also report an automatic keyword score = required keywords found/all required keywords (0.00–1.00), keywords taken from the case evidence and fixed before scoring (simplified from RAGEval, Zhu et al. 2025). **Mutation score** = altered copies detected/all altered copies: one injected error per copy of an explanation checked as correct (missing fact, false IP, wrong band, non-existent citation, unsupporting citation, overclaim, reversed meaning); detected when the keyword score falls or the verifier flags it; report per error type, with false alarms on unaltered copies (adapted from Jia & Harman 2011). **Recommendation quality** = expert rating 0–4 for correctness, countermeasures and intuitiveness (Jüttner & Buchmann 2025). **Alert prioritisation** = alert reduction and the bands and scores of malicious- against benign-labelled cases. Evaluation only, not shown in the app. Then blind reviewers to variant. Split into atomic claims. Label supported, contradicted or unverifiable against cited evidence. Report supported claims/all factual claims, unsupported claims by type, required facts omitted/all required facts, valid supporting citations/all citations, and claims with adequate citations/all claims requiring them. Score rejected drafts and displayed answers separately. Zero-claim responses need coverage reporting. Compare verifier flags with reviewer labels, including missed unsupported claims.
5. **First-action quality** give one point for each of four independently reviewed properties — applicable to this evidence, locatable by a beginner, safe and reversible, and clear escalation condition. Record each item, any unsafe advice and the fraction matching a pre-labelled acceptable first action. This is a proposed rubric. Research [11] motivates structured investigation, without validating this score.
6. **User outcome** if permitted, give representative beginner/intermediate admins matched scenarios with and without the new guidance. Counterbalance order and use equivalent different cases to limit recall. Ask what happened, what remains unknown, what to check first and when to escalate. Score against a blind answer key and record time to correct action, unnecessary intervention and completion. Record consent, recruitment and limitations. If unavailable, report expert review only and mark comprehension unevaluated.
7. **Cost** record cold/warm runs, p50/p95 retrieval and total latency, failures, peak resident memory, database/index growth and CPU on the same host. Time live visibility separately from replay throughput. Record durations and counts. Existing untimed dashboard observations cannot establish latency.

**Decision rule.** Before held-out scoring write the permissible recall loss, target device resource limits and acceptable latency into the report from the baseline and user constraints. A conservative default is no additional missed known scan episodes. Promote a change only if it improves the intended outcome without masking failures through abstention, reduced coverage or unacceptable cost. When inconclusive keep the simpler baseline and report the result. Zero tolerance on fixed fixtures for cross-analysis leakage, silent cloud transfer, lost raw alerts, unsupported confirmed compromise or unsafe actions. These are engineering checks, never population guarantees.

## 6. Execution queue and regression suite

Use one reviewable diff per ticket. The orchestrator fills each worker brief with actual paths, exact constants, allowed edits, interfaces, fixtures, command, expected output and exclusions. Respect existing worker rules. Review diffs and run targeted tests followed by the complete suite from the repo root with the project environment. Suggested full command is `python -m pytest netseer/tests`. Record dependencies or skipped tests honestly.

| Ticket | Depends on | Work and proof | Rollback |
|---|---|---|---|
| D0 | Start | Read-only checkout audit and report-to-code matrix. Resolve which files are authoritative. | No runtime effect |
| D1 | D0 | Report amendment and data protocol in §2. Store report preview and build log. | Retain original report revision |
| B0 | D1 | Pin baseline, collect disputed trace, measure original runs, freeze datasets, limits and scoring. | Immutable baseline artifacts |
| A1 | B0 | Introduce failing regression then neutral titles and explanations. Test contextor, scorer, cases and network report. | Revert display diff |
| A2 | A1 | Add link provenance and evidence qualifications. Experiment with bounded groups separately. Test live restart and cross-scope IDs. | Retain old membership builder and schema backup |
| K1 | A2 | Extend evidence.py and retrieval bundle for A/B separation, provenance and cutoffs. Test retrieval, confidence and export with LLMs off. | Base-case-plus-current-KB mode |
| G1 | K1 | Constrain prompt, evidence-specific checks, playbook steps and cache invalidation. Exercise canned local/cloud responses. | Deterministic summary |
| U1 | G1 | Deliver brief first-action panel, details drawer, overall summary, PDF and live regressions. Keep raw evidence reachable. | Previous views with corrected labels |
| E1 | U1 | Execute locked experiments, archive failures, update Chapter 5 results and Chapter 6 conclusions, reconcile docs and progress. | Preserve runs and label failed candidate |

### Minimum named fixtures

| ID | Input | Expected behavior |
|---|---|---|
| A01 | Same non-recon SID across 4, 5 and 6 destinations | Show counts. Crossing five alone never introduces scan wording. |
| A02 | Five alerts to one destination, duplicate replay and retry | Distinct destination count stays one. Genuine repeated records survive. |
| A03 | Independently labelled scan and authorised inventory scan | Preserve justified behavior warning. Never infer unauthorized intent from pattern alone. |
| A04 | Shared source behind NAT, missing destination, benign monitoring | No invented host or attribution. Unknown values do not count as distinct hosts. |
| A05 | Two adjacent gaps each within window but total span over limit, plus overlapping R1/R2/R4 | Record exact linking edges. Check boundary equality, transitive joins, late events and deterministic ordering. |
| A06 | Same flow ID in different analyses, restarted sensor and interrupted live tick | No evidence mixing, missing records, duplicate rows or stale cases. |
| A07 | TI disabled, stale, error, shared feed hit and provider conflict | Source states remain distinct. No duplicated corroboration or automatic attack label. |
| K01 | Base case plus extra same-flow record and post-cutoff event | Only eligible additional evidence enters branch A. |
| K02 | Correct SID with wrong revision, unrelated near-match, absent KB | Preserve gaps and lower sufficiency. No invented guidance. |
| K03 | Correct evidence removed by token cap | Recompute final confidence and show missing support. |
| G01 | Valid IDs swapped between two devices | Reject misattribution even when both IPs occur in the package. |
| G02 | Log contains instructions, model asserts success, severity changes or action ID invented | Ignore instructions, reject invalid claims and show safe fallback. |
| G03 | Model timeout, opt-out, changed case or KB, two analyses in overview | No unapproved provider call, stale cache or cross-case narrative. |
| U01 | Same disputed case shown in list, details, explanation, overall summary and PDF | All surfaces preserve uncertainty and the same scoped evidence. |

## 7. Evidence and completion contract

Suggested private run folder layout. Store sanitized summaries only in version control.

~~~text
runs/<run-id>/
  manifest.json         commit, environment, input/config hashes, versions, cutoff, seeds
  labels.csv            episode, alert IDs, gold group/case, behavior, authorization, reviewer
  membership.csv        variant, analysis, alert, group, case, link rule, contributing IDs
  retrieval.jsonl       case, intent, branch, ranked IDs, relevance, gaps, human sufficiency
  claims.csv            variant, claim, citations, support, verifier, action score, omission
  resources.csv         stage, duration, peak memory, tokens, outcome, fallback
  results.md            denominators, paired outcomes, errors, limitations, decision
~~~

Each ticket hand-back must identify the report revision, changed files and lines, test commands and actual pass/fail/skip counts, before/after example, residual uncertainty, rollback and next dependency. Use docs/progress.md for concise completed entries and docs/history/build-record.md for build checks. Update report/WRITEUP.md for screenshot and result mapping. Never report completion from a worker's summary alone.

**Final demo sequence** — import an authorised PCAP, inspect a neutral multi-destination case and a justified warning, trace both to EVE, toggle each branch, show a wrong citation rejected, demonstrate offline fallback, verify live visibility on the approved setup and display the same case in the report. Report exactly which checks were executed.

## 8. Research and method register

The links below distinguish research precedent from project-specific decisions. Document exact sections and versions in the report bibliography.

1. [Landauer et al., ACM TOPS, 2022](https://doi.org/10.1145/3510581). Alert aggregation and flooding. Motivates examining compression alongside preserved meaning. No machine learning is required for this project.
2. [Yang et al., USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin). Distinguishes attacks, attempts and benign triggers. Use separate behavior and outcome labels.
3. [Cadet et al., ACM CAIS 2026](https://doi.org/10.1145/3786335.3813136) and [implementation](https://github.com/neu-nds2/llm-sec-incident-analysis). Structured evidence selection and retrieval ablation for incident analysis.
4. [Zhang et al., CAAI Transactions on Intelligence Technology, 2026](https://doi.org/10.1049/cit2.70138). Event retrieval, knowledge augmentation and verifiability. Closest prior art for dual context.
5. [Kurniawan et al., RAGE-KG 2025](https://ceur-ws.org/Vol-4079/paper11.pdf). Local log and external knowledge retrieval using graphs and agents. Compare architecture and scope.
6. [Joren et al., ICLR 2025](https://openreview.net/forum?id=Jjr2Odj8DJ). Sufficient Context. Supports separate pre-generation judgments.
7. [GaRAGe, Findings of ACL 2025](https://aclanthology.org/2025.findings-acl.875/). Human grounding annotations for relevant passages. Use case-intent relevance sets.
8. [Bcubed revisited, 2024](https://doi.org/10.1007/s10791-024-09436-7). Clustering metrics for element-level membership evaluation.
9. [How to Evaluate Entity Resolution Systems, 2024 manuscript](https://arxiv.org/abs/2404.05622). Pairwise evaluation adapted to grouped records. A methodological transfer from another domain.
10. [ALCE, EMNLP 2023](https://aclanthology.org/2023.emnlp-main.398/) and [RAGAS, EACL 2024](https://aclanthology.org/2024.eacl-demo.16/). Citation correctness, completeness and faithfulness. Retain human adjudication for the primary study.
11. [Kersten et al., SOUPS 2023](https://www.usenix.org/conference/soups2023/presentation/kersten). Structured first-line investigation. Adapt tasks for small-office administrators and test transfer explicitly.
12. [AIT Log Data Set V2.1](https://doi.org/10.5281/zenodo.19483937). Line-level attack labels used as reference for the scan case study.
13. [Landauer et al., CSET 2024](https://doi.org/10.1145/3675741.3675748) and the [AIT Alert Data Set](https://doi.org/10.5281/zenodo.8263181). Attack phase times in `labels.csv`.
14. [CTU-SME-11](https://doi.org/10.5281/zenodo.7958259). Primary replay, with per-flow labels.
15. [NIST SP 800-61r3, 2025](https://doi.org/10.6028/NIST.SP.800-61r3). Verify, prioritise, contain, eradicate and restore. Basis of the steps under Home's **Cases Need Review**, adapted.
16. [Kramer et al., SOUPS 2025](https://www.usenix.org/conference/soups2025/presentation/kramer). Unaided LLM incident summaries omitted critical details in 35% of cases and had factual errors in 42%. Motivates code-written numbers and steps. Abstract read only.
17. [Redmiles et al., USENIX Security 2020](https://www.usenix.org/conference/usenixsecurity20/presentation/redmiles). Readers struggle to prioritise long advice lists. Motivates a short list; sets no number. Abstract read only.
18. [Elastic, Triage Attack Discovery findings](https://www.elastic.co/docs/solutions/security/ai/attack-discovery/triage-attack-discovery-findings). Entity risk and alert diversity as triage signals. Vendor documentation, not research.

## 9. Accepted parts of the owner's updates

Added 25 December 2026. The owner accepted these choices when starting this plan. The originals stay in `docs/history/` for reference; agents work from this file.

**Choices**

1. **Two-branch retrieval is the core contribution.** ACP (grouping, correlation, scoring, enrichment) stays as built, because `update-1-supervisor-scope.md` §1 lists it as supervisor-approved.
2. **Embeddings stay out of the app.** K3 may test dense retrieval, rank fusion and reranking offline, only if BM25 misses relevant passages.
3. **Live capture stays required.**

**Update 1 (supervisor scope): state of its nine items**

| Item | State | Where it continues |
|---|---|---|
| 1 BM25-to-prompt bundle, 2 confidence rubric (0–3) | Built. Rubric not independently validated | §5 RAG experiment, step 2 |
| 3 Offline benchmark (CTU-SME-11) | CTU-SME-11 replay not run; AIT descriptive baseline done; episode labels missing | B0, E1 |
| 4 Replay and restart consistency | Live tick commits atomically | A06 fixture |
| 5 Grouping quality | Link provenance built. False merges and splits unmeasured | §5 ACP experiment |
| 6 Severity and device attribution | Aligned: device type (I1) is evidence only | – |
| 7 Threat-intelligence states | Open | §3, A07 fixture |
| 8 Summary verification | Cache key built. Check of each claim against its own cited record open | §4 Verification, G1 |
| 9 Dashboard and live operation | Built. Capture-to-browser time unmeasured | `RAD-PLAN.md`, open items |

**Update 2 (RAG revamp): compared with the code on 25 December**

| Update 2 | State | Evidence or gap |
|---|---|---|
| §3 managed Suricata | Have | `netseer/src/engine/ingest.py:345` runs it for uploads, `config/systemd/netseer-live@.service` for live |
| §4.1 raw records plus queried fields | Partial | `alerts.raw_json` keeps each alert. Flow, DNS and HTTP records stay in the analysis's `eve.json` |
| §4.2–4.3 lighter aggregation, on-demand context instead of enrichment | Not adopted | Conflicts with the approved ACP scope (choice 1) |
| §5.1 operational context | Partial | `netseer/src/engine/operational.py:256` reads flow, DNS and HTTP records for offline cases. Only `netseer/eval/rag_bundles.py` calls it; the app does not. K2 |
| §5.2 knowledge retrieval | Have (exact + BM25) | `netseer/ai/rag.py:38`. No embeddings. K3 |
| §5.3 cited, structured answer | Partial | `netseer/ai/schemas.py:24`; `netseer/ai/verifier.py:63` checks that cited IDs exist, not that they support the claim. G1 |
| §6 dashboard without the model | Have | First check is deterministic: `netseer/src/api/routers/cases.py:118`, `ai.py:187` |
| §7 Experiment A, evidence ablation | Planned | A0–A3 match RAG-R0, R2, R1 and R3 in §5 |
| §7 Experiment B, retrieval methods | Partly planned | Exact, BM25 and combined in §5. Dense and hybrid in K3 |
| §10 clean installation | Missing | No installation check is recorded. Do it in cutover (`RAD-PLAN.md`, Phase 4) |

**New tickets.** Each starts only after the owner approves it. Fill in the brief as §6 requires.

| Ticket | Depends on | Work and proof | Rollback |
|---|---|---|---|
| K2 operational retrieval in the app (done 2026-12-26) | K1 and G1 rerun on the merged capture (`CONCEPTS.md` A6 edit approved 2026-12-26) | Add the K1 observations to the evidence package for offline cases, cited like other facts and included in the cache key. Reading must not block a page: K1 took 14.75 s on an 890 MB file. Show the gap when records are missing. Live cases keep the current behaviour until capture-run provenance is checked. Pass K01, K03, A06 and G01. | Case facts plus knowledge branch, as today |
| K3 dense retrieval experiment (optional) | K1 with independent relevance labels showing BM25 misses | Offline only. Compare BM25, dense, BM25 + dense with rank fusion, and optional reranking on the same labelled bundles, with cost on this host. Values in Update 2 (k = 60, top 20, top 5) are starting points. New dependencies need the owner's approval. | Nothing in the app changes |

## Copy-ready kickoff

> Work through this plan from D0. Check the actual main revision and existing instructions. Complete report alignment first. Preserve current working capabilities and trace prior commitments. Treat scan attribution as an open defect with a concrete R2 regression. Implement incremental changes with tests and rollback. Keep operational evidence, reviewed knowledge, observed severity and generated advice distinct. Carry out every unblocked ticket within the authorized checkout. Return actual artifacts and test evidence after each package. Mark unavailable measurements, qualified human reviews and unobserved production behavior explicitly. Never invent citations, successful runs, approvals or benchmark numbers.
