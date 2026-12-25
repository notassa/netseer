# FYP2 Report — Revision Notes

Output: `report/FYP2-Report-revised.docx` and `report/FYP2-Report-revised.pdf`.
The original `FYP2-Report.pdf` is unchanged.

## Revision 3 · Report-first baseline and protocol RF-1 (2026-12-24)

Report source is `report/src/`. The implementation baseline is `c2f248b`; the plan's `1ff0573` is eight commits earlier. At intake, `docs/UPDATE.md` (both versions are now in `docs/history/`), `dump.md` and `netseer/web/templates/ai.html` had local edits. The report-first plan and `report/references/` were untracked. The working-tree UPDATE is a broader RAG revamp proposal. The committed UPDATE records the earlier supervisor-scope list. Use that list as project context and `docs/CONCEPTS.md` A1–A17 as the implementation spec. Approval of changes to those requirements needs its own record. Neither `chapter2and3.pdf` nor `reportfixes.pdf` was found in this checkout.

The baseline used Python 3.12.3, SQLite 3.45.1 with FTS5 and Suricata 8.0.7. The measured 358-test baseline applies to the working tree, including the existing AI template capitalisation change. Network health and I1 scoring references in Revision 2 below are historical. The current worked example uses `P(d)` of 0.216 and 0.494. Windows Word finalisation and missing screenshots remain open. Report results from separate runs retain their run context. RF-1 defines prospective methods. The AIT capture list, time alignment, scoring limits and independent labels still need to be frozen before tuning.

### B0 repeated on the merged capture (2026-12-25)

**This is the current baseline.** The owner chose the merged webserver capture, `log.pcap` in `~/netseer-data/ait-webserver/logs/suricata/`, as the RF-1 dataset. It holds 2,364,461 packets from 2022-01-20 13:17:28.097486 to 2022-01-25 06:56:56.499919 UTC, the sum of the two rotations (2,065,276 + 299,185). `RUSSEL merged` (analysis 18) contains it. `RUSSEL` (analysis 15) and every other AIT measurement in this file, including K1, G1, A2 and E1, use the first rotation only.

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
| §1.5 objectives i–iii | Small-office administrator tasks define the three objectives. §3.4 separates label investigation, engineering checks and evaluated outcomes. | Chapter 5 records evidence by run and Chapter 6 assesses each objective. | Protocol defined, results pending |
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

### K1 · Offline retrieval candidate

The candidate pairs one offline case with a caller-supplied single-run EVE snapshot. It verifies that each eligible representative alert appears once as the same raw record. Additional observations require a matching flow ID, TCP or UDP protocol and endpoint tuple. DNS and HTTP also require a matching transaction ID. The case's last alert sets the cutoff. For flows, the recorded flow end determines whether the observation fits. The evaluator streams the snapshot once and emits up to five distinct observations with the snapshot digest, source line, anchor lines and case scope. It sends typed observations into the prompt and retains source locators in the private evidence export.

The pinned RUSSEL replay case 1 and the “What should I do now?” intent exported five flow observations and retained all 19 mandatory facts. Exact, BM25 and combined retrieval returned 4, 2 and 6 reference items respectively. The six baseline export files matched byte for byte before and after this change. The candidate file digest matched the pinned EVE digest. This single invocation scanned 1,315,712 lines and 889,755,990 bytes, took 14.75 s end to end, and reached 51,924 KiB peak RSS. It includes all three exports and excludes model generation. Private artifacts and the verification script are under `~/netseer-data/evidence/report-first/k1.2JUvrq/`.

The rule KB stores SID without revision. Candidate exports expose that gap and keep the original rubric labeled as knowledge coverage. Capture locators establish where an observation came from. Independent relevance, revision-qualified guidance, token-budget sufficiency and live-run provenance remain open.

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

Start with the private `b0/clock-review/REVIEWER.md` and its episode worksheet. The eligibility decision comes before held-out execution. If eligible independent episodes remain unavailable, retain the descriptive ACP replay and report any separately reviewed development guidance as such. The architecture proposals in `docs/history/update-2-rag-revamp-brief.md` require a separate decision and are outside E1.

### E1 · Development guidance pilot and live coverage

The development pilot pairs the pinned RUSSEL TCP case with the separate SSDP discovery capture. Use the same intent, local model, response schema, generation settings and context ceiling for the base and evidence-bearing calls. The base request has mandatory facts and the case-alert check. The full request also has admitted operational observations and retrieved references, with the linked check available when an observation is admitted. A deterministic result on the full bundle is the control. The comparison measures the combined change in available evidence and steps. Independent review of the shuffled output cards is needed to judge first-action quality.

The verifier accepted both full-bundle selections from local `llama3.2:3b`. The RUSSEL request included five observations and six reference passages. The SSDP request included one observation and zero reference passages. Both base-only replies selected an unavailable step and fell back. All three displayed checks and escalation instructions matched within each case. The four calls took 27.63–89.49 s while other verification work ran. This range describes the pilot and provides no stage limit or p95 estimate. Keep the deterministic first check as the default. The private run folder `~/netseer-data/evidence/report-first/e1/pilot.3hg4VT/` contains the source evidence, six shuffled cards, a blank scoring sheet, and a separate variant key.

For the live check, feed recorded TCP/HTTP and UDP/DNS EVE into the normal live tailer in separate isolated sessions. Each first tick consumed a flow and application record without creating a case. Each second tick consumed one alert, retained its raw record and created a case in that session. Each repeat tick consumed zero records. The shared case-alert check is available for live cases. The richer K1/G1 exporter refused both live cases under its offline-only provenance rule. The check starts at EVE and leaves link-to-dashboard timing open for the physical mirror test.

The stored physical mirror session (analysis 14) used the expected mirror and LAN interfaces and retained TCP, UDP, ICMP and IPv6 ICMP flow records. NetSeer reported 422,638 packets, 11,853 alerts and 36 cases. The committed EVE offset matched the stored file size. One case alert matched an EVE line exactly and appeared in the Chromium raw-alert drawer on a cleaned copy. Chromium also displayed the first check in Case Detail and AI.

A fresh physical mirror session (analysis 16) recorded a 561-packet rise in the NIC receive counter over a 90.05 s observation. Suricata wrote UDP flow and mDNS records, ARP and two alerts in that window. The database gained one alert and one case during the window. One-second polling observed the alert in a committed case 15.0 s after first seeing its EVE record. A second 65.06 s observation recorded 177 additional packets in NetSeer and one alert took 16.01 s from observed EVE to a committed case link. Neither window recorded a TCP flow. Chromium displayed the new case, its raw alert and the shared first check on a cleaned copy. These timings cover EVE observation to committed case membership. Capture-to-browser latency still requires a signed-in browser measurement on the serving session.

For live feature parity, keep the shared first check as the default. Before enabling richer live guidance, qualify observations against a bounded snapshot of committed records from the same capture run. Check the analysis, case membership, flow and transaction anchors, and cutoff at generation and display. On rotation, restart or an evidence change, reject stale or unverified observations and fall back to the case-alert check. Check two sessions, delayed records and partial writes on isolated data first. Then use ordinary authorized traffic on the mirror port to verify packet counts, a known safe alert path, and time to dashboard visibility.

### Pre-expert walkthrough


The expert worksheet uses the SSDP discovery capture and one of six AIT HTTP transactions with exact UTC-second Apache and EVE associations. All six HTTP examples connect to checksum alerts in the same broad case. The AIT exercise asks for a scoped judgment about one flow. It is a development review sample. Membership labels and recall remain pending. The [facilitator guide](../forme/Facilitator%20guide.md) and [readiness notes](../forme/Readiness%20and%20scope.md) record the browser rehearsal, the real-capture verifier gap and the remaining hardware check.

### Owner-reported SSDP case (2026-12-24)

The owner identified the laptop and router and reported ordinary browsing at the time. The stored capture contained 16 unicast SSDP discovery requests from one laptop to one router. All used the UPnP discovery method and search headers. Five packets matched ET Open SID 2019102 rev. 1 in EVE. The capture did not identify the sending application or show a response on the checked SSDP path. This trace provides no packet evidence of a flood or service impact. UPnP supports unicast discovery to a known device. [UPnP Device Architecture §1.2](https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v1.1.pdf#page=37)

The first amplification-scan wording appears in the sensor signature. ACP formed one alert group and applied the `single` case title template, which repeats that signature. R2 did not fire. The cached interpretation turned the `attempted-dos` class into an assertion of intent and suggested blocking if the traffic was confirmed unwanted. The verifier passed the interpretation. Use this as a regression for attributing sensor language, describing observed discovery behavior and avoiding unsupported claims of intent or impact. The private trace records the capture and EVE digests, original records, byte offsets and cached explanation. This case is development evidence and stays outside the AIT holdout.

The targeted correction gives a single-group case matching SID 2019102 on UDP destination port 1900 an observation title. Startup corrects the legacy title. The copied case kept its Medium band, score, group membership and raw evidence. The detail and PDF show the observation title. The case prompt preserves the sensor evidence and asks for read-only checks. The current verifier flags the saved interpretation's unsupported overload claim and blocking advice when opened. The history badge reflects those checks without altering the saved answer. The checks match specific wording patterns. No new model output was generated for this check.

## Revision 2: hybrid risk model, real-time scope, dump.md features
- **§2.3.4 and Table 2.8:** added OWASP Risk Rating Methodology and Munir (2014): the 0–9 factors and severity matrix, the probabilistic union across nodes, and a critique of the alert-share metric. Table 2.9 and §2.3.5 now cite NIST/OWASP/Munir for prioritisation. Table 2.15 has a new Munir limitation row.
- **§4.4.6 rewritten:**
  - Table 4.4 Likelihood Factors (L1–L5)
  - Table 4.5 Impact Factors (I1–I3)
  - impact formula I = I3 × (0.5 + 0.5·A/9)
  - Table 4.6 Risk Band Matrix (Note → Critical)
  - score R
  - device risk P(d) and network health from the probabilistic union
  - alert mix as descriptive only
  - Table 4.7 Worked Example (health = 53, the same numbers as `docs/CONCEPTS.md` A5.6)
- **Renumbered:** later Chapter 4 tables are now 4.8–4.13, and the text references were updated.
- **Real-time scope:**
  - §1.6 now lists both modes, and the abstracts mention them
  - FR7 real-time is a Must
  - Iteration 4 is required
  - §4.3 has a real-time paragraph (stall states, privilege-separated capture, tailer, one record per session)
  - Table 4.1 has a new Live module row
- **dump.md features:** first-launch setup, the two-account cap, logout to the login page, network selection, multi-pcap merge, analyses browser with rename, the 7 device types, NetSeer configuration and the white/black theme. These are reflected in Table 3.1 (now FR1–FR21), §4.4.2, the Table 4.9 database, Table 4.10 pages, §4.8 security and Table 4.11 controls.
- **Hardware (Table 3.4):** 16 GB (up to 24 GB) RAM, 256 GB SATA SSD, two Ethernet interfaces. NFR6 matches.
- **Password length:** 15 characters (NFR3, §4.8).
- **Software (Table 3.5):** added mergecap (Wireshark CLI 4.2).
- **Figure 4.1:** the Scorer box now reads "OWASP factors + 3x3 matrix / device/network risk (union)", and the Input box now covers multiple files and the live SPAN port.
- **Two new screenshot placeholders:** Figure 4.11 First-Launch Setup (`12-setup.png`) and Figure 4.12 Real-Time Mode (`13-network-live.png`).
- **Table 4.12 Development Progress:** now has an Iteration column, and every Status cell is a yellow `FILL: status` for you to complete (Completed / In progress / Planned). The old version claimed modules were complete before anything was built.
- **References added:** Munir (2014), Bradford thesis (hdl 10454/14251), and OWASP Foundation (n.d.) OWASP Risk Rating Methodology.

## Before you submit (must do)
1. **Screenshots (Figures 4.2–4.10).** Save them from the prototype into `docs/screenshots/` using the names in `docs/PROTOTYPE-BRIEF.md` §12, then rebuild (commands below). Until then the figures show yellow placeholder boxes.
2. **Table 4.11 (yellow `FILL` cells).** Enter the real numbers from your demo run: alerts, groups, incidents, reduction %, processing time, LLM time, verifier pass count and test pass count. Edit `report/src/04_ch4.txt`, then rebuild.
3. **Table 4.10 (development progress).** It lists the modules the brief scopes as done. Downgrade anything that isn't actually working by tomorrow ("Completed" → "In progress").
4. **Dates.** The cover month is now **OCTOBER 2026**, and both Date lines are blank for signing. Change `MONTH` in `report/tools/build_report.py` if your faculty wants a different month.
5. **Hardware (Table 3.4).** It keeps the report's 16 GB RAM / 512 GB NVMe, but `dump.md` says 256 GB SATA and 16–24 GB. Make it match the real machine. A second NIC (USB adapter) was added for live mode.
6. **Figure 3.2 and Figure 3.3.** These are unchanged from FYP1. Figure 3.2 still shows tshark and p0f; that's fine as the planned design, but redraw it in draw.io if you'd rather it match the prototype. In Figure 3.4, "Flask" was relabelled "FastAPI" on the image.

## Rebuild
```bash
python report/tools/build_report.py
```
```bash
powershell -NoProfile -ExecutionPolicy Bypass -File report/tools/finalize.ps1
```
The first command writes the .docx from `report/src/*.txt`. The second updates the table of contents and the lists of tables and figures in Word, then exports the PDF. Close the report in Word before running it.

## What changed

### Front matter
- Approval page: the text was a copy of the student declaration; it's now a supervisor certification statement. **Check it against the official UniKL template.**
- Abstrak: "Penjanaan Tambahan Pemulihan" was a mistranslation of RAG → "Penjanaan Diperkaya Dapatan Semula (RAG)".
- Abstract and Abstrak each gained a sentence on the verifier and one on prototype progress.
- Abbreviations: CVSS was truncated; added ASVS, ATT&CK, CSRF, DHCP, FTS, LAN, MAC, NIST, OUI, OWASP, RBAC, SPAN, SUS and XAI.

### Chapter 1
- Grammar fixes: "thhe", "a few of reasons", the informal "it gets worse when you add…".
- §1.3: the hallucination claim now has a citation (Alhuzali, 2025).
- §1.6 Scope: added that live mode is an extension and that external services are optional and opt-in.
- §1.7: qualified the privacy claim, since the cloud LLM, VirusTotal and AbuseIPDB are optional.

### Chapter 2
- §2.4.4 *Interpretation Validation* repeated §2.4.3 word for word. It's **rewritten**: validation at detection, explanation and human levels, plus the run-time checks the system adopts.
- §2.3.4 and Table 2.8: added NIST SP 800-30 Rev. 1 as the basis for likelihood × impact.
- §2.4.1: "increase in analyst response time" (which would be bad) → "improved analyst response time".
- §2.2.4: an alert was described as "an email…"; redefined as a notification.
- Table 2.12 note: replaced the self-note "a dedicated source … is still required".
- Tables 2.13 and 2.15 each gained an Alhuzali (2025) row.
- Typos and grammar fixed throughout ("seccurity", "approacches", "he or she", "hybridization" and others).

### Chapter 3
- §3.2: the RAD citation pointed to an IDS review (Abdulganiyu et al.); replaced with Pressman & Maxim (2020).
- §3.3.1: **new** Table 3.1 Functional Requirements and Table 3.2 Non-Functional Requirements, prioritised with MoSCoW, plus the constraints.
- §3.3.2: figure references fixed (the text cited use case = Fig 3.2, but it is 3.5) and each diagram is now described.
- §3.3.3: Flask → FastAPI; construction is now laid out as Iterations 1–4, matching the Gantt chart.
- §3.3.4: added Nginx TLS deployment and an OWASP ASVS hardening review.
- §3.4: **new** Table 3.3 Evaluation Metrics.
- Table 3.5 Software: corrected versions (Nginx 1.24, SQLite 3.45, FastAPI/Uvicorn, Ollama, Chart.js, ATT&CK).
- §3.6: the Gantt chart was referenced as Figure 3.6; it is Figure 3.8.

### Chapter 4 (new, about 16 pages)
Sections 4.1 to 4.10 cover the refined architecture, data acquisition, ACP stages 1–7 (with the schema, correlation rules R1–R4, the risk formula with weights and CVSS bands, device risk and network health), the RAG knowledge base, prompt construction, Ollama integration, the verifier checks, the database, the dashboard pages, security controls mapped to ISO/IEC 27001:2022 Annex A and OWASP ASVS 5.0, and development progress with preliminary results.

### References added (please double-check author lists and DOIs)
ISO/IEC (2022); Lewis (2018); MITRE Corporation (2025); Nelson et al. (2025) NIST SP 800-61r3; NIST (2012) SP 800-30r1; OWASP Foundation (2025); Pressman & Maxim (2020); Temoshok et al. (2025) NIST SP 800-63B-4. Elastic (2024) is now cited in the text.
