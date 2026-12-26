# NetSeer docs — start here (agents)

`dump.md` → this file → only the sections the task needs → `report/` only for report or evidence work.
Update "Now" whenever a task changes it. Keep this file under 100 lines.

## Now (2026-12-26)
- **Plan in force:** `docs/CURRENT-PLAN.md`, the owner's latest direction. The report follows it. Cycles C1–C4 are built and await the owner's demos; this plan is the open part of C5.
- **Last recorded full test run:** 431 passed (2026-12-26, `docs/history/build-record.md`).

| Ticket (CURRENT-PLAN §6, §9) | State | What is left |
|---|---|---|
| D0, D1 audit and report baseline | Done | Word pagination on Windows |
| B0 freeze baseline and data | In progress | Repeated on the merged capture. Independent episode labels, cross-host clock bounds, split, stage limits |
| A1 neutral wording | Done | – |
| A2 link provenance | Done | Quiet-gap linking kept; bounded groups not adopted |
| K1 two-branch retrieval | Offline export checked, repeated on the merged capture | Independent relevance labels, sufficiency after truncation, model integration |
| G1 checked guidance | Offline contract checked, repeated on the merged capture | Dashboard integration, independent quality review |
| U1 first check in the UI | Done | Independent review of action quality |
| K2 operational retrieval in the app | Done | Local model cited no record in the one measured run |
| K3 dense retrieval experiment | Optional, blocked | Independent relevance labels that show BM25 misses |
| E1 locked experiments | **Blocked** | Needs B0's labels and split. All 14 Chapter 5 result cells stay blank until measured |

**Needs the owner or a reviewer** (details: `forme/README.md`):
1. **Independent review** of episodes and labels. Both adjudication sheets are empty.
2. **Device attribution** of `RUSSEL merged` (analysis 18).

**Dataset:** `RUSSEL merged` (analysis 18, full capture) is the B0 baseline since 2026-12-25. K1, G1 and the E1 pilot were repeated on it 2026-12-26. A2 was measured only on `RUSSEL` (analysis 15, first rotation); rerun it before freezing E1.
**Known weakness:** 2 of 8 repeated local model replies hit the 900-token limit and cited evidence that does not exist. The verifier flagged both.

## Up next
`- next` in `dump.md` runs item 1. Mirror changes to this list in `dump.md`. Items 4, 5 and 10 repeat checks recorded in `report/REVISION-NOTES.md` (same section names); their scripts and first-rotation outputs are in `~/netseer-data/evidence/report-first/`. Put new outputs in a new folder under `~/netseer-data/evidence/`. Work on database copies.

1. **ACP rules: sources and proposal.** Done 2026-12-26.
2. **ACP rules: build and popup.** Done 2026-12-26 (model A5-2.0). Results: `report/REVISION-NOTES.md`, "ACP sourced rules, before and after"; files in `~/netseer-data/evidence/acp-accuracy/item2-after/`. The report text still describes the old model.
3. **ACP rules: held-out check.** Done 2026-12-26, no rule changed. High got worse (12 of 14 malicious to 2 of 7), Medium and Low got better. Results: `report/REVISION-NOTES.md`, "ACP sourced rules, held-out day".
4. **K1 on the merged capture.** Done 2026-12-26: passed on 3 cases. Results: `report/REVISION-NOTES.md`, "K1 repeated on the merged capture"; files in `~/netseer-data/evidence/k1-merged/reanalyzed/`. Open gap: NetSeer's own port scan alert has no Suricata record, so it gets no related records.
5. **G1, then the E1 trial run.** Done 2026-12-26: contract passed on 3 cases; pilot repeated on 4 cases, and the model added nothing to the displayed first check. Results: `report/REVISION-NOTES.md`, "G1 and the E1 pilot repeated on the merged capture".
6. **K2 operational retrieval in the app.** Done 2026-12-26: offline explanations list related flow, DNS and HTTP records as `E#` facts, pages stay responsive, K01, K03, A06 and G01 pass. Results: `report/REVISION-NOTES.md`, "K2 network records in the app". **`next` now means item 7.**
7. **LLM reply length.** Done when: the cause of the two 900-token replies is shown from `b0-merged/model/` or new runs, and a fix is proposed. Don't apply it without the owner's OK. Also look at: the general SSDP rule in the system prompt was repeated as advice for an Nmap case in the K2 check.
8. **Output scoring: keyword score and mutation test** (CURRENT-PLAN §5, step 4). Evaluation code in `netseer/eval/` only, no app change. Done when: a script gives each explanation a 0.00–1.00 keyword score from its case evidence, injects each listed error type, and reports the mutation score per type with false alarms on unaltered copies; tests cover one caught and one missed error.
9. **Scoring cases and the lecturer's forms.** After items 2, 6 and 7, because they change cases or explanations. Done when: the cases are picked at random within each severity band before anyone sees their explanations, RAG-R0 and RAG-R3 explanations are saved for each, and `forme/` holds a blinded rating form (0–4) and a UAT/SUS form. Sample size: 30 cases (owner, 2026-12-26).
10. **A2 on `RUSSEL merged`.** Done when: current code's groups, memberships, titles, factors and scores are compared with P1 (`ac55260`) on the merged input, rule runs and linked cases are counted, and the result is recorded. Input: `b0-merged/`.

**Blocked:** E1 held-out scoring, until an independent reviewer completes the episode labels.

## Which file for which task
| Task | Read | Skip |
|---|---|---|
| "Up next" item or plan ticket | `CURRENT-PLAN.md` §6 row, then the section it names: §3 ACP, §4 retrieval and guidance, §5 evaluation | its §1 unless checking old findings |
| Change a feature or page | `CONCEPTS.md` section for the rule, `PROTOTYPE-BRIEF.md` section for the build | the rest of both |
| Risk scoring | CONCEPTS A5, brief §6b | – |
| Retrieval, prompt, verifier | CONCEPTS A6–A8, brief §7 | – |
| Live capture | CONCEPTS A13, brief §6c | – |
| Accounts, security | CONCEPTS A9, A12, brief §8 | – |
| Pages, layout | CONCEPTS A10, brief §9, `UI-STANDARDS.md` | – |
| Devices, network map | CONCEPTS A14, A17, brief §6a | – |
| Settings | CONCEPTS A15 | – |
| Database | brief §5 and `netseer/src/database/schema.sql` | – |
| Server and environment | brief §3a | brief §3 (original plan) |
| Schedule, cutover | `RAD-PLAN.md` | – |
| "Why is it like this?" | grep `history/decisions.md` | reading it whole |
| Report text or results | `report/README.md` | – |

Find a section with `grep -n '^##' <file>`, then read that line range.

## Which file wins
1. The owner's latest message.
2. `CONCEPTS.md`: what NetSeer does today. Section numbers A0–A17 are cited in code; never renumber them.
3. `PROTOTYPE-BRIEF.md`: how it is built. Same rule for its § numbers.
4. `CURRENT-PLAN.md`: what to change next. Where it differs from CONCEPTS, propose the CONCEPTS edit first.
5. `RAD-PLAN.md`: schedule, open items and the demo feedback log.

`history/` never overrides anything above. Its wording and paths may be out of date.

## Files here
- `CONCEPTS.md`, `PROTOTYPE-BRIEF.md`, `CURRENT-PLAN.md`, `RAD-PLAN.md`, `UI-STANDARDS.md`: as above.
- `progress.md`: change log, one line per finished task.
- `screenshots/`: images the report build uses. Names in brief §12.
- `history/`: `build-record.md` (test evidence per step), `decisions.md`, `dump-reviewed.md`, `risk-scoring-redesign.md`, and the owner's three updates (`update-1-supervisor-scope.md`: supervisor-approved scope in §1, mostly built; `update-2-rag-revamp-brief.md`: RAG revamp, partly accepted; `update-3-dashboard-rag-brief.md`: mostly a duplicate of update 2, not adopted). CURRENT-PLAN §9 holds the accepted parts.

## Data outside the repo
Primary replay, CTU-SME-11: `~/netseer-data/ctu-sme-11/` (one folder per device: pcap, `conn.log.labeled`, `labels.config`; hashes in `SHA256SUMS`). The source pcaps record almost every packet twice; use the de-duplicated merge `forme/CTU-SME-11_2023-02-22_merged.pcap` (not in git), replayed as analysis 19. Held-out day: `~/netseer-data/ctu-sme-11-heldout-2023-02-20/`; opened 2026-12-26 for "Up next" item 3; do not tune rules on it.

AIT V2.1 `russellmitchell` webserver data (completed baseline): `~/netseer-data/ait-webserver/`. In `logs/suricata/`, `log.pcap` is the merge of `log.pcap.1642684648` and `log.pcap.1643023053`. Pinned evidence: `~/netseer-data/evidence/` (`b0-merged/` is the current baseline). Attack labels: `~/netseer-data/ait-labels/` (read its `README.txt` first). Never commit captures or logs.
