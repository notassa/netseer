# NetSeer docs — start here (agents)

`dump.md` → this file → only the sections the task needs → `report/` only for report or evidence work.
Update "Now" whenever a task changes it. Keep this file under 100 lines.

## Now (2026-12-27)
- **Plan in force:** `docs/CURRENT-PLAN.md`, the owner's latest direction. The report follows it. Cycles C1–C4 are built and await the owner's demos; this plan is the open part of C5.
- **Last recorded full test run:** 519 passed (2026-12-27, `docs/history/build-record.md`).

| Ticket (CURRENT-PLAN §6, §9) | State | What is left |
|---|---|---|
| D0, D1 audit and report baseline | Done | Word pagination on Windows |
| B0 freeze baseline and data | In progress | Repeated on the merged capture. Independent episode labels, cross-host clock bounds, split, stage limits |
| A1 neutral wording | Done | – |
| A2 link provenance | Done | Repeated on the merged capture. A5-2.0 has since replaced R1–R4 linking with address-pair cases |
| K1 two-branch retrieval | Offline export checked, repeated on the merged capture | Independent relevance labels, sufficiency after truncation, model integration |
| G1 checked guidance | Offline contract checked, repeated on the merged capture | Dashboard integration, independent quality review |
| U1 first check in the UI | Done | Independent review of action quality |
| K2 operational retrieval in the app | Done | Local model cited no record in the one measured run |
| K3 dense retrieval experiment | Optional, blocked | Independent relevance labels that show BM25 misses |
| E1 locked experiments | **Blocked** | Needs B0's labels and split. All 14 Chapter 5 result cells stay blank until measured |

**Needs the owner or a reviewer** (details: `forme/README.md`):
1. **Independent review** of episodes and labels. Both adjudication sheets are empty.
2. **Device attribution** of `RUSSEL merged` (analysis 18).

**Dataset:** `RUSSEL merged` (analysis 18, full capture) is the B0 baseline since 2026-12-25. K1, G1, the E1 pilot and A2 were repeated on it 2026-12-26.
**Findings layer (L1):** engine, the Findings table on the Cases page and the tactic progression on flagged cases built 2026-12-27 (model A5-2.1). All three tickets are done.
**Known weakness:** 2 of 8 repeated local model replies hit the 900-token limit and cited evidence that does not exist. The verifier flagged both.

## Up next
`- next` in `dump.md` runs item 1. Mirror changes to this list in `dump.md`. Put new outputs in a new folder under `~/netseer-data/evidence/`. Work on database copies.

1. **Drag and drop on the Network upload form.** One file at a time, as in CONCEPTS A13; dropping several shows a message and uploads nothing. The file picker stays. A drop only selects the file; Upload still starts it. Edit `netseer/web/templates/network.html`. Finish check: browser check that a dropped capture is selected and uploads, and that a drop of two files is refused.
2. **Popup for a capture over the size limit.** Text: "PCAP file exceeds the max allowed size (x GB).", x from the `max_upload_mb` setting. Replace the `alert()` in `network.html` with the page's existing popup style; the server check stays. Finish check: browser check that an oversized file, picked or dropped, shows the popup and sends no upload request.
3. **52 GB total pcap per session** (approved 2026-12-27, lowered from 64 GB the same day). In `ingest.begin_upload`, before any bytes are accepted: refuse when the session's stored files plus the new file exceed 52 GB, with "This session would exceed the 52 GB limit (x GB used)."; earlier files stay. Also require free disk for the new file plus the full merged copy (all the session's files), and keep the present 2.5 × check. The limit is a fixed value in `netseer/config/netseer.toml`, not a Settings field. Edit CONCEPTS A13 and the "Max pcap upload size" row with it. Finish check: tests just under and just over the cap and for low disk, then the full suite.
4. **Delete `merged.pcap` when a run fails or is interrupted.** Today only success, stop and session delete remove it. Edit `run_offline` (failure path) and `mark_interrupted` in `netseer/src/engine/ingest.py`; original captures stay. Finish check: tests that a failed run and a restart both remove the merged copy and keep the originals, then the full suite.
5. **ID, Size and Process time columns in the Network page's Analyses table.** Size includes the file count. Process time = `stopped_at` - `started_at` (queue wait excluded) for finished offline analyses; "–" for live sessions and unfinished runs. No schema change. Edit `netseer/web/templates/network.html`, `netseer/src/api/routers/network.py` if needed, and the Network page text in CONCEPTS and the brief. Finish check: page test for an offline, a live and an unfinished row, then a browser check.
6. **Loading popup on every page.** Extend the Alerts dialog (`netseer/web/static/js/app.js`, `layout.html`) to all same-origin page links and GET filter forms, titled "Loading page"; still after 400 ms and cancellable. Skip downloads (including Export eve.json, which has no `download` attribute), new tabs, same-page jumps and POST forms. Update `test_ui_layout.py` and the Alerts text in CONCEPTS and the brief. Finish check: browser check of a slow page, Cancel, Back, and that an export leaves no popup open.

Scrapped by the owner 2026-12-27, don't build: analyse only on click, a 100 GB cap, two parallel uploads.

Earlier items 1–10 were finished 2026-12-26 and cleared 2026-12-27; results are in `report/REVISION-NOTES.md`, evidence paths in `docs/history/build-record.md`.

**Still open from the finished items** (not queued):
- The report text still describes the old ACP model (A5-1.2), not A5-2.0.
- The lecturer has to fill in `forme/Answer sheet.md` before reading `forme/Rating form.md`.
- NetSeer's own port scan alert has no Suricata record, so it gets no related records (K1).
- The local model's advice quality is still weak.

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
