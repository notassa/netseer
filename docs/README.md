# NetSeer docs — start here (agents)

`dump.md` → this file → only the sections the task needs → `report/` only for report or evidence work.
Update "Now" whenever a task changes it. Keep this file under 100 lines.

## Now (2026-12-27)
- **Plan in force:** `docs/CURRENT-PLAN.md`, the owner's latest direction. The report follows it. Cycles C1–C4 are built and await the owner's demos; this plan is the open part of C5.
- **Last recorded full test run:** 530 passed (2026-12-27, `docs/history/build-record.md`).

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

1. **Reject junk hostnames and shorten long map labels** (approved 2026-12-27). In session 23, 175.45.176.2 is named with binary junk that matches a malformed DHCP request (client MAC all zeros); `ip_names` would bring it back after a re-analysis.
   - Build: one name check in `netseer/src/engine/logger.py` for every name source (DHCP, mDNS, DNS, HTTP host, TLS SNI): reject names that are unprintable, contain a `\x` escape or exceed 253 characters. Ignore DHCP events with an all-zero client MAC. Shorten long node labels with "…" in the map style of `netseer/web/templates/devices.html`; the full name stays in the device details.
   - Data (approved with the fix): clear that one name from `ip_names` and from session 23's `devices` row in the real database. Back up first; check that no other row changes.
   - Docs: Device context in CONCEPTS A3. Out of scope: scoring, schema.
   - Finish check: tests for each name source, the all-zero MAC and a normal name kept; full suite passes; browser check of the session 23 map on a database copy.
2. **Top targeted ports chart on the Alerts page** (approved 2026-12-27). In session 23, TCP 6881 and UDP 111 carry about 79% of the 428,188 alerts.
   - Build: horizontal bars of alert counts by protocol + destination port, top 10, labels like `TCP 6881`, in the Alert overview. Query the `alerts` table in `netseer/src/api/routers/alerts.py` (beside `top_devices`); reuse the "Detected Alert Classes" bar style (`netseer/web/templates/alerts.html:186`). Skip alerts without a port.
   - Docs: Alerts row of CONCEPTS A10, brief §9. Out of scope: scoring, schema, ingest.
   - Finish check: a test for order, limit and alerts without a port; full suite passes; browser check of session 23 on a database copy.
3. **Destination port pie on the Network page** (approved 2026-12-27, with the new `kind = 'port'` rows in `proto_stats`). In session 23, 62.2% of bytes have an unknown app protocol, and TCP 6881 is 60.9% of those bytes.
   - Build: a third pie in the Protocols card, top 7 + Other, labels like `TCP 6881`. Count ports in `_proto` (`netseer/src/engine/logger.py`) for the whole network only (`ip = ''`); reuse `netseer/web/static/js/protopies.js`. The server makes the top 7 + Other in the selected data unit: session 23 has 94,485 distinct ports.
   - Docs: Network row of CONCEPTS A10, brief §9, the `kind` comment in `schema.sql`. Out of scope: device pop-ups, new tables or columns. Older sessions show the pie only after a re-analysis, which replaces their device types.
   - Finish check: tests for counting, top 7 + Other and sessions without port rows; full suite passes; browser check on a database copy, with ingest time and database size compared before and after.
4. **Alert direction on the Network map** (approved 2026-12-27; Devices page). Build: arrows on the red alert links, both ends when alerts went both ways, and show whether a host sent, received or did both. `host_links` keeps unordered pairs, so count direction from `alerts` (`src_ip`, `dest_ip`) in `build_map` (`netseer/src/engine/netmap.py`); cover the folded and proxy outside links in `netseer/web/templates/devices.html`. Say "sent / received", not "attacker / victim": the alert source is only the packet's sender. Docs: Devices row of CONCEPTS A10, brief §9. Out of scope: schema, scoring. Finish check: tests for one-way, two-way and folded links; full suite; browser check and map load time before and after on a copy of session 23.
5. **Rarest signatures table on the Alerts page** (approved 2026-12-27). Build: the 10 signatures with the fewest alerts, with SID, count and last seen, in the Alert overview, each linking to the alert table filtered by SID; a note says rare does not mean dangerous. Query beside `top_devices` in `netseer/src/api/routers/alerts.py`. Docs: Alerts row of CONCEPTS A10, brief §9. Out of scope: schema, scoring. Finish check: a test for order, limit and an analysis without alerts; full suite; browser check on a copy of session 23.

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
