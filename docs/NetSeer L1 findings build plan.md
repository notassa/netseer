# Build plan: ACP findings layer (L1), for the orchestrator

**Goal:** add a findings layer that links related cases, show it on the Cases page, and show the tactic progression on multi-tactic cases. Existing cases must not change.

**Repo:** `/home/netseer/FYP2_netseer`, branch `main`, spec commits `ea571f4`, `7228b71` and `85ba0d5`.
**Spec:** `docs/CONCEPTS.md` A0, A2, A4 and A10. **Owner rulings:** `docs/history/decisions.md`, "Findings layer, L1 (owner, 2026-12-27)".
Follow `AGENTS.override.md`: brief DeepSeek workers, review every diff, run tests, then update the docs. If this plan and `CONCEPTS.md` disagree, `CONCEPTS.md` wins.

## Status

| Item | State |
|---|---|
| L1 rule, 5 h window, two tables, Findings table with 10 rows per page, signature sort, tactic progression | Approved by the owner |
| Start of the build | The owner pasting this plan is the go-ahead |
| H1 (several malware signatures on one host) | **Rejected. Do not build it** |
| Finding band from the finding's own alerts | Approved by the owner |

### How a finding gets its band (decided by the owner, 2026-12-27)
The band is the highest severity among the finding's **own member alerts**: any priority 1 alert gives High, otherwise Medium. Do **not** use the bands of the linked cases, because an unrelated alert in a linked case would then raise the finding. A finding can therefore show Medium while one of its linked cases is High; that is correct.

## Components and their sources

Use these labels in the code, the page and the docs. **Never present a design choice as sourced.**

| Component | Source | NetSeer's own design choice |
|---|---|---|
| Link cases by host, role and alert class | **D1** §5.3, Situations 2-2 (same target and class) and 2-3 (same source and class); **V1** §4.9 (many2one, one2many) | Suricata's `category` as the alert class |
| Run the link step after pair cases | **V1**: pairs are grouped (§4.7) before attack focus recognition (§4.9) | – |
| 5 h window from the first alert | **M4** | Using it with this key |
| At least 2 different peers | **D1**, **V1**: the pattern is one host with several counterparts | The value 2. V1 uses a preset threshold; 2 is the smallest number that relates different address pairs |
| Only priority 1–2 alerts | **E4** uses "medium-or-higher severity"; **S1** maps the priorities | Applying that filter to L1 |
| Only internal hosts | none | Yes |
| Link, never merge | none for L1; it follows the owner's ruling | Yes |
| Finding band: only the finding's own alerts count | **D1** §5.3: "the aggregated severity of the situation alerts" | D1 adds severities up; NetSeer does not |
| Finding band: take the highest | **M1**: "the highest severity of the alerts associated with the incident" | Applying an incident rule to a finding |
| Sort by number of different signatures | **U1** (preprint) | Counting over the finding's window, not U1's 1 h |
| Tactic progression display | **E4** investigation guide | Order is shown, never tested |
| Stable finding ids, tables, page layout, 10 rows | none | Engineering and owner choices |

### Source list

| ID | Reference | Verbatim quote for `rules.py` |
|---|---|---|
| D1 *(new)* | H. Debar, A. Wespi, "Aggregation and Correlation of Intrusion-Detection Alerts", RAID 2001, LNCS 2212, pp. 85–103. https://doi.org/10.1007/3-540-45474-8_6 | "Alerts with the same target and belonging to the same alert class are aggregated." |
| V1 *(new)* | F. Valeur, G. Vigna, C. Kruegel, R. A. Kemmerer, "A Comprehensive Approach to Intrusion Detection Alert Correlation", IEEE TDSC 1(3), 2004, pp. 146–169. https://doi.org/10.1109/TDSC.2004.21 | "this component aggregates the alerts associated with single hosts attacking multiple victims" |
| M4 *(new)* | Microsoft Sentinel, "Scheduled analytics rules". https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview | "By default, alerts created up to 5 hours after the first alert in an incident are added to the same incident." |
| U1 *(new)* | R. Uetz et al., "Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue?", arXiv:2609.02465, 2026. **Preprint.** https://arxiv.org/abs/2609.02465 | "Spatio-temporal variety in alert types implies higher risk" |
| E4 *(exists)* | Elastic, "Alerts in Different ATT&CK Tactics by Host". [Pinned rule](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/cross-platform/multiple_alerts_risky_host_esql.toml) | Guide text: "Examine the timeline of the alerts to understand the sequence of events and determine if there is a pattern or progression in the tactics used." |
| M1, S1 *(exist)* | Already in `rules.py` | – |

**Related work, for the report and docs only (not sources for L1's numbers):**
- N1 SAGE: A. Nadeem et al., "Alert-driven Attack Graph Generation using S-PDFA", IEEE TDSC 19(2), 2022, pp. 731–746. https://doi.org/10.1109/TDSC.2021.3117348. Suricata alerts, grouped by victim and objective.
- T1 TalTech: R. Vaarandi, A. Guerra-Manzanares, "Stream clustering guided supervised learning for classifying NIDS alerts", FGCS 155, 2024, pp. 231–244. https://doi.org/10.1016/j.future.2024.01.032. Suricata alerts, grouped by external IP and signature. Only its dataset description was read.

## Rules for the whole build

- Existing case ids, bands, scores, titles, membership and saved explanations stay the same.
- Do not change the evidence package, the prompts or any score. The expert-scoring study depends on them.
- Do not add a page, a setting, H1, merging or an LLM prompt about findings.
- Work on database copies. Do not start, stop or restart the owner's app.
- Leave the owner's uncommitted line in `dump.md` alone.

## Ticket 1: engine (`deepseek-v4-pro`)

**Edit:** `netseer/src/database/schema.sql`, `netseer/src/engine/rules.py`, `netseer/src/engine/acp.py`, `netseer/src/engine/scorer.py` (version only), `netseer/src/engine/ingest.py`, `netseer/tests/test_rules.py`, `netseer/tests/test_scorer.py`, `netseer/tests/test_cases.py`, `netseer/tests/test_logger.py`
**Create:** `netseer/src/engine/linker.py`, `netseer/tests/test_linker.py`
**Read:** `netseer/src/engine/contextor.py`

### Schema
Add after `case_groups`. `init_db` runs the whole script at startup, so no migration code is needed.

```sql
CREATE TABLE IF NOT EXISTS findings (
    id               INTEGER PRIMARY KEY,
    analysis_id      INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    rule             TEXT NOT NULL,               -- 'shared-host'
    role             TEXT NOT NULL,               -- 'target' or 'actor'
    host             TEXT NOT NULL,
    category         TEXT NOT NULL,
    anchor_alert_id  INTEGER NOT NULL,            -- smallest member alert id: keeps the finding id across rebuilds
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    band             TEXT NOT NULL,
    n_alerts         INTEGER NOT NULL,
    n_signatures     INTEGER NOT NULL,
    n_peers          INTEGER NOT NULL,
    UNIQUE (analysis_id, rule, role, host, category, anchor_alert_id)
);

CREATE TABLE IF NOT EXISTS finding_cases (
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    case_id     INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, case_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_cases_case ON finding_cases(case_id);   -- the cascade from cases needs it
```

### Rule (`linker.py`, one public function `run_linker(conn, analysis_id) -> int`)
1. Read the analysis's alerts `ORDER BY ts, id`. Skip checksum SIDs (`CHECKSUM_SIDS`), any priority other than 1 or 2, and alerts with no category.
2. For each alert, make up to two keys: `("target", dest_ip, category)` if the destination is internal, and `("actor", src_ip, category)` if the source is internal. Use the same LAN test as `run_contextor`: `parse_networks(analysis_lan(...))` and `is_internal`.
3. The peer is the other address. Skip the key if the peer is missing or equals the host.
4. An alert joins the open bucket while `ts - first_ts <= FINDING_WINDOW_H`; exactly 5 h joins. A later alert opens a new bucket.
5. Keep buckets with at least `FINDING_MIN_PEERS` different peers.
6. Set `band` from the lowest priority number among the bucket's own alerts, through `PRIORITY_SEVERITY` (1 High, 2 Medium). Do not read `cases.band`.
7. Link every case that owns a member alert, through `case_groups` and `alert_groups.alert_ids_json`.
8. In one transaction: upsert findings on the unique key **so the id is kept**, replace their `finding_cases`, and delete findings that no longer occur. Roll back on error, as `run_contextor` does.

### Other changes
- **`rules.py`:** add `FINDING_WINDOW_H = 5` (source M4) and `FINDING_MIN_PEERS = 2` (sources D1, V1; the rule's `note` says the value is NetSeer's choice). Add sources D1, V1, M4 and U1. Add the rule `"shared-host"` with `how`, `sources` D1, V1, M4, M1, U1 and a `note` naming every design choice in the table above.
- **`rules.py`, pair rule:** replace M3 with M4 as the source of `CASE_WINDOW_H`, and remove the "not confirmed as the default" note. Remove M3 if nothing else uses it.
- **`acp.py`:** call `run_linker` in `run_acp` after `rescore`, and add `findings` to the returned counts. This covers offline, live and rebuilds. `rescore` alone must not call it.
- **`scorer.py`:** change `MODEL_VERSION` to `"A5-2.1"`, so older analyses rebuild once and get findings. Update the two tests that expect `"A5-2.0"` (`test_scorer.py:71`, `test_cases.py:138`).
- **`ingest.py`, `_clear_results`:** add `"findings"` to the table list. **Without it, Reprocess leaves empty findings behind**, because deleting cases removes only the links.
- **`test_rules.py`:** add `linker.py` to the "no hardcoded numbers" check.

### Tests (`test_linker.py`)
`add_alert` in `test_contextor.py` does not set `category`; use a local helper that does.

- Two sources, one internal target, same category: 1 finding, 2 cases, 2 peers.
- One peer only, or two different categories: no finding.
- One internal source, two destinations: 1 `actor` finding.
- Exactly 5 h joins; 5 h and 1 s opens a new bucket.
- Priority 3, checksum, no-category and external-only alerts give nothing.
- One case can be in two findings.
- Band: a finding with only priority 2 alerts is Medium even when a linked case is High because of another category; one priority 1 member makes it High.
- Running twice keeps the finding ids. A later alert keeps the id and updates the counts.
- A finding that no longer occurs is deleted.
- Case rows are identical before and after `run_linker`.
- `_clear_results` leaves no findings.

**Done when:** `.venv/bin/python -m pytest netseer/tests/test_linker.py netseer/tests/test_rules.py netseer/tests/test_scorer.py netseer/tests/test_cases.py netseer/tests/test_contextor.py netseer/tests/test_logger.py` passes.

### Orchestrator check on real data
Reference script (read-only): `~/netseer-data/evidence/acp-l1-window/ref_l1.py <db> <analysis id>`. Run `run_acp` on a **copy**, then compare it with the script on the same copy.

| Data | Findings | High findings | Linked cases | Links |
|---|---:|---:|---:|---:|
| Held-out day: `~/netseer-data/evidence/acp-accuracy/item3-heldout/stored.db`, analysis 1 | 32 | 1 | 639 | 723 |
| CTU design day: `netseer.db`, analysis 19 | 62 | 13 | 682 | 819 |
| UNSW: `netseer.db`, analysis 5 | 271 | 155 | 279 | 1,634 |

- The CTU row was measured after the owner's re-analysis on 2026-12-27 at 11:45 UTC (49,603 alerts). Older documents say 64 findings, from the earlier 49,575 alerts. **If analysis 19 is run again, trust the script, not this table.**
- Compare `cases` before and after: `id`, `title`, `rule`, `first_seen`, `last_seen`, `n_alerts`, `band` and `score` must be identical. Ignore group ids and `model_version`, which change on every rebuild.
- Measure how long `run_acp` takes on analysis 18 (over 1.1 million alerts) before and after, and report both.

## Ticket 2: Findings table (`deepseek-v4-pro`, after ticket 1)

**Edit:** `netseer/src/api/routers/cases.py`, `netseer/src/api/deps.py` (`COLUMN_HELP`), `netseer/web/templates/cases.html`, `netseer/tests/test_cases.py`. Edit `netseer/web/static/js/app.js` only to keep open rows open.

- **Place:** above the case table and its filters, heading "Findings (n)". Show nothing when there are none.
- **Columns:** Band, Host, Host role, Category, Signatures, Peers, Cases, Span (UTC).
- **Host role** shows "Targeted" for `target` and "Source" for `actor`. **Do not name the column "Role":** that tooltip already describes user accounts.
- **Order:** band, then `n_signatures` descending, then `first_seen` descending, then id. The order is fixed; do not make this table click-sortable.
- **Paging:** at most 10 rows, using its own query parameter `findings_page`. Show **Previous** / **Next** and "Page x of y" only when there are more than 10. No "Show all". Keep the case filters in the links and return to `#findings`. The shared `pager` macro always uses `page` and adds "Show all", so do not use it as it is. Handle invalid and out-of-range page values.
- **Expanded row:** one sentence with the reason, for example "3 addresses triggered 'Web Application Attack' alerts against 192.168.1.10 between … and … UTC", then the linked cases (band, title, link) in a bounded scroll area. Always add: "Related alerts on this host. This does not mean one attack or one attacker."
- **Sources on the page (owner request):** a closed "How findings are linked" section under the heading. It shows the rule's `how`, its `note`, its numbers, and every source with its link and quote, from `rules.py`. Reuse `_rule_sources` and the markup of the dialog in `case.html`. Do not use the id `how-dialog`, because `test_cases_page_has_no_how_dialog` checks for it.
- **Live mode:** wrap the table and pager in one always-present element with an `id` and `data-live`, so the existing refresh updates it. A refresh must not close a row the user opened.
- **Keyboard:** expanding a row works with the keyboard and exposes `aria-expanded`, or uses `<details>`.
- Add `COLUMN_HELP` text for each new column name.

**Tests:** hidden with 0 findings; no buttons with 10; two pages with 11; the order; filters kept in the links; bad page values; the sources shown; HTML in a category is escaped.

## Ticket 3: tactic progression on the case (`deepseek-v4-pro`, after ticket 2)

**Edit:** `netseer/src/api/routers/cases.py`, `netseer/web/templates/case.html`, `netseer/tests/test_cases.py`

- For each flag in `evidence["multi_tactic"]`, look up the alerts in `flag["alerts"]`. These are the first alert of each signature in the window. For each tactic, take the earliest one.
- Show them in time order: time (UTC), tactic name, signature, alert id. Heading: "ATT&CK tactic progression (order observed)".
- Add: "Shows when each tactic was first seen on this host. It does not prove the steps are connected." **Never use the word "escalation".**
- If this case lies outside the flag's window, say so. The flag covers the whole host: 103 of 168 flagged cases were outside it in an earlier measurement.
- Credit Elastic's guide (E4) next to the list, with the link and the quote above.
- Work it out in the route. **Do not write to `evidence_json` and do not touch `prompt_maker.py`.**

**Expected on CTU, host `192.168.1.108`:** Discovery 15:15:47 → Collection 15:16:33 → Command and Control 15:20:20.

**Tests:** time order; one signature with two tactics; no section on an unflagged case; `evidence_json` unchanged after opening the page.

## Final check (orchestrator)

1. Full suite: `.venv/bin/python -m pytest netseer/tests`.
2. Browser check on a cleaned copy (see `AGENTS.override.md`, "Browser checks"): analysis 19 shows page 1 of 7; Next and Previous work; a row expands and opens a case; the sources are shown; an analysis without findings shows no table. Check both themes and a narrow screen, and read the screenshots.
3. Live refresh: rows update and an open row stays open. If this is only simulated, say so.
4. AIT scan case, on a copy of `~/netseer-data/evidence/acp-scan-case/rerun-nonoise.db`, analysis 18: one "Web Application Attack" finding on `172.19.130.68` links both scan cases.
5. Docs: remove "approved, not built" in CONCEPTS A0, A2, A4 and A10; update PROTOTYPE-BRIEF §5, §6b and §9; add lines to `docs/progress.md` and `docs/history/build-record.md`; update "Now" in `docs/README.md`.
6. Commit per ticket and push, as the repo rules say. Tell the owner to restart the app with `./startnetseer.sh`, and that each older analysis rebuilds once when first opened.

## What not to claim

- **Whether L1's links are correct is not measured.** No episode labels exist. Fewer rows is not proof of accuracy.
- Most of L1's saving is block-list ("Misc Attack") roll-up, not attack reconstruction.
- L1 is not proven on live malware: none of the 8 live sessions checked has an alert in the four malware categories examined.
- The held-out day has already been inspected for this rule, so it is not unseen data.

## Not in this build

- Tied case scores (73/47/21): a separate idea in the `dump.md` inbox.
- Limiting the multi-tactic flag to cases inside its window: it would change the LLM evidence, so it waits until after the expert-scoring study.
- The outdated ACP sections in `report/WRITEUP.md` (§3, §4 and the case figures in §8).
