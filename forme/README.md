# forme/ — for you, the owner

Agents work from `docs/`. This folder is yours.

## Waiting on you
1. **Independent reviewer.** Someone other than you or the AI must label the test episodes. Without this, the Chapter 5 results stay blank.
2. **Reference answers for the 30 scoring cases.** Give the lecturer `Answer sheet.md` first. Give them `Rating form.md` only after the answer sheet is back, then `UAT and SUS form.md`. Don't open the rating form yourself until then.
3. **Device types.** Open `RUSSEL merged` in NetSeer and confirm its devices.
4. **Demos.** Cycles C1–C5 have not been signed off. Each session gets a row in `docs/RAD-PLAN.md`, "Feedback log".
5. **For the demo:** show a saved explanation you have already read. In repeated runs, 2 of 8 local AI replies were slow (4–5 minutes) and got flagged.
6. **After the restart, press Keep** on sessions 23 (UNSW-17) and 24 (CTU-SME-11): open each one on the Network page. Otherwise data retention deletes them 90 days after their last run (28 March 2027). **Before the restart:** back up the database (it is about 3 GB). Device risk scores change with the new version (2026-12-28), so report screenshots that show device risk must be retaken. **Restart NetSeer** (`./startnetseer.sh`) to fix the `/network` error (old Python with new pages) and to use the new scoring rules and the network records in AI explanations. Saved explanations stay in the history, but each question must be asked again. Each old analysis rebuilds its cases the first time you open it; `RUSSEL merged` took about 16 seconds in a test. Some saved AI explanations may be lost. The restart also turns on the live monitoring fixes, but it ends an open live session, so stop your capture first.
7. **After the report is submitted:** the abuse.ch / ET Open switches are parked. To start, write `- idea: unpark the rule source switches` in `dump.md`.

Your data: dataset in `~/netseer-data/ait-webserver/`, report evidence in `~/netseer-data/evidence/`, database backup from before the merged import in `~/netseer-data/backup/`, which links to the second drive (`/mnt/storage/netseer/backup/`). Each file is on one disk only, so keep a copy elsewhere.

## Files
- `REPORT_HANDOFF.md`: **give this to the IDE agent.** It turns the revised W10 into W11 with CTU-SME-11 as the main dataset: 38 checked text edits, references, figures and checks. Part 8 has six questions for you.
- `NETSEER_REPORT_REWRITE_2.md`: folded into the handoff. Kept for the full §4.4.2–4.4.6 text.
- `NETSEER_REPORT_REWRITE.md`: older background brief on the whole system.
- `Research backing audit.md`: which features have a source, which are your own choice, and what to fix first.
- `Expert worksheet.md` / `.docx`: give this to the expert.
- `Facilitator guide.md`: your steps for the expert session.
- `Answer sheet.md`: the lecturer writes the correct answer for each of the 30 cases. No AI text in it.
- `Rating form.md`: the lecturer rates 30 cases, two explanations each. The A/B key is `~/netseer-data/evidence/scoring-cases/key.json`; don't share it.
- `UAT and SUS form.md`: the lecturer's app test, after the rating form.
- Assessor sheets for objective iii (retrieval, claims, citations): `~/netseer-data/evidence/assessment-2026-12-29/sheets/`, start with `guide.md`. Give them out only after the answer sheet is back. Don't share `key.json` beside that folder.
- `Non-expert test proposal.md`: draft for you and your supervisor, not approved.
- `Readiness and scope.md`: what was rehearsed and what is not ready.
- `FYP2 Report Preview.docx`: old preview from 24 December. The current one is `~/netseer-data/evidence/b0-merged/report-preview.docx`.
- Explaining NetSeer to an examiner, and the demo script: `report/WRITEUP.md`.

## Prompts to paste
- Continue: write `- next` under `## Inbox` in `dump.md`, save, then `Read dump.md`. It does one item and stops. "Up next" in `dump.md` shows which one.
- New ideas: write `- idea: <anything>` under `## Inbox`, save, then `Read dump.md`.
- Approve ideas: `Build ideas 1 and 3 from the review.`
- Change something: write `- change: <what>` under `## Inbox`, save, then `Read dump.md`.
- Report: `Update the report from the latest evidence. Start at report/README.md.`
- After a demo: `Cycle C1 approved.`
