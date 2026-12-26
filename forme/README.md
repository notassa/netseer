# forme/ — for you, the owner

Agents work from `docs/`. This folder is yours.

## Waiting on you
1. **Independent reviewer.** Someone other than you or the AI must label the test episodes. Without this, the Chapter 5 results stay blank.
2. **Device types.** Open `RUSSEL merged` in NetSeer and confirm its devices.
3. **Demos.** Cycles C1–C5 have not been signed off. Each session gets a row in `docs/RAD-PLAN.md`, "Feedback log".
4. **For the demo:** show a saved explanation you have already read. In repeated runs, 2 of 8 local AI replies were slow (4–5 minutes) and got flagged.
5. **Restart NetSeer** (`./startnetseer.sh`) to use the new scoring rules and the network records in AI explanations. Saved explanations stay in the history, but each question must be asked again. Each old analysis rebuilds its cases the first time you open it; `RUSSEL merged` took about 16 seconds in a test. Some saved AI explanations may be lost.

Your data: dataset in `~/netseer-data/ait-webserver/`, report evidence in `~/netseer-data/evidence/`, database backup from before the merged import in `~/netseer-data/backup/`. All on this one disk, so keep a copy elsewhere.

## Files
- `Expert worksheet.md` / `.docx`: give this to the expert.
- `Facilitator guide.md`: your steps for the expert session.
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
