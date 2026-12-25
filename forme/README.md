# forme/ — for you, the owner

Agents work from `docs/`. This folder is yours.

## Waiting on you
1. **Dataset.** Your merged `log.pcap` was created on 25 December, after `RUSSEL` was imported. `RUSSEL` and all current results use only the first of the two captures. Choose: import the merged file and repeat the baseline, or keep the first capture and say so in the report.
2. **Independent reviewer.** Someone other than you or the AI must label the test episodes. Without this, the Chapter 5 results stay blank.
3. **Evidence storage.** The pinned evidence is in `/tmp/netseer-scratch/`, which a cleanup can delete. Approve a permanent place for it.
4. **Demos.** Cycles C1–C5 have not been signed off. Each session gets a row in `docs/feedback-log.md`.
5. **App restart.** Recent changes load only after `./startnetseer.sh`, if you have not restarted since 24 December.

## Files
- `Expert worksheet.md` / `.docx`: give this to the expert.
- `Facilitator guide.md`: your steps for the expert session.
- `Readiness and scope.md`: what was rehearsed and what is not ready.
- `FYP2 Report Preview.docx`: report preview from 24 December.
- Explaining NetSeer to an examiner, and the demo script: `report/WRITEUP.md`.

## Prompts to paste
- Continue: `Read dump.md, then docs/README.md. Continue with the next unblocked ticket.`
- New ideas: write them under `## Inbox` in `dump.md`, then `Review the dump.md Inbox.`
- Approve ideas: `Build ideas 1 and 3 from the review.`
- Change something: `Change request: <what>. Update docs/CONCEPTS.md first, show me the diff, then implement.`
- Report: `Update the report from the latest evidence. Start at report/README.md.`
- After a demo: `Cycle C1 approved.`
