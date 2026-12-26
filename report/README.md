# report/ — report source and evidence

Read only for report or evidence work. Start at `docs/README.md` for everything else. The report follows `docs/CURRENT-PLAN.md` §2.

| File | Use |
|---|---|
| `src/*.txt` | Report text, one file per chapter. **Edit here**, never in the .docx |
| `REVISION-NOTES.md` | Evidence register: requirements, B0–E1 measurements, limits, submission checklist, rebuild steps |
| `WRITEUP.md` | Plain explanation of NetSeer, Tables 4.12/4.13 data (§8), limits (§9), demo script and commands (§10) |
| `tools/build_report.py`, `tools/finalize.ps1` | Build the .docx, then update fields and export the PDF in Word on Windows |
| `assets/` | Figures |
| `reference/`, `references/` | Papers, kept out of git |

Screenshots come from `docs/screenshots/` (names in `docs/PROTOTYPE-BRIEF.md` §12).

**Rules**
- A number goes in the report only with its run recorded in `REVISION-NOTES.md`.
- Chapter 5 held-out cells stay blank until measured.
- Say which AIT capture a number covers: B0 is the merged capture, K1, G1 and the E1 pilot have a result for each, A2 is the first rotation only.

**Build:** `python report/tools/build_report.py`. Full steps: `REVISION-NOTES.md`, "Rebuild".
