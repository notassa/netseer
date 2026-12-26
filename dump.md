# dump.md — owner's idea inbox

The orchestrator reads this first, then `docs/README.md`.

**What to write under Inbox**, one bullet each, then tell the agent `Read dump.md`:
- `- next` → does item 1 of "Up next", then stops. This is your go-ahead.
- `- next: <item>` → does that item instead, e.g. `- next: G1`.
- `- idea: <anything>` → reviewed first, built only after you approve. No prefix means idea.
- `- change: <what>` → like an idea, but shows you the `docs/CONCEPTS.md` edit first.

Agent rules: `AGENTS.override.md`, "dump.md: idea inbox". Reviewed keeps the five newest; older ones are in `docs/history/dump-reviewed.md`.

## Up next
Kept in step with `docs/README.md`, which has the details.
1. ACP sources: done, waiting for your approval of `~/netseer-data/evidence/acp-accuracy/proposal-sourced-rules.md`
2. ACP build: the approved rules, plus a "How this works" popup on the case page (needs your approval of item 1)
3. ACP held-out check: test the new rules on a CTU day not used to design them
4. A2: rerun the case-link check on `RUSSEL merged`
5. K1: rerun the evidence retrieval check on the merged capture
6. G1: rerun the guidance check, then the E1 trial run with the local AI
7. K2: use related network records in the app's explanations (needs your approval of the CONCEPTS edit)
8. LLM: find out why 2 of 8 local AI replies ran too long, and propose a fix

Your decision now (unblocks item 2): approve the sourced ACP rules in that proposal?
Your decision before item 4: leave "invalid checksum" alerts out of ACP?
Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-26] next (ACP sources) → done: every rule and number checked, Elastic entity risk scoring proposed; waits for the owner's approval of the A4/A5 edit → this commit
- [2026-12-24] Proceed with next stage → approved the development guidance pilot and live-path checks, held-out scoring awaits independent review → this commit
- [2026-12-24] Proceed with the report-first plan → approved, resumed at B0 and prepared the blinded reviewer handoff, with episode adjudication and later tickets pending → this commit
- [2026-12-24] Require both a captured MAC and IP for the NetSeer device name → conflicts with CONCEPTS A3, skipped by owner → no implementation
- [2026-12-24] Give Overall Summary its own group and plain-language next steps for the whole analysis → owner approved analysis-level storage and triage wording, including migration of the RUSSEL summary from case 2707 → this commit
