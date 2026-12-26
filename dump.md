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
1. ACP sources: done, rules approved 2026-12-26
2. ACP build: the approved rules, leaving out "invalid checksum" alerts, plus a "How this works" popup on the case page (`next` runs this one)
3. ACP held-out check: test the new rules on a CTU day not used to design them
4. K1: rerun the evidence retrieval check on the merged capture
5. G1: rerun the guidance check, then the E1 trial run with the local AI
6. K2: use related network records in the app's explanations (CONCEPTS edit approved)
7. LLM: find out why 2 of 8 local AI replies ran too long, and propose a fix
8. Output scoring: keyword score, and the fake data (mutation) test
9. Scoring cases with and without RAG, and the lecturer's forms (30 cases)
10. A2: rerun the case-link check on `RUSSEL merged`

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-26] review docs/NEW-RAG-IDEA.md → mostly a duplicate of Update 2 and CURRENT-PLAN §9, conflicts with CONCEPTS A6 (embeddings) and the approved ACP scope; filed as `docs/history/update-3-dashboard-rag-brief.md` → this commit
- [2026-12-26] next (ACP sources) → done: every rule and number checked, Elastic entity risk scoring proposed; A4/A5 edit approved by the owner the same day → 065aa4a
- [2026-12-24] Proceed with next stage → approved the development guidance pilot and live-path checks, held-out scoring awaits independent review → this commit
- [2026-12-24] Proceed with the report-first plan → approved, resumed at B0 and prepared the blinded reviewer handoff, with episode adjudication and later tickets pending → this commit
- [2026-12-24] Require both a captured MAC and IP for the NetSeer device name → conflicts with CONCEPTS A3, skipped by owner → no implementation
