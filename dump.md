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
2. ACP build: done 2026-12-26, with the "How this works" popup
3. ACP held-out check: done 2026-12-26, mixed result, no rule changed
4. K1: done 2026-12-26, evidence retrieval passed on the merged capture
5. G1 and the E1 trial run: done 2026-12-26, checks passed, the AI added nothing to the first check
6. K2: done 2026-12-26, AI explanations of offline cases now include related network records
7. LLM reply length: done 2026-12-26, fix applied after your OK
8. Output scoring: done 2026-12-26, 28 of 50 injected errors detected
9. Scoring cases and the lecturer's forms: done 2026-12-26, 30 cases, 60 explanations
10. A2: done 2026-12-26, links correct on the merged capture; the newer case rules give very different cases

Nothing is queued, so `next` has no item to run.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox
- idea: review adding eve.json export (Network page), abuse.ch & ET Open off/on option (Settings page).

## Reviewed

- [2026-12-26] Proxmox-style line graph → adaptable, built: y-axis stays in view, running live sessions open at the newest data and follow it, 1-minute points for live; refresh without reload already existed; 463 tests passed, not yet tried on a running capture → this commit
- [2026-12-26] audit live monitoring mode for bugs → new: 8 bugs and 2 smaller ones found, all fixed after the owner's go-ahead, 459 tests passed; not yet tried on a real capture → 004c2a4 and this commit
- [2026-12-26] next (A2) → done: the link change altered no case (795 on both sides, 33 rule runs in 19 linked cases); today's rules turn the same alerts into 51 cases, no code changed, 448 tests passed → this commit
- [2026-12-26] next (scoring cases) → done: 30 random cases, an explanation with and without RAG for each, blinded rating form and UAT/SUS form, 448 tests passed; reference answers still to be written → this commit
- [2026-12-26] next (output scoring) → done: script gives each saved explanation a keyword score and injects 7 error types, 439 tests passed; 28 of 50 altered copies detected, wrong citations of real evidence and reversed meaning never detected → this commit
