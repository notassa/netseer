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

Nothing is queued, so `next` has no item to run.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox
- idea: abuse.ch & ET Open off/on option (Settings page). [Reviewed 2026-12-26: deferred by the owner until after the report; don't start it before then]

## Reviewed

- [2026-12-26] eve.json export (Network page) → new, built: admin-only download in the analysis pop-up, logged; 468 tests passed → this commit
- [2026-12-26] Proxmox-style line graph → adaptable, built: y-axis stays in view, running live sessions open at the newest data and follow it, 1-minute points for live; refresh without reload already existed; 463 tests passed, not yet tried on a running capture → 2f78cdc
- [2026-12-26] audit live monitoring mode for bugs → new: 8 bugs and 2 smaller ones found, all fixed after the owner's go-ahead, 459 tests passed; not yet tried on a real capture → 004c2a4 and this commit
- [2026-12-26] next (A2) → done: the link change altered no case (795 on both sides, 33 rule runs in 19 linked cases); today's rules turn the same alerts into 51 cases, no code changed, 448 tests passed → this commit
- [2026-12-26] next (scoring cases) → done: 30 random cases, an explanation with and without RAG for each, blinded rating form and UAT/SUS form, 448 tests passed; reference answers still to be written → this commit
