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

Nothing queued. Add an idea under Inbox, or name a plan ticket with `- next: <item>`.

Maybe later: "new since last session" for devices and signatures.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox
- 

## Reviewed

- [2026-12-29] review 1-4 (chat): Alerts time charts in Home's style, Case ID on Evaluation and Findings, compact Alerts Overview with a pop-up for the shortened table → no conflict, approved, built, 685 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-29] review 1-3 (chat): Home count tiles, default tabs, Home layout A → conflicted with CONCEPTS A10, approved, built, 682 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-29] ideas 1-3 (chat): AI & TI tab name, local model dropdown, AI and Evaluation pages per selected analysis → approved, built, 677 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next (chat): Settings rearrangement → built, 644 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next: AI page Regenerate button and Completeness score → built, 641 tests passed, browser check passed on a database copy with a stub model; not tried on the running app or with the real model → this commit
