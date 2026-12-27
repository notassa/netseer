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

No item queued. Add one under Inbox.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-27] next: process time counter in the pop-up while an analysis runs → built for offline runs, 528 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] idea: fixed-size note box that scrolls in the Analyses pop-up → new, approved, built with 4 rows; browser check passed; not tried on the running app → this commit
- [2026-12-27] next: Analyses table shows only ID, Name, Mode, Created (UTC) → built, the rest is in the pop-up, 528 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] next: loading popup on every page → built, 527 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] next: ID, Size and Process time in the Analyses table → built, 527 tests passed, browser check passed; not tried on the running app → this commit
