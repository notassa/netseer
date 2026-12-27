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

Nothing queued.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-27] idea: reload only the charts and tables, not the whole page → already done on Home (`9b93d52`); now also on Case Detail and AI, and a failed update is retried instead of reloading; 513 tests passed, browser check passed; not tried on a running capture → this commit
- [2026-12-27] next: tactic progression on multi-tactic cases (L1 ticket 3) → built, 509 tests passed, browser check passed; not tried on a running capture → this commit
- [2026-12-27] queue item: check the D1 and V1 quotes → both papers read, quotes word for word, sections correct; no code change → this commit
- [2026-12-27] next: Findings table on the Cases page (L1 ticket 2) → built, 504 tests passed, browser check passed; live refresh not tried → this commit
- [2026-12-27] idea: analyze the L1 findings build plan → already approved; sound after three fixes (link before scoring, one saved explanation is lost anyway, live rows pause); ticket 1 (engine) built, 496 tests passed; tickets 2 (Findings table) and 3 (tactic progression) still open → this commit
