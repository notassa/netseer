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

1. AI page: Regenerate button, and the Completeness score (administrator only).
2. Settings: rearrange General, AI & keys and Accounts.

Maybe later: "new since last session" for devices and signatures.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox
- 

## Reviewed

- [2026-12-28] idea (chat): redesign AI and Evaluation again → approved, both built, 630 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next 1-3: Network Offline / Live tabs, port choice pop-up, Other (N ports) → all three built, 620 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next 1-4: redesign of Network, AI, Information and Evaluation → all four built, 619 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next 1-4: redesign of Case detail, Cases, Alerts and Devices → all four built, 614 tests passed, browser check passed on a database copy; not tried on the running app → this commit
- [2026-12-28] next: Home top row → built: Alerts, Cases and Devices tiles are links, band counts moved up as a **Cases by band** tile; 592 tests passed, browser check passed on a database copy; not tried on the running app → this commit
