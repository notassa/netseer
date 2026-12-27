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

## Reviewed

- [2026-12-27] idea: analyze the L1 findings build plan → already approved; sound after three fixes (link before scoring, one saved explanation is lost anyway, live rows pause); ticket 1 (engine) built, 496 tests passed; tickets 2 (Findings table) and 3 (tactic progression) still open → this commit
- [2026-12-27] next: Traffic Volume charts open at the right → built for every analysis, on Home and Network; the Alerts page's packets and alerts charts share the code and open right too; 481 tests passed → this commit
- [2026-12-27] next: "Download eve.json" → "Export eve.json" on the Network page → done, label only → this commit
- [2026-12-27] idea: Overall Summary over all findings of the network → new, approved by the owner, built: every case counted by alert class, devices at risk, **Do first** steps adapted from NIST and Kersten → this commit
- [2026-12-27] next: review ThreatFox in `docs/CONCEPTS.md` → confirmed and fixed: suricata-update has no ThreatFox source, the text now says Feodo Tracker; same error fixed in the `docs/PROTOTYPE-BRIEF.md` setup command → this commit
