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

- [2026-12-27] idea: Overall Summary over all findings of the network → new, approved by the owner, built: every case counted by alert class, devices at risk, **Do first** steps adapted from NIST and Kersten → this commit
- [2026-12-27] next: review ThreatFox in `docs/CONCEPTS.md` → confirmed and fixed: suricata-update has no ThreatFox source, the text now says Feodo Tracker; same error fixed in the `docs/PROTOTYPE-BRIEF.md` setup command → this commit
- [2026-12-26] eve.json export (Network page) → new, built: admin-only download in the analysis pop-up, logged; 468 tests passed → this commit
- [2026-12-26] Proxmox-style line graph → adaptable, built: y-axis stays in view, running live sessions open at the newest data and follow it, 1-minute points for live; refresh without reload already existed; 463 tests passed, not yet tried on a running capture → 2f78cdc
- [2026-12-26] audit live monitoring mode for bugs → new: 8 bugs and 2 smaller ones found, all fixed after the owner's go-ahead, 459 tests passed; not yet tried on a real capture → 004c2a4 and this commit
