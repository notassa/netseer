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

1. Drag and drop a capture onto the Network upload form.
2. Popup when a capture is over the size limit: "PCAP file exceeds the max allowed size (x GB)."
3. Limit a session to 52 GB of pcap in total, and check there is disk space for the merged copy.
4. Delete the temporary merged pcap when an analysis fails or NetSeer restarts.
5. Show ID, size and process time in the Network page's Analyses table.
6. Show the loading popup on every page, not only Alerts.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-27] idea: pop-up asking not to refresh while a session is deleted → new, built for session and file deletes, 519 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] audit the ASGI error while deleting sessions → new bug: a big delete held the database lock and page loads failed after 30 s; fixed with batched deletes and no waiting in the session check, 518 tests passed; not tried on the running app → this commit
- [2026-12-27] idea: upload several pcaps with a queue → feasible, not queued; of the five follow-ups the owner approved drag and drop and the size popup ("Up next" 1 and 2) and scrapped analyse only on click, the 100 GB cap and two parallel uploads → this commit
- [2026-12-27] idea: reload only the charts and tables, not the whole page → already done on Home (`9b93d52`); now also on Case Detail and AI, and a failed update is retried instead of reloading; 513 tests passed, browser check passed; not tried on a running capture → this commit
- [2026-12-27] next: tactic progression on multi-tactic cases (L1 ticket 3) → built, 509 tests passed, browser check passed; not tried on a running capture → this commit
