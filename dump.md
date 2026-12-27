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

1. Limit a session to 52 GB of pcap in total, and check there is disk space for the merged copy.
2. Delete the temporary merged pcap when an analysis fails or NetSeer restarts.
3. Show ID, size and process time in the Network page's Analyses table.
4. Show the loading popup on every page, not only Alerts.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-27] next: popup for a capture over the size limit → built, 521 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] next: drag and drop on the Network upload form → built, 520 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] idea: pop-up asking not to refresh while a session is deleted → new, built for session and file deletes, 519 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] audit the ASGI error while deleting sessions → new bug: a big delete held the database lock and page loads failed after 30 s; fixed with batched deletes and no waiting in the session check, 518 tests passed; not tried on the running app → this commit
- [2026-12-27] idea: upload several pcaps with a queue → feasible, not queued; of the five follow-ups the owner approved drag and drop and the size popup ("Up next" 1 and 2) and scrapped analyse only on click, the 100 GB cap and two parallel uploads → this commit
