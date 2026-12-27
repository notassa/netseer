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

1. **Reject junk hostnames and shorten long map labels** (approved 2026-12-27). Also clears the bad name of 175.45.176.2 from the real database.
2. **Top targeted ports chart on the Alerts page** (approved 2026-12-27). Top 10 destination ports by alerts, as bars.
3. **Destination port pie on the Network page** (approved 2026-12-27). Third pie, top 7 + Other. Older sessions need a re-analysis to show it.
4. **Alert direction on the Network map** (approved 2026-12-27). Arrows on the red links, and which hosts sent, received or did both.
5. **Rarest signatures table on the Alerts page** (approved 2026-12-27). The 10 signatures with the fewest alerts.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox

## Reviewed

- [2026-12-27] idea: important visualizations NetSeer lacks → compared with Security Onion, Malcolm/Arkime, ntopng and Wazuh (docs only); map alert direction and rarest signatures approved and queued as items 4 and 5, not built yet; skipped: ATT&CK dashboard (0 of 58,547 live alerts tagged), Sankey; maybe later: country column, activity over time → this commit
- [2026-12-27] idea: hostname of 175.45.176.2 too long on the Network map → new, a junk DHCP name, not only a long one; approved and queued as item 1, not built yet → this commit
- [2026-12-27] next: cap the services list on the Devices page → built (50 per device, identified first, then a count), 530 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] next: process time counter in the pop-up while an analysis runs → built for offline runs, 528 tests passed, browser check passed; not tried on the running app → this commit
- [2026-12-27] idea: fixed-size note box that scrolls in the Analyses pop-up → new, approved, built with 4 rows; browser check passed; not tried on the running app → this commit
