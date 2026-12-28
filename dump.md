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

1. **Home top row:** make the Alerts, Cases and Devices tiles links, and move the case band counts up beside them.

Not queued, needs the owner's decision first: case status (New / Reviewed / Closed, plus a note; schema change). Maybe later: "new since last session" for devices and signatures.

Blocked: E1 final scoring, until an independent reviewer labels the episodes.

## Inbox
- clear up dump.md queue.
- idea: review how docs/20feb_zeek_ground_truth can be implemented for ground truth testing on CTU-SME-11 dataset (session 24)

## Reviewed

- [2026-12-28] review: how other tools present their dashboards → compared with Security Onion, Elastic Security, Wazuh, ntopng and EveBox (docs only); Home top row queued as item 1, not built yet; case status needs the owner's decision; maybe later: new since last session; skipped: custom dashboards, query languages, compliance and endpoint pages, Home time picker → this commit
- [2026-12-27] idea: import eve.json → new, approved, built (one file per new session, no mixing with captures), 561 tests passed, browser check and a real 86.5 MB round trip passed; not tried on the running app → this commit
- [2026-12-27] next: 1 to 5 items → all five built (junk hostnames, top targeted ports, destination port pie, map alert direction, rarest signatures), 548 tests passed, browser checks passed on a database copy; not tried on the running app → eccad87, ebd75ff, 35b4308, 1c4ba61 and this commit
- [2026-12-27] idea: important visualizations NetSeer lacks → compared with Security Onion, Malcolm/Arkime, ntopng and Wazuh (docs only); map alert direction and rarest signatures approved and queued as items 4 and 5, not built yet; skipped: ATT&CK dashboard (0 of 58,547 live alerts tagged), Sankey; maybe later: country column, activity over time → this commit
- [2026-12-27] idea: hostname of 175.45.176.2 too long on the Network map → new, a junk DHCP name, not only a long one; approved and queued as item 1, not built yet → this commit
