# dump.md — owner's idea inbox

How it works (see AGENTS.override.md "dump.md: idea inbox"):
- Write new ideas under **Inbox**, one bullet each. Rough wording is fine.
- The orchestrator reviews each idea against `docs/` (new / conflicts / duplicate / already done) and waits for your go-ahead before building it.
- Reviewed ideas move to **Reviewed** as `[YYYY-MM-DD] idea → verdict → commit`.
- Prompt "read dump.md #Inbox"

## Inbox

## Reviewed

- [2026-12-24] Proceed with next stage → approved the development guidance pilot and live-path checks, held-out scoring awaits independent review → this commit

- [2026-12-24] Proceed with the report-first plan → approved, resumed at B0 and prepared the blinded reviewer handoff, with episode adjudication and later tickets pending → this commit

- [2026-12-24] Require both a captured MAC and IP for the NetSeer device name → conflicts with CONCEPTS A3, skipped by owner → no implementation
- [2026-12-24] Give Overall Summary its own group and plain-language next steps for the whole analysis → owner approved analysis-level storage and triage wording, including migration of the RUSSEL summary from case 2707 → this commit

- [2026-12-24] Open Alert overview and put visualizations above tables → conflicts with the previous A10 layout, owner approved and implemented → this commit
- [2026-12-24] Slow Alerts navigation → owner chose a cancellable loading dialog for in-app navigation → this commit

- [2026-12-24] Standardize card sizing across the web app to reduce page scrolling → approved and applied using docs/UI-STANDARDS.md → this commit
- [2026-12-23] in Home, make Devices At Risk table as Top 10 Devices at Risk. → new, approved and implemented as a Home-only cap using the existing ranking → this commit
- [2026-12-23] in Home, add "Generate PDF Report" button section. Use docs\network-report-template.pdf as template. → new, approved and implemented as a one-page export for the selected analysis → this commit
- [2026-12-23] In AI page, add "Generate Overall Summary" above "Case" section. Recommend me the best prompt format for it. → new button, existing analysis summary reused with a cited triage prompt, approved → this commit
- [2026-12-21] Analyse docs/UPDATE.md (outside review of d8b0b5e) → mixed: items 1–2 (bundle metadata, 0–3 retrieval confidence) new, conflicted with CONCEPTS A7 (intents changed only the instruction), owner approved; 4 (live tick duplicates on retry) and 8a (cache key ignored model/prompt) real bugs; 6 already true in code + docs (I1 out of I since A5-1.2), report-only; 3, 5, 7, 8b, 8c, 9, GET rebuild, indexed membership (schema) not built by owner's choice; references unverified → new cycle C5, CONCEPTS A6/A7, brief §6c/§7, RAD-PLAN, WRITEUP §5.2/§8/§10 → 00b861f, cde0100, b2ec0eb, this commit
- [2026-12-16] Network/External sources tables pop-ups with enriched data → new (tables are on Devices, owner kept them there); external pop-up: table fields, alerts from/to links, Reputation from ti_cache else looked up on open (`POST /api/ti/{ip}`, any signed-in user, also during live capture, VT 15 s gap shared with the batch run) → conflicted with CONCEPTS A9 (lookups only after a run), owner approved the amendment; Networks pop-up: confidence, VLAN, gateway, ≤10 sample hosts, evidence; also fixed the "Showing 20 of N rows" bar shown under short tables since 9b93d52 → CONCEPTS A9/A10, brief §9, WRITEUP §7 → this commit
- [2026-12-16] Alerts Packets & Alerts charts horizontal scroll → new; same as Traffic Volume (8 px per bin, opens left, gear fixed, each chart on its own) → CONCEPTS A10, brief §9 → this commit
- [2026-12-16] Update the UI without refreshing the page → conflicted with CONCEPTS A13 (page reloads each interval); owner chose fetch + swap (over a JSON API + JS render, or SSE push): app.js swaps `data-live` regions, charts/map refetch on `live:updated`, reload only as fallback; Information page still reloads → CONCEPTS A13, brief §6c, RAD-PLAN → this commit
- [2026-12-16] Check AbuseIPDB & VirusTotal enrichment works → already done (0d05065): ti_cache 147 rows per source, newest 2026-12-16 09:38 (live 12), 0 ti_failed audits; 8 of 10 live-12 cases carry a reputation; Playwright on a DB copy: case 1924 shows L5 "208.95.112.1: reputation 1.8/9 (VirusTotal)", left out by the raise-only rule (A5), no page errors; prompt_maker also passes it to the LLM → no docs → this commit
- [2026-12-16] Live: network discovery & device linking don't work like offline → bug: `live.tick` never ran `run_discovery`, so alert links (red) and networks appeared only after Reprocess; now every tick, network evidence merged across ticks (in memory) → CONCEPTS A13, brief §6c, RAD-PLAN → this commit
- [2026-12-16] Live: arp-scan + nmap device discovery → conflicted with CONCEPTS §Live-mode privilege/A13 (passive, narrow sudoers); owner approved the amendment: one scan at live start (arp-scan --localnet, nmap -sS --top-ports 100) in `netseer-scan@` unit, own-scan alerts dropped, setting on by default; needs owner install (apt, unit, sudoers) → CONCEPTS A9/A13/A15, brief §6c, WRITEUP §9, RAD-PLAN → this commit
- [2026-12-16] Internal devices table by MAC (router with 2 IPs) → conflicted with schema `UNIQUE (analysis_id, ip)` and A14; owner (after Wazuh/ELK comparison: agentless tools key by IP) chose a UI grouping: one row per MAC, not for MACs with 3+ IPv4 (router forwarding, one capture had 253); table is on Devices, not Network → CONCEPTS A10, brief §9, WRITEUP §9 → this commit
- [2026-12-16] Live: top-bar countdown for page auto-update → new (no live page reloaded before); reload every `live_interval_s` (30 s) while the selected live session runs, paused while a pop-up/field/selection/AI generation/hidden tab → CONCEPTS A13, brief §6c → this commit
- [2026-12-16] Name NetSeer's own device "Netseer" in live capture → new; owner chose all analyses; `own_identity()` (`ip -j addr`), MAC decides when known, IP only for MAC-less (SLL) captures; stored analyses update on Re-analyse/Reprocess, running app needs a restart → CONCEPTS A3, brief §6 → this commit
- [2026-12-16] Traffic Volume chart horizontal scroll, focus left → new; widens at 8 px per bin past the card, opens scrolled left, legend/axis title left-aligned, gear fixed; y-axis scrolls with the chart → CONCEPTS A10, brief §9 → this commit
- [2026-12-09] Pie legends show % (Devices & Network) → new; one shared pie (protopies.js), legend now "name (x.x%)" like the tooltip → CONCEPTS A10, brief §9 → this commit
- [2026-12-09] Warn on Re-analyse/Reprocess when a process is already running, Cancel or Queue → partly done: runs already queue one at a time (`_run_lock`); new pop-up names the busy analysis with Queue / Cancel (page state at load; stale state only gives a needless warning) → CONCEPTS A10, brief §9 → this commit
- [2026-12-09] Re-analyse/Reprocess stuck, never finishes → bug: a failure inside EveLogger.finish's transaction (no ROLLBACK) discarded the `failed` status and audit, leaving `processing` forever; fixed (rollback in finish, run_offline, run_reprocess, live monitor); the failing exception did not reproduce (isolated rerun of "unsw" succeeded in 147 s), so the next failure now shows its error → RAD-PLAN Build record → this commit
- [2026-12-09] Internal/external alignment (HOME_NET + special addresses) → mostly duplicate: special-address filter (logger.py), 4-way direction, subnet discovery/auto-adopt (A17), EXTERNAL_NET toggle (A3) already done; real bug: 255.255.255.255 made a phantom 255.255.0.0/16 network (fixed); fc00::/7 added to default LAN CIDRs; CGNAT/fe80 pre-fill and confirm-subnet prompt rejected (Tailscale clash, duplicate devices, conflicts A17 auto-adopt); WRITEUP §9 notes → this commit
- [2026-12-09] Enrichment: expand device profile from eve.json → UA/JA3/JA4 already in CONCEPTS A3 but unbuilt (done: SSH software + TLS cert added); app_proto per port and PTR names already done; Fingerbank conflicts with A9, SSDP with A3 (no parser), MAC-keyed profile with schema/A14; DHCP 55/60, SMB host, community_id, flow/DNS rollups, GeoIP parked as future work (owner: spec gap only) → this commit
- [2026-12-06] Review RAD-PLAN for unbuilt work → new; remaining work is cutover (deploy, retention, hardening, evaluation, screenshots, demo feedback); owner chose 1 (stale WRITEUP) + 2 (sys_metrics) → 6368e9b, this commit
- [2026-12-03] Remove analysis dropdown from the top bar → conflicts with CONCEPTS A10 (header selector scopes every page); owner: skip → no change
- [2026-12-03] Detect randomized MAC → already done (oui.py locally administered bit, vendor "Private (randomised) MAC"); owner wanted it in Type: "Randomized MAC" note in the Type cell and pop-up, type unchanged (A14 weights kept) → CONCEPTS A10, brief §9 → b85841b
- [2026-12-03] Settings sections closed by default → conflicted with CONCEPTS A10 ("all open"); done, `#tab-<name>` still opens its section → CONCEPTS A10, brief §9 → b85841b
- [2026-12-03] Cases: "Attacker"/"Victim" → "Source"/"Destination" → conflicts with CONCEPTS A10; owner: skip → no change
- [2026-12-03] Which phase is not done → C1–C4 completed (awaiting owner demos), Phase 4 Cutover not started; Tailscale is development-only, W9 UFW LAN-only stands; stale health line dropped from RAD-PLAN Phase 4 → RAD-PLAN → b85841b
- [2026-12-03] ./stopnetseer.sh + stop every related process (Suricata kept running after a forced stop) → new; offline tools under `setpriv --pdeathsig TERM` (verified: child dies on parent SIGKILL, plain Popen child survived), app shutdown and start-up stop open live sessions (owner chose), script stops app then leftovers and live units → CONCEPTS A13, brief §6c, CLAUDE.md, RAD-PLAN → b85841b
- [2026-12-03] Remove Network Health → conflicted with CONCEPTS A5.4/A5.6/A10; owner chose full removal; done (no P(N), health, gauge or saturation check; I1 now evidence only) → CONCEPTS glossary/A5.4/A5.6/A10, brief §6/§9/§10, WRITEUP §4, CLAUDE.md → 4e2ae92, 9d14e5f
- [2026-12-03] "Incident" → "Case" → conflicted with CONCEPTS glossary ("possible incident"); owner chose a full rename; done in UI, URLs (/cases, old /incidents 404), schema (cases, case_groups, case_id, in-place migration), tests and docs; real DB migrated, data kept → CONCEPTS, brief, WRITEUP, RAD-PLAN → 9d14e5f
- [2026-12-03] Settings tabs → one page of collapsible sections, Configuration first, all open → conflicted with brief §9 ("one tab per section"); done → CONCEPTS A10, brief §9 → 4e2ae92
- [2026-12-03] Protocol above Traffic Volume (meant the Network page) → conflicted with CONCEPTS A10/brief §9; done → CONCEPTS A10, brief §9 → 4e2ae92
- [2026-11-24] Device hostname/services missing → new (code missed Suricata 8 `mdns` events; CONCEPTS A3 already lists mDNS); done, small gain (live 7: names 1 → 2, services 3 → 4) → CONCEPTS A3, brief §6 → 8423f71
- [2026-11-24] Remove Ingress-Egress from Traffic Volume → conflicts with CONCEPTS A10 Home; owner approved, done → CONCEPTS A10, brief §9 → 8423f71
- [2026-11-24] Devices Data (volume) column + Protocol/App protocol pies in the device pop-up → new, new table `proto_stats` (owner approved); unit follows Data Representation → CONCEPTS A10, brief §5/§6/§9 → 8423f71
- [2026-11-24] Network: Protocol + App protocol pies under Traffic Volume → new; done → CONCEPTS A10, brief §9 → 8423f71
- [2026-11-24] Information: NetSeer details default and first, % on Memory and Disk → new; done → CONCEPTS A10, brief §9 → f179dc6
- [2026-11-24] Chart axis settings in a gear pop-up, x-axis 1–1000 s/min/h, y-axis fixed → conflicted with A10 (5–3600 s, wheel); done, wheel dropped; traffic rounds up to 5 s and Packets/Alerts to whole minutes (storage steps), max 1000 h → CONCEPTS A10, brief §9 → f179dc6
- [2026-11-24] Cloud LLM: add DeepSeek and Claude → duplicate of the LLM Provider idea, done with it → f179dc6
- [2026-11-24] Settings > AI: LLM Provider dropdown (OpenAI, Claude, DeepSeek), model dropdown per provider, one private key each → changed A15; done, keys Fernet-encrypted and write-only, masked in errors, old shared key dropped (re-enter); model lists live from /models with the key, else built-in (Claude, DeepSeek; OpenAI live only) → CONCEPTS A15, brief §5/§7, RAD-PLAN, WRITEUP §5.3 → f179dc6
- [2026-11-24] DeepSeek 400 on AI explanation → bug; real call showed DeepSeek rejects json_schema ("This response_format type is unavailable now"), json_object works; fixed; full explanation with the new code not run yet (key gone) → brief §7, RAD-PLAN → f179dc6
- [2026-11-24] Devices: rows clickable with a pop-up → new; done (details, type, risk, incidents loaded on open, alert/incident links) → CONCEPTS A10, brief §9 → f179dc6
- [2026-11-24] `GET /health` 404s in the app log → not a NetSeer bug: opencode 2.3.2's `serve --service` probes for a local vLLM at 127.0.0.1:8000 every ~25 s; `disabled_providers` alone did not stop it; fixed outside the repo with `providers.vllm.settings.baseURL = "off"` in ~/.config/opencode/opencode.json; 0 probes in 75 s after the restart, DeepSeek models still listed → no docs → no code commit
- [2026-11-24] Home Traffic Volume: Total default, button left, x-axis follows bin → new; done, HH:MM for whole-minute bins → CONCEPTS A10, brief §9 → a40e319
- [2026-11-24] SSDP false positive 192.168.100.24 → 192.168.100.1:1900 → rule is `any → $HOME_NET 1900`, not caused by inside_rules; sender process not identified; owner chose (a): no change, use the "Ignore NetSeer and Tailscale alerts" dev setting → no docs → a40e319
- [2026-11-24] Traffic Volume on Network page → new; done, full width below Traffic Source + Analyses, one shared chart (static/js/traffic.js) → CONCEPTS A10, brief §9 → a40e319
- [2026-11-24] Network map: Internet click toggles outside nodes, hidden by default, links to Internet, curved links → conflicted with A17; done → CONCEPTS A17, brief §9 → a40e319
- [2026-11-24] Gateway from ARP "who has" and IPv6 router advertisement → /24 grouping already done; new: ARP (≥3 askers, .1/.254 first, probable) and RA (MAC → IPv4 device, strong), Suricata ARP log on; RA seen in real eve (fe80::1 = 192.168.100.1's MAC), 1-min real ARP capture had only the router asking → CONCEPTS A17 → a40e319
- [2026-11-24] Test VirusTotal, ensure enrichment works → key and API work (8.8.8.8: 92 engines, 1 malicious); fixed live enrichment, 20-IP cap, rate limit; real session lookup not run → CONCEPTS A9, RAD-PLAN → 0d05065
- [2026-11-24] Alerts table filter rework → new; done with port, UTC time, proto, IP prefix/CIDR, removable chips → CONCEPTS A10, brief §9, RAD-PLAN → 0d05065
- [2026-11-24] Live stores eve.json + re-analyse → storing already done; Reprocess added, no new Suricata detection, device types kept → CONCEPTS A10/A13, brief §6c/§9 → 5cba687
- [2026-11-24] Settings tick to ignore NetSeer + Tailscale → new; done, default off, live only, alerts only; session 7: 20,551 of 23,540 hidden → CONCEPTS A3/A15, brief §6c → 5cba687
- [2026-11-24] Delete "## Archive" → done; text stays in git history → 5cba687
- [2026-11-24] Network: Traffic Source left, Analyses list right, row pop-up → conflicted with A10/brief §9; done → CONCEPTS A10, brief §9 → 1e01d12
- [2026-11-24] Alerts: new columns, row pop-up, copy raw eve.json → conflicted with A10/brief §9; done, Signature and Direction moved to the pop-up, incident page keeps its drawer → CONCEPTS A10, brief §9 → 1e01d12
- [2026-11-24] LAN CIDRs auto from local subnet → conflicted with A15; done for live sessions, custom list wins, offline unchanged → CONCEPTS A15 → e4d48f7
- [2026-11-24] Decay / half-life → mostly done; demo default 3 h, production 7 days, health fades on read; Elastic 30 days recorded as a window → CONCEPTS A5.4/A15 → e4d48f7
- [2026-11-24] Remove I1 from impact, criticality as device weight (Option B) → conflicted with A5.2/A5.4; done, applied once at network step → CONCEPTS A5.2/A5.4/A5.6 → e4d48f7
- [2026-11-24] Replace damped_union with rank-weighted sum, no k^1.5 → conflicted with itself (Elastic example matches k^1.5); owner took the recommendation, damped_union kept → CONCEPTS A5.4 → e4d48f7
- [2026-11-24] Network health, contributors, triage label → done; A5.6 health 62 → CONCEPTS A5.4/A5.6 → e4d48f7
- [2026-11-24] Alert severity / volume unchanged → duplicate, no work → e4d48f7
- [2026-11-24] Scoring tests and risk_eval → done; "split never raises" is impossible for identical incidents, so the rise is bounded below 0.09 → e4d48f7
- [2026-11-24] Spec sync, papers in report/references → done in docs; report text still to update on Windows → WRITEUP §4.5 → e4d48f7
- [2026-11-24] Commit README.md → done → f20f2d3
- [2026-11-23] Reorganize Settings → done in f93cc03, reverted by owner with the unslop UI, back in Inbox → 83c7255
- [2026-11-23] Proper mobile UI → done in f93cc03, reverted by owner with the unslop UI, back in Inbox → 83c7255
- [2026-11-23] All graphs broken → new bug from stale cached app.js; fixed with no-cache on static files → 92f8c77
- [2026-11-23] Alerts severity without [x] → conflicted with CONCEPTS A5.5, brief §9; done everywhere → CONCEPTS, brief §9, WRITEUP → 92f8c77
- [2026-11-23] Use /unslop for UI/UX after logic → new; adopted with limits (polish only, audit first, protected risk and wording), pinned 620163e → CLAUDE.md, AGENTS.md → c6efa5d
- [2026-11-23] Traffic Volume as lines → new; done → CONCEPTS A10 → c6efa5d
- [2026-11-23] Sidebar bound to browser height, Log out to topbar → height already done; move done → CONCEPTS A10, brief §9 → c6efa5d
- [2026-11-23] Device Attribution scrolls only its table → new; done → c6efa5d
- [2026-11-23] Detected Alert Classes as scrollable bars → conflicted with pie in A5.5/brief §9; done → CONCEPTS A5.5, brief §9 → c6efa5d
- [2026-11-23] Alert severity chips like Top Incidents → new; done, also on incident detail → CONCEPTS A10 → c6efa5d
- [2026-11-23] Home Analysis: Alert Groups → Total bit/byte/packets → new; done, follows Data Representation → CONCEPTS A10 → c6efa5d
- [2026-11-23] Left panel: Log out always visible → partly done before; only links scroll now → CONCEPTS A10 → a7f0e76
- [2026-11-23] Home: Traffic Volume, amount per bin, input + wheel + Reset, swap with Top Incidents → reversed the per-second choice; owner set a 5 s minimum, new `traffic_stats` → CONCEPTS A10, brief §5/§9 → a7f0e76
- [2026-11-23] Playwright usable by orchestrator and workers → new; done, cleaned DB copy via `netseer.eval.browser_env`, tested from a real worker → CLAUDE.md, AGENTS.md → 8547369
- [2026-11-23] Orchestration token rules → partly adopted: same-session fixes for rejected diffs, 8-read budget, no file dumps; shared plan file rejected (conflicts with copied constants in briefs), rest already covered → CLAUDE.md, AGENTS.md → 8547369
- [2026-11-23] Site runs via `./startnetseer.sh` on Tailscale → new note; done; Tailscale vs W9 UFW LAN-only left for the owner → CLAUDE.md, RAD-PLAN decisions → 8547369
- [2026-11-23] Orchestrator-worker + RAD efficiency → good for building, weak on recorded user feedback; empty feedback log created; Claude cost not measured → docs/feedback-log.md → 8547369
- [2026-11-23] Network: Traffic Source, Network Adapter option, required Session Name → new; done → CONCEPTS A10, brief §9 → 6598fac
- [2026-11-23] AI: toggleable prompt view + copy button → new; done, buttons do not run the LLM → CONCEPTS A10, brief §9 → 6598fac
- [2026-11-23] Home: Alert Trend → Traffic Rate (Ingress-Egress / Total) → conflicted with A10; owner approved, packet_stats schema changed; per second → CONCEPTS A10, brief §5/§9 → 6598fac
- [2026-11-23] Settings: Data Representation (bit/byte/packet) → new; done, applies to Traffic Rate → CONCEPTS A15 → 6598fac
- [2026-11-23] Alert ID column first → existing alerts.id shown, no schema change → CONCEPTS A10 → 0a90eb2
- [2026-11-23] Incident ID column first → existing incidents.id shown, no schema change → CONCEPTS A10 → 0a90eb2
- [2026-11-23] Left panel fixed to screen height → new; done → CONCEPTS A10 → 0a90eb2
- [2026-11-18] Implement docs/risk_scoring_redesign.md → partly adopted: I1 once (unweighted roll-up), k^1.5 = NetSeer heuristic, health = triage index; weighted mean, EMA, lookback window not adopted; ATT&CK breadth deferred → CONCEPTS A5.4/A5.6 → 8049477
- [2026-11-18] Review docs/netseer-risk-scoring-implementation-spec.md vs current model → not adopted as a whole (would undo A5 decisions; weaker evidence); adopted its audit fields, stable order, evaluation → CONCEPTS A5.3/A5.4
- [2026-11-18] Don't burn tokens; smarter route when stuck in a loop → new; done → CLAUDE.md "Token economy and loop guard", AGENTS.md "Save tokens"
- [2026-11-18] maclookup.app API when the local OUI lookup returns unknown → new; done, setting on by default, OUI only, cached → CONCEPTS A3/A9/A15
- [2026-11-18] progress.md = change log only → conflicted with CLAUDE.md/KICKOFF/WRITEUP pointers; done: environment → brief §3a, Tables 4.12/4.13 + demo commands → WRITEUP §8/§10, build record + decisions → RAD-PLAN; pointers updated
- [2026-11-18] Alerts table: Time (UTC), Severity, Signature, Class, Direction, Source, Destination, Proto; Priority → Severity [1] High…[4] Info → new; done (also incident raw alerts, filters, pie) → CONCEPTS A5.5/A10, brief §9
- [2026-11-18] Map shouldn't show "netmask" as a source → no netmask node existed; meant broadcast/multicast/unspecified addresses → hidden unless a device (.0 hosts kept) → CONCEPTS A17
- [2026-11-18] Home: Analysis card above Network health & Top incidents → new; done → CONCEPTS A10, brief §9
