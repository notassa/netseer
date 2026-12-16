# NetSeer — progress

Last updated: 2026-12-16

## Change log
Format: `[YYYY-MM-DD] change`, newest first. One line per finished task. Details: `docs/RAD-PLAN.md` (Build record, decisions to confirm), `docs/WRITEUP.md` §8 (Tables 4.12/4.13), `docs/PROTOTYPE-BRIEF.md` §3a (environment).
- [2026-12-16] Devices: Networks and External sources rows open pop-ups; external pop-up shows TI reputation (cache, else on-demand lookup, A9 amended); Alerts packets/alerts charts scroll sideways; fixed short-table pager bar showing
- [2026-12-16] Live pages update in place each interval (fetch + swap of data-live regions, charts and map refetch) instead of reloading
- [2026-12-16] Checked TI enrichment (AbuseIPDB + VirusTotal) end to end on live session 12: cached, scored as L5, shown on the case page; no code change
- [2026-12-16] Live ticks now refresh network discovery and alert links (Devices map red links, networks) instead of only after Reprocess
- [2026-12-16] Live discovery scan: arp-scan + nmap top 100 TCP ports from the LAN NIC at session start (netseer-scan@ unit, setting on by default), results imported as devices, own-scan alerts dropped; awaiting owner install
- [2026-12-16] ./startnetseer.sh now restarts: runs the stop steps first, then starts the app
- [2026-12-16] Devices table: one row per MAC (IPs sharing a MAC grouped unless the MAC has 3+ IPv4 addresses); type change applies to the whole row; data stays per IP
- [2026-12-16] Live: pages reload every live processing interval while the selected live session runs, with an "Update in N s" countdown in the top bar (pauses while the user is busy)
- [2026-12-16] Name NetSeer's own machine "NetSeer" in every analysis (matched by its NIC MACs, or its IPs when the capture has no MACs)
- [2026-12-16] Traffic Volume chart widens past the card at 8 px per bin and scrolls sideways, opening at the earliest time
- [2026-12-09] Network: Re-analyse/Reprocess warn with a Queue / Cancel pop-up when another analysis is queued or running; Protocol/App protocol pie legends show share %
- [2026-12-09] Fix silent stuck `processing` after a failure inside a DB transaction (EveLogger.finish had no ROLLBACK, so the failure record was discarded); roll back before recording the failure
- [2026-12-09] Stop 255.255.255.255 and other special addresses creating a network (phantom 255.255.0.0/16); add fc00::/7 to default LAN CIDRs; WRITEUP §9 EXTERNAL_NET and single-zone notes
- [2026-12-09] Add device software profile (`devices.profile_json`: UA, JA3/JA4, SSH software, TLS cert) in the device pop-up; JA3/JA4 on in netseer.yaml
- [2026-12-06] Add eval/sys_metrics.py (LLM latency read-only; timed re-analysis with CPU/RAM on a DB copy); "unsw" 7,629 MB in 171.4 s
- [2026-12-06] WRITEUP §8 tests 293/293; §9 limit 8 no longer says real-time is unbuilt (live alert delay 11.0–29.5 s)
- [2026-12-03] Add ./stopnetseer.sh; offline tools die with the app (setpriv --pdeathsig); app shutdown and start-up stop open live sessions; Devices Type notes a randomized MAC; Settings sections closed by default
- [2026-12-03] Remove network health; rename "possible incident" to case (UI, URLs, schema with migration); Settings as collapsible sections, Configuration first; Network Protocols above Traffic Volume
- [2026-11-24] Device names from mDNS; Traffic Volume without Ingress-Egress; Devices Data column; Protocol and App protocol pies (new `proto_stats`) on Network and in the device pop-up
- [2026-11-24] Cloud LLM provider list (OpenAI, Claude, DeepSeek) with one encrypted key each, DeepSeek 400 fixed (json_object); Information opens on NetSeer details with memory/disk %; Devices row pop-up; chart time-axis gear pop-up (1–1000 s/min/h); tests no longer touch the real database
- [2026-11-24] Stop opencode probing port 8000 for vLLM (owner config, outside the repo)
- [2026-11-24] Traffic Volume: Total default, time axis follows bin, shared chart also on Network; network map hides outside sources behind Internet, curved links; gateway from ARP askers and IPv6 router advertisements (Suricata ARP log on)
- [2026-11-24] Rework Alerts table filters; fix TI enrichment for live sessions, the 20-IP cap and the VirusTotal rate limit
- [2026-11-24] Add live Reprocess from stored eve.json and a development Settings tick to ignore NetSeer and Tailscale alerts
- [2026-11-24] Network: Traffic Source and Analyses side by side with an analysis pop-up; Alerts: new columns and a detail pop-up with copyable raw eve.json
- [2026-11-24] Add auto LAN subnet for live sessions; risk model A5-1.2: I1 becomes the device weight in network health, 3 h demo half-life, health fades on read; A5.6 health 62
- [2026-11-23] Revert UI to before the unslop pass (keeps no-cache and severity labels); disable the unslop skill
- [2026-11-23] Group Settings into a side menu and sections; make all pages work at phone width with a slide-in menu
- [2026-11-23] Fix charts breaking on a stale cached app.js; show severity as High, Medium, Low, Info without [n]
- [2026-11-23] One UI style system across all pages and both themes; approved unslop polish applied
- [2026-11-23] Line Traffic Volume, total traffic card, Log out in topbar, attribution table scroll, alert class bars, severity chips; unslop rules added
- [2026-11-23] Home Traffic Volume on a 5-second table (5–3600 s bins, wheel + Reset), cards swapped; Log out always visible
- [2026-11-23] C4 live check passed (alerts stored in 11.0–29.5 s); worker browser checks, token rules, startnetseer note, empty feedback log
- [2026-11-23] Real mirrored live capture verified (session 7: 85/85 alerts stored); C4 alert-delay check still open
- [2026-11-23] opencode workers load the caveman and ponytail skills (AGENTS.md)
- [2026-11-23] Traffic Source card, AI prompt view + copy, Home Traffic Rate (packet_stats by direction), Data Representation setting
- [2026-11-23] Alert ID and Incident ID columns first in their tables; left panel fixed to screen height
- [2026-11-18] Risk redesign reviewed: asset criticality counted once (network roll-up no longer weights by I1/9), k^1.5 damping relabelled as a NetSeer heuristic, health framed as a triage index; A5.6 health 62 → 47; model version A5-1.1. 213 tests
- [2026-11-18] Risk spec reviewed: keep CONCEPTS A5; add model version + data-quality flags to factors_json, stable incident order, `eval/risk_eval.py` (sensitivity, ablation, Spearman) and suppression count in `unsw_validate`. 213 tests
- [2026-11-18] Add token-economy and loop-guard rules (`CLAUDE.md`, `AGENTS.md`)
- [2026-11-18] Online MAC vendor fallback (maclookup.app, OUI only, cached, setting on by default); progress.md is now the change log only (environment → brief §3a, Tables 4.12/4.13 + demo commands → WRITEUP §8/§10, build record + decisions → RAD-PLAN). 208 tests
- [2026-11-18] dump.md ideas 1–3: Alerts table shows 8 columns with Severity = Suricata priority as [1] High…[4] Info (also on the incident raw-alerts table; ET severity column and filter removed); network map leaves out broadcast, multicast and unspecified addresses that are not devices; Home shows the Analysis card first. 203 tests
- [2026-11-18] Add caveman + ponytail style rules (`CLAUDE.md`, ponytail rules for workers in `AGENTS.md`)
- [2026-11-18] Add orchestrator/worker workflow: Claude plans and reviews, DeepSeek workers (opencode) code (`CLAUDE.md`, new `AGENTS.md`); `dump.md` becomes an idea inbox reviewed against `docs/`; this dated change log
- [2026-11-03] Commit the prototype to GitHub (`6030a05 Add NetSeer FYP2 prototype`)
- [2026-10-22 – 2026-11-03] C3 change requests 2–5: algorithm review, inside-LAN detection, upload checks, AI stop, map and alert-page changes (exact dates not recorded; see RAD-PLAN decisions)
- [2026-10-22] Steps 11 + 12: live mode code done; hardware check partly done (switch SPAN source ports still to set)
- [2026-10-21] C3 change request 1: services fold, MACs + Wireshark vendors, saved AI, tree map, Clear log, Settings tabs
- [2026-10-21] Steps 8–10: knowledge base + RAG, evidence + LLM + verifier + AI page, optional TI + cloud backend
- [2026-10-21] Subnet auto-adopt
- [2026-10-21] C2 change request: timeline, 20-row tables, pie %, health model, capture checks, subnets, map
- [2026-10-21] Steps 5–7: contextor, scorer + roll-up, incidents + Home + NetSeer configuration
- [2026-10-21] C1 polish, change request 3, Fix + Detonate, C1 change request (large uploads, progress bar, Information page)
- [2026-10-21] Steps 0–4: environment audit, skeleton, auth, offline ingest, devices
