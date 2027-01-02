# NetSeer — Development Brief (for the orchestrator session (Claude Code or Codex) on the Ubuntu server)

> Read by section; `docs/README.md` says which. Cycles C1–C4 (§10) are built; current work is in `docs/CURRENT-PLAN.md`. `CONCEPTS.md` is the source of truth; this brief is how to build it. The schedule is in `docs/RAD-PLAN.md`.

## 1. What NetSeer is (one paragraph)
NetSeer is an AI-assisted alert interpretation layer for small flat networks. Suricata detects. NetSeer runs **Alert-Context Processing (ACP)**: a deterministic pipeline that normalises, enriches, aggregates, correlates and risk-scores Suricata alerts into *cases*. It then builds a structured evidence package that a **local LLM (Ollama)** explains in plain language for non-expert admins. A **verifier** checks every explanation against the evidence. There is **no machine learning**; the LLM never detects, scores or confirms a compromise. NetSeer works on **uploaded pcaps (offline)** and on **live traffic from a switch mirror port (real-time)**.

## 2. Scope
All features in `CONCEPTS.md`, built in four cycles:
- **C1 — Foundation & offline mode:** first-launch setup, two accounts, auth, theme, network selection (offline), multi-pcap upload, Suricata, logger, devices + attribution, analyses browser, Alerts page with alert mix.
- **C2 — ACP & risk:** aggregation, correlation, hybrid risk model (CONCEPTS A5), Cases, Home, NetSeer configuration.
- **C3 — Interpretation:** evidence package, RAG knowledge base, Prompt Maker, Ollama, verifier, AI page; optional TI (AbuseIPDB/VirusTotal) and cloud LLM.
- **C4 — Real-time mode:** NIC detection and stall states, live Suricata unit, eve tailer, incremental ACP, live attribution, session records.

Out of scope: ML detection, IPS/blocking, multi-site, more than two accounts.

## 3. Environment (Ubuntu Server 24.04 · i5-9600T · 16–24 GB RAM · 256 GB SATA SSD · 2 wired NICs)
```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable && sudo apt update
sudo apt install -y suricata jq python3-venv ieee-data tcpdump wireshark-common ethtool iproute2
sudo suricata-update                      # ET Open -> /var/lib/suricata/rules/suricata.rules
sudo suricata-update list-sources         # then enable the abuse.ch sources (sslbl-blacklist, sslbl-c2, urlhaus, feodotracker) and run suricata-update again
curl -fsSL https://ollama.com/install.sh | sh && ollama pull llama3.2:3b
python3 -m venv .venv && . .venv/bin/activate
pip install fastapi "uvicorn[standard]" jinja2 python-multipart argon2-cffi httpx pydantic cryptography mitreattack-python pytest
```
- Copy `/etc/suricata/suricata.yaml` to `netseer/config/suricata/netseer.yaml`. In its eve-log output set `ethernet: yes`, alert `metadata: yes`, dhcp `extended: yes`, and enable `alert, anomaly, flow, dns, http, tls, dhcp, ssh, smb, fileinfo`.
- Download Chart.js 4 once to `netseer/web/static/vendor/chart.umd.min.js` (works offline).
- `mergecap` comes with `wireshark-common`. Answer "No" to the non-root capture prompt.

### 3a. As built (step 0 audit, 2026-10-21)
| Item | Value |
|---|---|
| OS | Ubuntu 24.04.5 LTS, kernel 6.8.0-147-generic, timezone UTC |
| CPU | Intel Core i5-**9600T** (6 cores, AVX2/FMA). The original plan said i5-9500T |
| RAM | 15 GiB + 4 GiB swap |
| Disk | `/` 98 GB LVM volume, 85 GB free (the SSD has unallocated space left in the VG) |
| Suricata | 8.0.7 (OISF PPA), config `netseer/config/suricata/netseer.yaml` |
| Rules | `/var/lib/suricata/rules/suricata.rules`: 109,262 alert rules (ET Open + abuse.ch SSLBL blacklist, SSLBL C2, Feodo Tracker, URLhaus). ThreatFox has no suricata-update source |
| Tools | mergecap/editcap 4.2.2, jq, ethtool, tcpdump, ieee-data OUI (`/usr/share/ieee-data/oui.csv`) |
| Python | 3.12.3, venv `.venv`: fastapi 0.156.4, uvicorn 0.54.0, jinja2 3.1.6, python-multipart 0.0.32, argon2-cffi 25.1.0, httpx 0.28.1, pydantic 2.14.1, cryptography 50.0.2, mitreattack-python 6.3.1, pytest 9.1.1 |
| Chart.js | 4.4.9, vendored at `netseer/web/static/vendor/chart.umd.min.js` |
| Ollama | service active, `llama3.2:3b` pulled (2.0 GB), 100% CPU |
| Permissions | `netseer` is in group `suricata` (needed to read rules and `/etc/suricata`) |

#### NICs

| NIC | Driver | Role | State at audit |
|---|---|---|---|
| `eno1` | e1000e (Intel I219-V, onboard) | **LAN** — dashboard, 192.168.100.24/24, gw 192.168.100.1 | up |
| `enxec1ac300527e` | r8152 (UGREEN USB 3.0 adapter) | **Mirror port** (C4) — no IP, promiscuous | connected to TP-Link ES208G port 5 (mirror of ports 4, 6, 7, 8, both directions); verified 2026-11-23 |

#### Ollama speed (`llama3.2:3b`, short prompt, warm model)

| Run | Prompt eval | Generation |
|---|---|---|
| 6 threads, one core busy with a crash-looping `suricata.service` | 85 tok/s | **1.8 tok/s** (thread contention) |
| 5 threads | 48 tok/s | **8.1 tok/s** |
| 4 threads | 42 tok/s | **8.8 tok/s** |

Estimate for one explanation (~2,500 prompt tokens, ~400 output tokens): about 50 s prompt + 50 s output ≈ 1.5–2 min. Re-measure with all 6 threads once the system `suricata.service` is disabled.

#### Open environment items
- The packaged `suricata.service` is enabled and crash-loops on the non-existent `eth0` (325+ restarts), burning one core. NetSeer doesn't use it: `sudo systemctl disable --now suricata`.

## 4. Code layout (existing skeleton; *new* = add)
```
netseer/
  config/        netseer.toml (defaults, CONCEPTS A15), common-passwords.txt, suricata/netseer.yaml,
                 systemd/{netseer.service, netseer-live@.service}, nginx/netseer.conf, sudoers.d/netseer   (new files)
  eval/          (new) unsw_validate.py, acp_metrics.py, ai_eval.py, sys_metrics.py
  src/
    api/         main.py, deps.py, auth.py, routers/{setup,auth,home,network,alerts,cases,devices,ai,settings,api}.py
    engine/      (new) ingest.py, live.py, logger.py, contextor.py, linker.py, scorer.py, oui.py, alert_mix.py
    database/    schema.sql, db.py, pcaps/<analysis_id>/, eves/<analysis_id>/
  ai/            prompt_maker.py, rag.py, llm_caller.py, verifier.py, schemas.py, prompts/*.j2, kb/build_kb.py, kb/playbooks/*.md
  web/           templates/, static/{css,js,vendor}/
  tests/         fixtures/{eve_sample.json, small.pcap}, test_*.py
  cli.py         (new) init-db, rebuild-kb, run-offline <pcaps...>, pregen <analysis_id>
```
- Rename `ai/llm-caller.py` → `ai/llm_caller.py` and `ai/prompt-maker.py` → `ai/prompt_maker.py`.
- Add `__init__.py` files so `netseer` is importable.
- `.gitignore` the `src/database/pcaps/`, `src/database/eves/` and `*.db` contents.

## 5. Database (`src/database/schema.sql`, SQLite in WAL mode)
```sql
users(id PK, username UNIQUE, pw_hash, role CHECK(role IN('admin','user')), theme DEFAULT 'white', created_at)
CREATE UNIQUE INDEX one_per_role ON users(role);          -- enforces 1 admin + max 1 user
login_attempts(username, ts, success)
sessions(token PK, user_id, csrf, created_at, last_seen, expires_at)   -- 10 min, extendable
audit_log(id PK, ts, user_id, action, detail, ip, mac)     -- ip/mac of the client for account events
settings(key PK, value)                                    -- overrides config/netseer.toml
api_keys(name PK, ciphertext)                              -- Fernet-encrypted (abuseipdb, virustotal, openai, claude, deepseek)
analyses(id PK, name, mode CHECK(mode IN('offline','live')), status, created_at, started_at, stopped_at, note,
         mirror_if, lan_if, eve_offset DEFAULT 0, n_events DEFAULT 0, n_alerts DEFAULT 0, error)
analysis_files(analysis_id, filename, sha256, size)
alerts(id PK, analysis_id, ts, flow_id, src_ip, src_port, dest_ip, dest_port, proto, app_proto,
       sid, signature, category, classtype, priority, sig_severity, mitre_tactic, mitre_technique,
       direction, raw_json)
devices(id PK, analysis_id, ip, mac, vendor, hostname, services_json, profile_json, first_seen, last_seen,
        type DEFAULT 'unknown', criticality REAL DEFAULT 5, risk REAL DEFAULT 0, attributed INTEGER DEFAULT 0)
alert_groups(id PK, analysis_id, src_ip, dest_ip, sid, signature, classtype, proto, dest_port,
             first_seen, last_seen, count, max_priority, rep_alert_id, alert_ids_json)
cases(id PK, analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, n_alerts,
          likelihood REAL, impact REAL, band, score REAL, factors_json, evidence_json)
case_groups(case_id, group_id)   -- indexed on each column
case_reviews(analysis_id, src_ips_json, dest_ips_json, first_seen, status New/Reviewed/Closed, note, n_alerts, updated_at,
         PK(analysis_id, src_ips_json, dest_ips_json, first_seen))   -- kept when results are cleared; no row = New
findings(id PK, analysis_id, rule, role, host, category, anchor_alert_id, first_seen, last_seen, band, n_alerts, n_signatures,
         n_peers, UNIQUE(analysis_id, rule, role, host, category, anchor_alert_id))   -- smallest member alert id keeps the id on rebuilds
finding_cases(finding_id, case_id)   -- indexed on case_id
interpretations(id PK, case_id NULL, analysis_id NULL, intent, model, evidence_hash,
                output_json, verification_json, created_at, latency_s)   -- one owner per row
packet_stats(analysis_id, minute, packets, bytes)            -- per minute; flows spread over their duration
traffic_stats(analysis_id, second, ii_packets, ii_bytes, ie_packets, ie_bytes, ei_packets, ei_bytes)  -- per 5 s (UTC epoch); ii = INT>INT, ie = INT>EXT, ei = EXT>INT
proto_stats(analysis_id, ip, kind, name, flows, packets, bytes, PK(analysis_id, ip, kind, name))  -- ip '' = whole network; kind 'proto' (TCP/UDP/ICMP…) or 'app' (app_proto, 'unknown' when missing/failed)
external_hosts(id PK, analysis_id, ip, hostname, direction, first_seen, last_seen, n_flows, n_alerts, bytes,
               ports_json, peers_json, UNIQUE(analysis_id, ip))
ti_cache(indicator PK, source, result_json, fetched_at)
analysis_info(id PK, analysis_id, kind, level CHECK(level IN('info','warning')), title, detail_json, created_at)
                                                           -- kind 'capture' (A16) or 'network' (A17)
host_links(analysis_id, a, b, flows, bytes, alerts, first_seen, last_seen, PRIMARY KEY(analysis_id, a, b))   -- a < b; map edges
```
Index every `analysis_id` column. All pages read through `analysis_id`. Interpretations use the case foreign key. The analysis foreign key is kept for Overall Summary rows saved before the feature was removed on 2026-12-28. Startup migrates those rows through their former case's analysis, keeping interpretation IDs and outputs.

## 6. Pipeline (`src/engine/`)
### 6a. Offline (C1)
1. **ingest.py**
   - Accept ≥1 files and validate each: pcap magic `d4c3b2a1`/`a1b2c3d4`/`4d3cb2a1`/`a1b23c4d` or pcapng `0a0d0d0a`, size ≤ the per-file cap (8192 MB).
   - Upload flow (streams to disk, no multipart): `POST /api/uploads` (one file: name + size, optional existing session `analysis_id`; disk guard) → `PUT /api/analyses/<id>/files/0` raw body → `POST /api/analyses/<id>/start` (`analyse` true → merge all session files and run; false → `pending`).
   - Save to `src/database/pcaps/<id>/` and record SHA-256 in `analysis_files`.
   - If there are several files, run `mergecap -F pcap -w merged.pcap <files...>` (chronological merge; classic pcap because libpcap rejects a pcapng whose interfaces differ in snaplen or link type); one analysis per upload. `merged.pcap` is deleted when the run ends, fails or is stopped, and at the next start after a restart; the original captures stay.
   - Run `suricata -c config/suricata/netseer.yaml -r <pcap> -l src/database/eves/<id>/ -k none`.
   - An `eve.json` import (one `.json` file, new session only; CONCEPTS A13) skips `mergecap` and Suricata: the stored file is hard-linked to `eves/<id>/eve.json` and the status goes `queued → processing`.
   - Status: `uploading → (pending →) queued → running_suricata → processing → awaiting_attribution → done | failed`.
   - Auto name: `Offline — <first file> (+N) — <YYYY-MM-DD HH:MM>`.
2. **logger.py (ACP 1–2)**
   - Stream eve.json.
   - `alert` → `alerts` (keep `raw_json`; `classtype` and `priority` from the alert; `sig_severity`, MITRE IDs from `alert.metadata`).
   - `direction` comes from `LAN_CIDRS` (`ext->int`, `int->ext`, `int->int`, `ext->ext`).
   - Devices = every internal IP in any event:
     - `mac` from `ether`
     - `vendor` from the OUI in `/usr/share/ieee-data/oui.csv`
     - `hostname` **NetSeer** for this machine (`logger.own_identity()`, `ip -j addr`: a device whose MAC is one of its NIC MACs, or with no MAC (SLL) whose IP is one of its addresses), else from `dhcp.hostname`, else from `mdns` responses (A/AAAA/SRV names; UUID/hex privacy names skipped)
     - `services` from flows where the device is the destination, plus mDNS SRV ports (advertised services)
     - `profile_json` (software profile, CONCEPTS A3): `{"user_agents", "ja3", "ja4", "ssh_client", "ssh_server", "tls_subject", "tls_issuer"}`, lists of at most 5 distinct values; client fields from the event's `src_ip`, server fields from its `dest_ip`; shown in the Devices pop-up
   - `flow` → `packet_stats` per minute (total) and `traffic_stats` per 5 s (by packet direction), and `proto_stats` (flows/packets/bytes per transport and app protocol, per internal device and for the whole network).
   - Missing values stay NULL and display as **unknown**.
   - Then network discovery (A17). If the looks-local networks hold more hosts than the devices, store them as the analysis's LAN (`settings` key `lan_cidrs:<id>`), clear the results and run Suricata + logger once more (HOME_NET and directions use the analysis's LAN everywhere).
3. After ACP, set `awaiting_attribution`. The UI shows the Device Attribution modal for unattributed devices; saving it (or "skip, keep Unknown") moves the analysis to `done`.

### 6b. ACP 3–6 (C2)
- **rules.py:** every rule and number of CONCEPTS A3–A5, each with its source (title, link, quote). A test fails if a rule or number has no source. Don't copy the numbers here.
- **contextor.py:** cases by source and destination address within 5 h of the first alert, alert groups inside a case, multi-tactic host flags, "invalid checksum" alerts left out, title template (CONCEPTS A4).
- **linker.py:** links cases into findings (CONCEPTS A4, L1). Runs between contextor and scorer, so a failed link step leaves the old model version and is retried. Never changes a case.
- **scorer.py:** alert score, case band and score, device risk and level (CONCEPTS A5). `factors_json` stores the deciding alert, severity, score, rules and model version. `cases.likelihood` and `cases.impact` are no longer used and stay NULL.
- **acp.py:** an analysis scored by an older model version is rebuilt when a page first opens it. Device type and TI never change a score.
- **alert_mix.py:** `SELECT classtype, COUNT(*)` and `SELECT priority, COUNT(*)` per analysis → shares, used only for the "Detected Alert Classes" chart.

### 6c. Real-time (C4)
- **live.py, interface discovery:**
  - List `/sys/class/net/*`, excluding `lo` and virtual interfaces.
  - Show `operstate`, `carrier`, `address`, and whether the interface has an IPv4 address (`ip -j addr`).
  - The user picks the Mirror port and the LAN port; they must differ and the LAN port needs an IPv4 address (checked in the browser and in `create_session`). Warn if the Mirror port has an IP (browser only).
- **Stall state machine** (`analyses.status`):

| State | Leaves when |
|---|---|
| `waiting_interfaces` | Both carriers are up |
| `waiting_traffic` | The mirror's `statistics/rx_packets` rises across two polls 5 s apart |
| `ready` | The user confirms |
| `running` | The user stops the session |
| `stopped` | — |

  If a carrier drops while `running`, the session goes back to `waiting_interfaces`, keeps its data, and shows a banner.
- **Capture service:** `config/systemd/netseer-live@.service` runs `suricata -c … --af-packet=%i -l /…/eves/<id>/` as user `netseer` with `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`. The app starts and stops it via `sudo systemctl start|stop netseer-live@<nic>`. The sudoers rule allows only those two commands for the `netseer` user. Pass the output dir through an environment file written per session.
- **Tailer:**
  - Every *live processing interval*, read eve.json from `analyses.eve_offset` and handle log rotation (inode change → offset 0).
  - Run logger on the new lines, then `run_discovery` (alert counts per host pair + networks, A17; the session's `NetEvidence` is merged across ticks in memory, Reprocess rebuilds it after a restart), then contextor + scorer over the session (incremental: new groups merge into open groups inside the windows).
  - Logger writes (alerts, devices, statistics) and the new offset commit in one transaction (`EveLogger(own_tx=False)`); a failure rolls all of it back, so the retry reads the same lines with no duplicates. Discovery and ACP run after the commit.
  - External hosts are merged across ticks: ports and peers are united (at most 20 each) and the direction becomes `both` when both were seen.
  - DHCP, mDNS and DNS names are kept in memory for the whole session, so a name and its traffic may arrive in different ticks. If ACP fails after the commit, the next tick runs it again, even without new lines.
  - Services from the discovery scan and from traffic are merged (`logger.merge_services`): lowercase protocol, and a port without an app name is dropped when the same port has one.
- **Capture check:** each monitor pass of a `running` session asks `systemctl is-active netseer-live@<nic>`. If the unit is down, the session shows "Suricata is not running…" instead of "Capturing", audited once as `live_capture_down`; the warning clears after 60 s without a failure. The session stays `running`. A failed monitor pass, connection or audit never ends the monitor thread.
- **Stop with a failed last read:** the session still closes as `stopped`, with an error that asks for Reprocess (audit `live_error`). If the unit itself cannot be stopped, the session stays open.
- New internal devices raise the attribution prompt (a non-blocking banner and modal).
- **Auto-update:** while the selected analysis is a `running` live session, or a started one waiting for its links again, the top bar shows "Update in N s" (from `live_interval_s`, `layout_context` → `live_refresh_s`) and at 0 `app.js` fetches the same URL, swaps the innerHTML of every `[data-live][id]` element whose content changed (tables re-apply their sort and Show-all), then fires `live:updated` so charts refetch their API (traffic, packets/alerts, protocol charts, network map diffed by element id, existing nodes keep their positions) or read swapped JSON (alert classes); row clicks are delegated so swapped rows keep working; Case Detail redraws its timeline from `#case-timeline-data`, keeping the chosen step and scroll; a network error or a 5xx reply is skipped and retried at the next interval; it reloads instead on a redirect or another error status, when the session is no longer capturing, when the page has no `[data-live]` region besides `#live-flash`, or when `#ai-view` on the AI page changes (another case, result or job state); it shows "Update paused" and restarts the count while a modal or dialog is open, a form field has focus, text is selected, an AI explanation is generating or the tab is hidden.
- **One record per session:** every start creates a new `analyses` row named `Live — <mirror NIC> — <start time>`; Stop sets `stopped_at`.
- **Discovery scan** (A13, setting `live_discovery_scan`): `live.confirm` writes `eves/scan-<lan>.env` (`OUT_DIR`) and runs `sudo -n systemctl start netseer-scan@<lan>.service` (`discovery.start_scan`; failure → audit `live_scan_error`, session continues). `config/systemd/netseer-scan@.service` (Type=simple, user `netseer`, `CAP_NET_RAW CAP_NET_ADMIN`) runs `config/systemd/netseer-scan.sh`: writes `scan.start`, `arp-scan --localnet --plain --quiet` → `arp-scan.txt`, `nmap --privileged -n -sS --top-ports 100 -oX scan.xml`, and `scan.done` on exit (also when stopped). Each tick `discovery.import_scan` merges the results into `devices` once (`scan.imported`); the logger drops alerts on flows NetSeer started inside [scan.start, scan.done + 30 s] (`own_scan`, also on Reprocess). `live.stop` stops the scan unit first. Sudoers allows only `start|stop netseer-scan@eno1.service`.
- **Shutdown:** `live.stop_all()` runs on app shutdown and at server start-up (after `ingest.mark_interrupted`; importing `main.py` does neither): every session in `waiting_interfaces`/`waiting_traffic`/`ready`/`running` is stopped like the Stop button. A failure is audited as `live_error` and the rest still stop. `ingest._run` wraps every tool in `setpriv --pdeathsig TERM --` (`ingest.child_cmd`), as does the SLL tcpdump read, so a killed app leaves no Suricata behind. `./netseer.sh stop`: SIGTERM the app, SIGKILL after 30 s, then stop leftover offline Suricata/mergecap/tcpdump and active `netseer-live@`/`netseer-scan@` units (`sudo -n`, existing sudoers rule).
- **Reprocess:** `POST /network/analyses/<id>/reprocess` (admin) rebuilds a stopped or failed live session from its stored eve.json without Suricata, keeps device choices (held in `settings` key `reprocess_devices:<id>` until success), imports the stored discovery scan again and never deletes the eve file. Setting `ignore_own_traffic` (default off) drops alerts on flows started by the LAN NIC and UDP 41641 to or from it, in live ticks and Reprocess only.

## 7. AI (`ai/`, C3)
- **llm_caller.py:**
  - `POST http://localhost:11434/api/chat` with `{"model": <setting>, "stream": false, "format": <ExplainOutput JSON schema>, "options": {"temperature": 0.2, "num_ctx": 4096}, "messages": [system, user]}`, timeout 300 s.
  - Wrapped in an `LLMBackend` interface with `OllamaBackend` and `CloudBackend` (user key, opt-in). `CloudBackend` per provider: OpenAI `json_schema` + temperature; Claude (`https://api.anthropic.com/v1`) `json_schema` with `strict: true`, no temperature (below 1 is rejected); DeepSeek (`https://api.deepseek.com`) `json_object` with the schema added to the system prompt (it rejects `json_schema` with 400). Errors show `HTTP <status>: <body>` with the key masked.
- **schemas.py:** `ExplainOutput` = summary, what_happened, why_it_matters, risk_explanation, uncertainty, recommended_actions[{action, reason, refs}], claims[{text, refs}].
- **prompt_maker.py:**
  - Evidence package with `E#` facts: groups, hosts with device type, each A5 factor, band, score, timeline, TI.
  - `K#` knowledge from rag.py.
  - `unknowns[]`.
  - Intent templates for the case Prompt Maker buttons. The analysis overview on Home is written by code, without the LLM (CONCEPTS A7).
- **rag.py + kb/build_kb.py:** keyed lookup (SID → rule → ATT&CK → mitigations) plus FTS5/BM25 over playbooks (CONCEPTS A6).
  - `rag.retrieve_bundle(..., method)` (`exact` | `bm25` | `both`, app uses `both`) → `{method, kb_version, items, missing_sids}`; items carry `method`, `rank`, raw `bm25` (playbooks), `source`. `rag.retrieve` = `both` items.
- **confidence.py:** `REQUIRED[intent]` knowledge kinds and `score(items, intent, missing_sids)` → `{score 0–3, reasons, gaps}` (CONCEPTS A6). `build_evidence` / `build_analysis_evidence(…, intent, method)` add `retrieval {method, kb_version, score, reasons}` and one `Evidence gap: …` unknown per gap; the prompt sends knowledge as id, kind, key, title, text only.
- **K1 evaluator:** `python -m netseer.eval.rag_bundles --db <snapshot.db> --case <id> --intent <intent> --eve <snapshot.json> --out <private-directory>`. Supply the offline case and the corresponding pinned EVE file from one Suricata run. The evaluator exports candidate evidence and prompts for exact, BM25 and combined retrieval with generation disabled. Retain the files privately because the mandatory case facts contain network identifiers. Omitting `--eve` selects the baseline exporter.
- **G1 evaluator:** add `--guidance` to the K1 command to export guidance request and result JSON for each retrieval method. With `--guidance-reply <file>`, the combined method checks that saved JSON reply against the request. Use `--guidance-observations 0` through `5` to vary the operational item budget. The default is five. Each request binds the reply to its case membership, evidence and policy. The candidate evaluates replies offline and uses deterministic guidance when a reply is absent or rejected. Keep the results with their case evidence exports so observation IDs resolve to source records.
- **System prompt (2026-12-29):** plain language; use only the evidence; copy addresses, ports, numbers, dates and rule names exactly; an alert does not prove infection or a successful attack. Then one line per JSON field, because Ollama applies the schema as a grammar and never shows it to the model:
  - `what_happened`: two sentences. The case's total alerts as a number, then the largest alert group's source IP, destination IP, port and full rule name. The line says to always include the total and the rule name, and has no example sentence: both local models copied its number.
  - `why_it_matters`: in the model's own words. `risk_explanation`: restates the band, never re-scores it. `uncertainty`: the most important unknown.
  - At most 3 actions (checks first) and 3 claims; evidence IDs only in `refs`.
  - The single-group SSDP discovery case (A4) adds one line asking for read-only checks.
- **User message:** plain text, evidence first and task last: `EVIDENCE` (`[E1] …`), `NOT KNOWN`, `BACKGROUND` (`[K1] kind key, title: text`), `Task:`. Each value is collapsed to one line, so a line break in network data cannot forge an evidence line.
- **Reply limits (characters):** summary 240, what_happened 450, why_it_matters and risk_explanation 350, uncertainty 300, action 220, reason and claim 260. Sent to Ollama and to `json_object` clouds (DeepSeek); OpenAI and Claude get the plain schema.
- **verifier.py:** checks 1–5 inline (CONCEPTS A8) → `verification_json = {passed, flags[]}`.
- Cache interpretations by `prompt_maker.cache_key` (evidence package, system prompt, intent template, model, `verifier.VERIFIER_VERSION`; stored in the `evidence_hash` column). `explain.status` treats a cloud backend without a key as no cache hit. Generate in the background; `cli.py pregen <id> --top 5` pre-generates for demos.

## 8. Auth, accounts & security (`src/api/auth.py`, C1)
- **First launch:** middleware checks `SELECT 1 FROM users WHERE role='admin'`. If absent, redirect everything (except static) to `/setup`. `/setup` creates the admin, then returns 404 forever.
- **Accounts:** at most 1 admin + 1 user (the unique index plus a friendly error). Admin-only routes: create/reset/delete the user, API keys, NetSeer configuration, delete analyses.
- **Passwords:** Argon2id; ≥15 characters, not in `config/common-passwords.txt`, not equal to the username; no composition rules.
- **Lockout:** 5 failures within 15 min → locked for 5 min; generic error; every attempt logged.
- **Sessions:** 32-byte random token cookie (HttpOnly, SameSite=Lax, Secure when behind TLS), server-side row, 10-minute session (`expires_at`) with a top-bar countdown and `POST /api/session/extend` (+10 min, cap 60 min); requests do not extend it. **Logout** deletes the row and redirects to `/login`.
- **CSRF** token on every POST form. **RBAC** dependency `require_role("admin")`.
- Theme stored in `users.theme` (`white` default, `black`, a "dark dim" blue-grey palette). CSS variables switch it, chart colours included.

## 9. Pages (Jinja2, left sidebar, analysis selector and Log out in the header)
| Page | Must show | Cycle |
|---|---|---|
| Setup / Login | First launch: "Create administrator". Otherwise username + password, lockout message | C1 |
| Network | Traffic Source and Analyses first, then **Protocols** and **Traffic Volume** when an analysis is selected. **Traffic Source** card (tabs `?tab=offline` / `?tab=live`, Live by default while a live session is open; Offline: New session + Session Name / Add to; Live: Mirror port + LAN port, pop-up on a wrong choice); one-file upload (picker or drag and drop; over `max_upload_mb` → "File too large" pop-up, nothing sent) into a session + job progress; analyses list beside Traffic Source (ID, Name, Mode, Created (UTC)) with a 200–320 px responsive scroll frame and sticky header, row click opens a pop-up (ID, mode, status with live message or progress, created, files with size, Process time = `stopped_at` - `started_at` for finished offline runs, a counter from `started_at` while one runs (ticks every second, corrected by the status poll), else "–", events, alerts; open, rename, files, **Info** capture checks (A16), re-analyse or live Reprocess (another analysis busy → pop-up naming it with Queue / Cancel), admin note (4 rows, not resizable, scrolls), admin **Export eve.json** (`GET /network/analyses/<id>/eve.json`, streamed, audit `eve_exported`), delete as admin with a "Deleting session" / "Deleting file" wait pop-up); live NIC picker, state badge and stall message, Start/Stop; Protocol + App protocol + Destination port horizontal bars (each labelled with name and share %; ports from `proto_stats` `kind = 'port'`, whole network only, top 7 + "Other (N ports)" made in SQL) of the selected analysis (`GET /api/analyses/{id}/protocols?ip=`), then the Traffic Volume chart (shared with Home) | C1 / C4 |
| Devices | Jump links to the map, internal table, Networks and External sources. The compact, expandable network map comes before the tables. Table, one row per MAC (`devices_page` groups IPs sharing a MAC with fewer than `oui.ROUTER_MAC_MIN_IPS` (3) IPv4 addresses; row = highest-risk IP, Data summed, type change posts `also=<id>` for the other IPs; pop-ups stay per IP with a "Same MAC" line) (IP, MAC, vendor, hostname, services, Data volume, type (+ "Randomized MAC" note, `oui.is_randomised`), risk %), type dropdown (re-scores); row pop-up (details, software profile (UA, JA3/JA4, SSH, TLS cert; only fields seen), data volume, type, risk, Protocol + App protocol pies, cases of the device, alert/case links); attribution modal after offline analysis and for new live devices; **External sources** table, row pop-up (fields, alerts link, Reputation: `POST /api/ti/{ip}` → `ti.lookup_one`, cache first, else AbuseIPDB/VirusTotal now, VT gap shared via `_VT_LOCK`); Networks row pop-up (confidence, VLAN, gateway, ≤10 sample hosts, evidence); **Networks** (probable subnets/VLANs) and a compact, expandable **network map** with a movable, zoomable tree (A17; outside sources hidden until Internet is clicked, curved links; alert direction `fwd`/`rev` per link and `sent`/`received` per host from `alert_groups`, because counting `alerts` took 19 s uncached on session 23); long service lists fold behind "+N more", at most `MAX_SERVICES` (50) per device, then "N more not shown" (`order_services`: past 50, identified first, then `ftp-data`, `failed`, unnamed) | C1–C2 |
| Alerts | **Alert overview** above the filters and paginated results. It opens by default and links to the alert table. The shared layout shows a cancellable **Loading page** dialog after 400 ms of pending same-tab GET navigation to any page (links, table rows, sorting, filter forms; not downloads, POST forms, or while an upload runs). **Packets over time** and **Alerts over time** bar charts (gear pop-up: 1–1000 s/min/h, whole minutes; scroll sideways at 8 px per bin with the y-axis fixed, like Traffic Volume), **"Detected Alert Classes"** scrollable horizontal bar chart, **"Top targeted ports"** bar chart (`top_ports`, top 10 by protocol + destination port), **"Rarest signatures"** table (`rarest_signatures`, 10 fewest by SID; 5 in the card, all in a pop-up), filterable table (Alert ID, Time, Source:port, Destination:port, Proto, Class, Severity High…Info; filters: search, IP/prefix/CIDR, SID, port, UTC time range, severity, direction, proto and class ticks, removable chips), row click opens a pop-up with structured details and the raw eve.json + Copy | C1 |
| Cases | Findings table first (hidden when empty; 10 rows, `findings_page`, not affected by the case filters; each row opens to its reason and a table of linked cases (Case ID, band, title), which pauses live refresh). Then the case table: Case ID, band chip, score, title, rule, hosts, span, count. Detail with jump links: group timeline after the case summary (Gantt of group spans, scrollable, steps of 1/5/10/20/40/60 min), then the mapped ATT&CK tactics (order first observed) per multi-tactic flag (flagged cases only; computed when the page opens, not stored), the **factor breakdown table** (factor, value, why, evidence), expandable run evidence with the reason, scope, span and contributing group IDs beside the alert groups, raw alerts, "Explain with AI" | C2 |
| Home | Five count tiles (with total traffic), then two columns: **Cases Need Review** and the charts on the left, **Cases** (band bar, review status) and **Top 10 Devices at Risk** (Medium or higher, highest device risk first) and **What was found** (CONCEPTS A7) on the right. Charts: **Alerts over time** (`/api/analyses/{id}/traffic?alerts=1`, same bins) above Traffic Volume (stacked Total only; gear pop-up bin 1–1000 s/min/h, rounded up to 5 s, max 1000 h; scrolls sideways at 8 px per bin with the y-axis fixed, opening at the newest data (right) and following it while live; live default 1 min (`chartscroll.js`); also on Network). **Generate PDF Report** for the selected analysis | C2 / approved change |
| AI | Case picker with Prompt Maker buttons on top; sectioned case explanation left, First check and Prompt section (view + copy) right (below it on narrow screens), verifier badge, flagged sentences highlighted, ref chips that expand to the evidence; jump link to the **Saved explanations** list when available (every generated explanation stays re-openable) | C3 |
| Information | Admin only: **NetSeer details** (default, first tab; memory and disk with %; highest temperature, expands to every sensor), Account activity (time, user, event, IP, MAC, vendor) and Process log (time, level, event, analysis, detail); **Clear log** per tab | C1 |
| Evaluation | Admin only, read-only: live keyword coverage of every case explanation saved for the selected analysis, then the controlled comparison: keyword coverage with and without retrieval per model, mean per severity band, better / same / worse per case. Reads `evaluation.json` beside the database; no run button, no explanation text; How to read this is collapsed (CONCEPTS A10) | FYP |
| Settings | Four server-side tabs (admin, `?tab=`): General (configuration, traffic unit, Theme), Accounts, AI & TI, Maintenance (rules and knowledge base, MAC vendors, **Detonate** factory reset last); the User sees only Theme. Unsaved changes trigger a Stay / Leave without saving pop-up | C1–C3 |

**First check:** Case Detail and AI link to the current case's raw alerts. Home shows **Cases Need Review** instead, and the analysis PDF uses the first case in the summary case order (CONCEPTS A7). Both are available without an explanation. On the AI page the model prose and verifier flags are open; claims and evidence are in the closed **Evidence and prompt** section. Live refresh pauses while the raw alert drawer is open and resumes after it closes. On the AI page it does not pause: an explanation on screen stays, and the "evidence has changed" note with **Explain again** appears instead.

Use the shared [dashboard layout standards](UI-STANDARDS.md) for card sizing, narrow screens and browser checks.

## 10. Build order & checkpoints (commit after each step)
**C1 — Foundation & offline**
1. Package skeleton, `schema.sql`, `cli.py init-db`, base layout and theme. **Check:** app starts; first visit → `/setup`.
2. Setup, login/logout, lockout, sessions, CSRF, RBAC, account cap. **Check:** after setup `/setup` returns 404; a 3rd account is refused; the user gets 403 on admin routes; logout → login page.
3. Offline ingest (multi-pcap + mergecap) + logger + analyses browser + Alerts page + alert mix. **Check:** two demo pcaps make one analysis whose alerts span both files; rename persists.
4. Devices + attribution modal. **Check:** after upload the modal lists the internal hosts; the type persists.

**C2 — ACP & risk**

5. Contextor (A4 rules). **Check:** synthetic alerts produce the expected case count per rule.
6. Scorer + roll-up. **Check:** the CONCEPTS A5.6 worked example reproduces exactly (L, I, band, R, P(d)).
7. Cases + Home + NetSeer configuration. **Check:** changing a device type or a window re-scores and updates Home.

**C3 — Interpretation**

8. KB build + RAG. **Check:** for a known SID, retrieval returns the rule, its technique and a playbook.
9. Evidence package + LLM + verifier + AI page + Prompt Maker. **Check:** one case explained; a fake IP / wrong band / missing ref / overclaim in a crafted output is flagged.
10. Optional TI + cloud backend (feature-flagged). **Check:** with no keys the app works and L5 is omitted.

**C4 — Real-time**

11. Interface discovery + state machine. **Check:** with the mirror unplugged → `waiting_interfaces`; plugged in but idle → `waiting_traffic`.
12. systemd unit + sudoers + tailer + incremental ACP. **Check:** a `curl testmynids.org/uid/index.html` from a mirrored host appears as an alert within one interval; Stop closes the record; a second session creates a new record.

**Approved change — Home PDF export**

- The signed-in download at `GET /api/analyses/{analysis_id}/report.pdf` uses a single read snapshot. It returns an A4 attachment, including when a valid analysis has no results yet. An unknown analysis returns 404.
- **Check:** choose two analyses in the header and download each report. Compare the names, UTC period, counts, case order and protocol shares to their stored results. Open the PDF and check the single-page layout and empty sections.

**Tests (pytest, `tests/`):** logger (fixture eve), contextor (synthetic), scorer (A5.6 + matrix edges at 3.0/6.0), roll-up (Note excluded, decay), verifier (4 crafted cases), auth (setup lock, account cap, lockout, RBAC, logout), ingest (bad magic rejected, merge order), live (state machine with stubbed sysfs; tailer offset + rotation).

Run: `uvicorn netseer.src.api.main:app --host 0.0.0.0 --port 8000` (behind Nginx + TLS in cutover; Nginx needs `client_max_body_size 2100m` and `proxy_request_buffering off` for uploads).

## 11. Demo data
- **Lab pcap:** `sudo tcpdump -i <nic> -w demo.pcap` for about 2 minutes while running, from another LAN host, `nmap -sV <server>`; on a host, `curl http://testmynids.org/uid/index.html`; optionally a few failed SSH logins.
- **Multi-file test:** split it with `editcap -c 500 demo.pcap part.pcap` and upload the parts together.
- **Evaluation:** RF-1's primary replay is CTU-SME-11 (four devices, 22 February 2023; not run yet). The merged AIT V2.1 `russellmitchell` webserver capture (`RUSSEL merged`, analysis 18) is the completed descriptive baseline. Held-out scoring requires independently linked and labelled episodes and a disjoint split. UNSW-NB15 pcaps and `UNSW-NB15_GT.csv` support preliminary checks. See `report/REVISION-NOTES.md`.

## 12. Screenshots for the report (Chapter 4)
Save to `docs/screenshots/` with exactly these names (the report builder embeds them):
`01-login.png, 02-home.png, 03-network-upload.png, 04-alerts.png, 05-cases.png, 06-case-detail.png, 07-devices.png, 08-ai.png, 09-settings-users.png, 10-lockout.png, 11-tests.png`. Add later: `12-setup.png, 13-network-live.png`.

The Home, Network, Alerts, Cases, case detail, Devices and AI screenshots use synthetic demo data from the A5.6 fixture. Login, account management and first-launch setup use a throwaway environment. Capture the real-time screenshot during an approved hardware session. Use Table 4.13 for measured evaluation results.

Also record: alerts → groups → cases (reduction %), processing time per pcap, LLM latency per explanation, and the live alert delay.
