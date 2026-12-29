"""Real-time mode (CONCEPTS A13, brief §6c): NIC discovery, the stall state machine, the capture unit and the tailer.

A live session is one `analyses` row (mode 'live') that moves through
waiting_interfaces → waiting_traffic → ready → running → stopped. A monitor thread in the app advances every open
session every POLL_S seconds and, while it runs, tails its eve.json every live processing interval: new lines go
through the logger (ACP 1–2), then ACP 3–6 is rebuilt for the session (case ids are kept, A4).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from netseer.src.config import adopt_lan, analysis_lan, app_config, get_setting, setting_defaults
from netseer.src.database import db
from netseer.src.engine import discovery, oui, ti
from netseer.src.engine.acp import run_acp
from netseer.src.engine.evidence import NetEvidence
from netseer.src.engine.ingest import PROGRESS, _clear_results, _progress_lock, _run_lock, classification_file, eve_dir, set_progress
from netseer.src.engine.logger import EveLogger, canonical_ip, load_classtypes, own_identity, parse_networks, process_eve_file
from netseer.src.engine.networks import run_discovery

SYS_NET = Path("/sys/class/net")
POLL_S = 5                            # state polls; waiting_traffic needs rx_packets to rise between two of them
OPEN_STATES = ("waiting_interfaces", "waiting_traffic", "ready", "running")
MESSAGES = {
    "waiting_interfaces": "Waiting for both network links: check the cables of {mirror} (mirror) and {lan} (LAN).",
    "waiting_traffic": "Waiting for traffic on {mirror}: check the switch mirror (SPAN) port.",
    "ready": "Traffic is arriving on {mirror}. Start the capture when you are ready.",
    "running": "Capturing on {mirror}.",
    "stopped": "Stopped.",
}
UNIT_DOWN = "Suricata is not running, so nothing is being captured. Stop this session and open a new one if this stays."
UNIT_OK_S = 60  # the unit restarts itself every few seconds and looks active while loading, so only a minute without a failure clears the warning

# shortcut: a flow logged later than this after it started is counted alone; raise it if long flows matter to the scan check.
SCAN_KEEP_MIN = 10

_rx: dict[int, int] = {}             # session → mirror rx_packets at the last poll
_inode: dict[int, int] = {}          # session → inode of its eve.json at the last read (rotation check)
_last_tick: dict[int, float] = {}
# shortcut: kept in memory only, so an app restart mid-session restarts it; Reprocess rebuilds it from eve.json.
_evidence: dict[int, NetEvidence] = {}   # session → network evidence of all ticks so far
_unit_down: dict[int, float] = {}        # session → monotonic time its capture unit was last seen down
_names: dict[int, dict[str, Any]] = {}  # session → the logger's name tables, so names outlive their tick
_scans: dict[int, dict[tuple, list]] = {}  # session → the logger's port-scan counts of the last SCAN_KEEP_MIN minutes
_acp_due: set[int] = set()               # sessions whose ACP 3–6 still needs running after the tick committed
_lock = threading.Lock()              # one advance/tick pass at a time (monitor thread and Stop button)


class LiveError(ValueError):
    """A user-facing live-mode problem (bad NIC choice, capture unit failure)."""


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:                   # e.g. `carrier` of an interface that is administratively down
        return None


def interfaces(sys_net: Path = SYS_NET) -> list[dict]:
    """Physical NICs (no lo, no virtual ones) with operstate, carrier, MAC, rx packets and whether they have an IPv4."""
    try:
        addrs = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True).stdout or "[]")
    except (OSError, ValueError):
        addrs = []
    with_ip = {a["ifname"] for a in addrs if a.get("addr_info")}
    out = []
    for nic in sorted(sys_net.iterdir()):
        if nic.name == "lo" or not (nic / "device").exists():
            continue
        carrier = _read(nic / "carrier")
        rx = _read(nic / "statistics" / "rx_packets")
        out.append({"name": nic.name, "operstate": _read(nic / "operstate"), "carrier": carrier == "1",
                    "mac": _read(nic / "address"), "rx_packets": int(rx) if rx and rx.isdigit() else 0,
                    "has_ipv4": nic.name in with_ip})
    return out


def nic_subnet(name: str) -> str | None:
    """The IPv4 subnet of one NIC (its first usable non-/32, non-link-local address), else None."""
    try:
        addrs = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True).stdout or "[]")
    except (OSError, ValueError):
        return None
    for entry in addrs:
        if entry.get("ifname") != name:
            continue
        for info in entry.get("addr_info", []):
            local, prefixlen = info.get("local"), info.get("prefixlen")
            if not local or prefixlen is None or prefixlen == 32:
                continue
            if ipaddress.ip_address(local).is_link_local:
                continue
            return str(ipaddress.ip_network(f"{local}/{prefixlen}", strict=False))
    return None


def own_ips(conn, lan_if: str | None) -> frozenset[str]:
    """This machine's addresses on the session's LAN NIC when the development filter is on, else empty.

    shortcut: uses the NIC's addresses now, so a reprocess after a DHCP change misses the old IP; store them per session if that matters.
    """
    if not get_setting(conn, "ignore_own_traffic") or not lan_if:
        return frozenset()
    try:
        addrs = json.loads(subprocess.run(["ip", "-j", "addr", "show", "dev", lan_if],
                                          capture_output=True, text=True).stdout or "[]")
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for entry in addrs:
        for info in entry.get("addr_info", []):
            if not info.get("local") or info.get("scope") == "link":
                continue
            ip = canonical_ip(info["local"])
            if ip is not None:
                out.add(ip)
    return frozenset(out)


def create_session(conn, mirror: str, lan: str, sys_net: Path = SYS_NET) -> int:
    """Open a new live session (one analysis record per session) in waiting_interfaces, adopting the LAN NIC's subnet."""
    names = {n["name"]: n for n in interfaces(sys_net)}
    if mirror not in names or lan not in names:
        raise LiveError("Choose two network interfaces of this machine.")
    if mirror == lan:
        raise LiveError("The Mirror port and LAN port must be different network cards.")
    if not names[lan]["has_ipv4"]:
        raise LiveError(f"{lan} has no IPv4 address, so it cannot be the LAN port.")
    if conn.execute("SELECT 1 FROM analyses WHERE mode = 'live' AND status IN (?, ?, ?, ?)", OPEN_STATES).fetchone():
        raise LiveError("A live session is already open; stop it first.")
    name = f"Live — {mirror} — {datetime.now(timezone.utc):%Y-%m-%d %H:%M}"
    sid = conn.execute("INSERT INTO analyses(name, mode, status, created_at, mirror_if, lan_if) "
                       "VALUES (?, 'live', 'waiting_interfaces', ?, ?, ?)",
                       (name, db.utcnow(), mirror, lan)).lastrowid
    if get_setting(conn, "lan_cidrs") == setting_defaults()["lan_cidrs"] and (subnet := nic_subnet(lan)):
        adopt_lan(conn, sid, [subnet])
    return sid


def next_state(status: str, mirror: dict | None, lan: dict | None, rx_before: int | None) -> str:
    """The state machine (pure): where a session goes from `status` given the two NICs now."""
    links_up = bool(mirror and lan and mirror["carrier"] and lan["carrier"])
    if not links_up:
        return "waiting_interfaces" if status != "stopped" else status
    if status == "waiting_interfaces":
        return "waiting_traffic"
    if status == "waiting_traffic" and rx_before is not None and mirror["rx_packets"] > rx_before:
        return "ready"
    return status


def message(row) -> str:
    """Plain-language stall message for a session."""
    if row["status"] == "running" and row["error"] == UNIT_DOWN:
        return UNIT_DOWN
    return MESSAGES.get(row["status"], "").format(mirror=row["mirror_if"], lan=row["lan_if"])


def _systemctl(action: str, nic: str) -> None:
    unit = f"netseer-live@{nic}.service"
    r = subprocess.run(["sudo", "-n", "systemctl", action, unit], capture_output=True, text=True)
    if r.returncode != 0:
        raise LiveError(f"Could not {action} {unit}: {(r.stderr or r.stdout).strip()[:300]}")


def _unit_active(nic: str) -> bool:
    """True when the capture unit for `nic` is active; unknown is not a failure."""
    try:
        r = subprocess.run(["systemctl", "is-active", f"netseer-live@{nic}.service"],
                           capture_output=True, text=True)
    except OSError:
        return True
    return r.stdout.strip() == "active"


def _env_file(data_dir: Path, nic: str) -> Path:
    return Path(data_dir) / "eves" / f"live-{nic}.env"


def _own_scan(data_dir: Path, analysis_id: int):
    """NetSeer's own IPs and the discovery scan window for a session, or None before the scan starts."""
    w = discovery.scan_window(eve_dir(data_dir, analysis_id))
    return None if w is None else (own_identity()[0], *w)


def confirm(conn, data_dir: Path, analysis_id: int) -> None:
    """ready → running: write the unit's settings and start Suricata on the mirror NIC."""
    row = conn.execute("SELECT * FROM analyses WHERE id = ? AND mode = 'live'", (analysis_id,)).fetchone()
    if row is None or row["status"] != "ready":
        raise LiveError("The session is not ready yet.")
    out = eve_dir(data_dir, analysis_id).resolve()       # the unit does not run in our working directory
    out.mkdir(parents=True, exist_ok=True)
    external = "any" if get_setting(conn, "inside_rules") else "!$HOME_NET"
    _env_file(data_dir, row["mirror_if"]).write_text(
        f"OUT_DIR={out}\nHOME_NET=[{','.join(analysis_lan(conn, analysis_id))}]\nEXTERNAL_NET={external}\n")
    _systemctl("start", row["mirror_if"])
    conn.execute("UPDATE analyses SET status = 'running', started_at = ?, error = NULL WHERE id = ?",
                 (db.utcnow(), analysis_id))
    db.audit(conn, None, "live_started", f"analysis {analysis_id} on {row['mirror_if']}")
    if get_setting(conn, "live_discovery_scan") and row["lan_if"]:
        try:
            discovery.start_scan(data_dir, analysis_id, row["lan_if"])
            db.audit(conn, None, "live_scan_started", f"analysis {analysis_id} on {row['lan_if']}")
        except (RuntimeError, OSError) as exc:  # a scan failure must not fail the session
            db.audit(conn, None, "live_scan_error", str(exc)[:300])


def stop(conn, data_dir: Path, analysis_id: int) -> None:
    """Stop a session: stop the capture unit (if it runs), read what is left, close the record."""
    with _lock:
        row = conn.execute("SELECT * FROM analyses WHERE id = ? AND mode = 'live'", (analysis_id,)).fetchone()
        if row is None or row["status"] not in OPEN_STATES:
            raise LiveError("This live session is not open.")
        error = None
        if row["started_at"]:
            if row["lan_if"]:
                discovery.stop_scan(row["lan_if"])
            _systemctl("stop", row["mirror_if"])
            try:
                tick(conn, data_dir, analysis_id)
            except Exception as exc:  # noqa: BLE001 - the session still closes; Reprocess rebuilds it from the stored eve.json
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                db.audit(conn, None, "live_error", f"analysis {analysis_id}: last read failed: {exc}"[:500])
                error = "The last events could not be read. Press Reprocess to rebuild this session from its stored data."
        conn.execute("UPDATE analyses SET status = 'stopped', stopped_at = ?, error = ? WHERE id = ?",
                     (db.utcnow(), error, analysis_id))
        db.audit(conn, None, "live_stopped", f"analysis {analysis_id}")
        for state in (_rx, _inode, _last_tick, _evidence, _unit_down, _names, _scans):
            state.pop(analysis_id, None)
        _acp_due.discard(analysis_id)


def stop_all(conn, data_dir: Path) -> int:
    """Stop every open live session (app shutdown and start-up); return how many stopped.

    A session that fails to stop is audited as `live_error` and the rest still stop.
    """
    stopped = 0
    for row in conn.execute(f"SELECT id FROM analyses WHERE mode = 'live' AND status IN ({','.join('?' * len(OPEN_STATES))})",
                            OPEN_STATES).fetchall():
        try:
            stop(conn, data_dir, row["id"])
            stopped += 1
        except Exception as exc:  # noqa: BLE001 - keep closing the rest
            db.audit(conn, None, "live_error", f"analysis {row['id']}: {exc}"[:500])
    return stopped


def _new_lines(eve: Path, offset: int, analysis_id: int) -> tuple[list[str], int]:
    """Complete lines after `offset`; a new inode or a shorter file (rotation) starts again at 0."""
    try:
        st = eve.stat()
    except FileNotFoundError:
        return [], offset
    if _inode.get(analysis_id) not in (None, st.st_ino) or st.st_size < offset:
        offset = 0
    _inode[analysis_id] = st.st_ino
    with open(eve, "rb") as fh:
        fh.seek(offset)
        data = fh.read()
    end = data.rfind(b"\n") + 1                # a half-written last line waits for the next tick
    # split the bytes: str.splitlines would also cut on U+2028/U+0085 inside a JSON string and lose that event
    return [line.decode("utf-8", errors="replace") for line in data[:end].splitlines()], offset + end


def _recent_scans(scans: dict[tuple, list]) -> dict[tuple, list]:
    """The port-scan counts within SCAN_KEEP_MIN minutes of the newest one, so a long session stays small."""
    if not scans:
        return {}
    newest = max(minute for *_, minute in scans)
    oldest = (datetime.fromisoformat(newest) - timedelta(minutes=SCAN_KEEP_MIN)).strftime("%Y-%m-%dT%H:%M")
    return {key: probe for key, probe in scans.items() if key[3] >= oldest}


def tick(conn, data_dir: Path, analysis_id: int) -> int:
    """Tail the session's eve.json: logger over the new lines, then network discovery and ACP 3–6; returns the number of new lines."""
    row = conn.execute("SELECT eve_offset, lan_if FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    discovery.import_scan(conn, analysis_id, eve_dir(data_dir, analysis_id), str(app_config("oui_csv")))
    lines, offset = _new_lines(eve_dir(data_dir, analysis_id) / "eve.json", row["eve_offset"], analysis_id)
    _last_tick[analysis_id] = time.monotonic()
    if not lines:
        if offset != row["eve_offset"]:
            conn.execute("UPDATE analyses SET eve_offset = ? WHERE id = ?", (offset, analysis_id))
        if analysis_id in _acp_due:
            run_acp(conn, analysis_id)
            _acp_due.discard(analysis_id)
        return 0
    names = _names.setdefault(analysis_id, {"_mac_hostname": {}, "_mac_ip": {}, "_dns_names": {}, "_mdns_names": {},
                                            "_web_named": set()})
    log = EveLogger(analysis_id, parse_networks(analysis_lan(conn, analysis_id)), str(app_config("oui_csv")),
                    load_classtypes(classification_file()), own_ips=own_ips(conn, row["lan_if"]),
                    own_host=own_identity(), own_scan=_own_scan(data_dir, analysis_id), own_tx=False,
                    # a copy: a failed tick must not keep its counts or mark an unsaved alert as raised
                    _scan={key: [first, set(ports), raised] for key, (first, ports, raised) in _scans.get(analysis_id, {}).items()},
                    **names)
    conn.execute("BEGIN IMMEDIATE")       # finish() reads before it writes, see EveLogger.finish
    try:
        for line in lines:
            log.feed(conn, line)
        log.finish(conn)
        conn.execute("UPDATE analyses SET eve_offset = ? WHERE id = ?", (offset, analysis_id))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    _scans[analysis_id] = _recent_scans(log._scan)
    if log.n_alerts:
        _acp_due.add(analysis_id)
    oui.online_vendors(conn, analysis_id)
    evidence = _evidence.setdefault(analysis_id, NetEvidence())
    evidence.merge(log.evidence)
    run_discovery(conn, analysis_id, evidence)
    if analysis_id in _acp_due:
        run_acp(conn, analysis_id)
        _acp_due.discard(analysis_id)
    return len(lines)


def advance(conn, data_dir: Path, sys_net: Path = SYS_NET) -> None:
    """One monitor pass: move every open session through the state machine and tail the running ones."""
    with _lock:
        nics = {n["name"]: n for n in interfaces(sys_net)}
        interval = float(get_setting(conn, "live_interval_s"))
        for row in conn.execute("SELECT * FROM analyses WHERE mode = 'live' AND status IN (?, ?, ?, ?)",
                                OPEN_STATES).fetchall():
            mirror, lan = nics.get(row["mirror_if"]), nics.get(row["lan_if"])
            status = row["status"]
            new = next_state(status, mirror, lan, _rx.get(row["id"]))
            stored_error = row["error"]
            if status == "running" and new == "waiting_interfaces":
                conn.execute("UPDATE analyses SET status = ?, error = ? WHERE id = ?",
                             (new, "A link dropped while capturing; data so far is kept.", row["id"]))
                db.audit(conn, None, "live_link_down", f"analysis {row['id']}")
            elif row["started_at"] and new == "waiting_traffic":
                # the capture was started before: links are back, so carry on capturing
                conn.execute("UPDATE analyses SET status = 'running', error = NULL WHERE id = ?", (row["id"],))
                new = "running"
                stored_error = None
            elif new != status:
                conn.execute("UPDATE analyses SET status = ? WHERE id = ?", (new, row["id"]))
            if mirror:
                _rx[row["id"]] = mirror["rx_packets"]
            if new == "running":
                if not _unit_active(row["mirror_if"]):
                    _unit_down[row["id"]] = time.monotonic()
                    if stored_error != UNIT_DOWN:
                        conn.execute("UPDATE analyses SET error = ? WHERE id = ?", (UNIT_DOWN, row["id"]))
                        db.audit(conn, None, "live_capture_down", f"analysis {row['id']}")
                elif stored_error == UNIT_DOWN and time.monotonic() - _unit_down.get(row["id"], 0) >= UNIT_OK_S:
                    conn.execute("UPDATE analyses SET error = NULL WHERE id = ?", (row["id"],))
                    _unit_down.pop(row["id"], None)
            if new == "running" and time.monotonic() - _last_tick.get(row["id"], 0) >= interval:
                tick(conn, data_dir, row["id"])


def start_monitor(db_path: Path, data_dir: Path) -> threading.Thread:
    """Run `advance` every POLL_S seconds in a daemon thread for the app's lifetime."""
    def loop() -> None:
        while True:
            conn = None
            try:
                conn = db.connect(db_path)
            except Exception:  # noqa: BLE001 - a failed connect must not end the thread
                logging.getLogger(__name__).exception("live monitor could not connect")
            else:
                try:
                    advance(conn, data_dir)
                except Exception as exc:  # noqa: BLE001 - keep monitoring; the failure is logged
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                        db.audit(conn, None, "live_error", str(exc)[:500])
                    except Exception:  # noqa: BLE001 - a failed audit must not end the thread
                        logging.getLogger(__name__).exception("live monitor could not record a failure")
                finally:
                    try:
                        conn.close()
                    except Exception:  # noqa: BLE001 - a failed close must not end the thread
                        logging.getLogger(__name__).exception("live monitor could not close its connection")
            time.sleep(POLL_S)
    thread = threading.Thread(target=loop, name="netseer-live", daemon=True)
    thread.start()
    return thread


def can_control(nic: str) -> bool:
    """True when sudo lets this user start the capture unit for `nic` without a password."""
    r = subprocess.run(["sudo", "-n", "-l", "/usr/bin/systemctl", "start", f"netseer-live@{nic}.service"],
                       capture_output=True, text=True)
    return r.returncode == 0


def begin_reprocess(conn, data_dir: Path, analysis_id: int) -> None:
    """Claim a stopped or failed live session for rebuilding from its stored eve.json (no Suricata run)."""
    eve = eve_dir(data_dir, analysis_id) / "eve.json"
    if not eve.is_file() or eve.stat().st_size == 0:
        raise LiveError("This session has no stored eve.json.")
    cur = conn.execute("UPDATE analyses SET status = 'processing', error = NULL WHERE id = ? AND mode = 'live' "
                       "AND status IN ('stopped', 'failed')", (analysis_id,))
    if cur.rowcount != 1:
        raise LiveError("Only a stopped live session can be reprocessed.")
    set_progress(analysis_id, "queued")


def run_reprocess(db_path: Path, data_dir: Path, analysis_id: int) -> None:
    """Background job: rebuild a stopped live session from its stored eve.json, keeping its device types."""
    conn = db.connect(db_path)
    try:
        with _run_lock:
            # Kept in settings until success, so a failed or interrupted run cannot lose the owner's device types.
            key = f"reprocess_devices:{analysis_id}"
            saved = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            if saved:
                kept = json.loads(saved[0])
            else:
                kept = [dict(r) for r in conn.execute("SELECT ip, type, criticality, attributed FROM devices "
                                                      "WHERE analysis_id = ?", (analysis_id,))]
                conn.execute("INSERT INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(kept)))
            _clear_results(conn, analysis_id)
            eve = eve_dir(data_dir, analysis_id) / "eve.json"
            eve_size = eve.stat().st_size
            lan_if = conn.execute("SELECT lan_if FROM analyses WHERE id = ?", (analysis_id,)).fetchone()["lan_if"]
            log = process_eve_file(conn, analysis_id, eve, analysis_lan(conn, analysis_id),
                                   str(app_config("oui_csv")), classification_file(),
                                   on_progress=lambda f: set_progress(analysis_id, "processing", 100 * f),
                                   own_ips=own_ips(conn, lan_if), own_host=own_identity(),
                                   own_scan=_own_scan(data_dir, analysis_id))
            # re-import the discovery scan: its scan-only devices are not in eve.json and were cleared above
            (eve_dir(data_dir, analysis_id) / "scan.imported").unlink(missing_ok=True)
            discovery.import_scan(conn, analysis_id, eve_dir(data_dir, analysis_id), str(app_config("oui_csv")))
            conn.executemany("UPDATE devices SET type = ?, criticality = ?, attributed = ? "
                             "WHERE analysis_id = ? AND ip = ?",
                             [(r["type"], r["criticality"], r["attributed"], analysis_id, r["ip"]) for r in kept])
            run_discovery(conn, analysis_id, log.evidence)
            set_progress(analysis_id, "correlating")
            acp = run_acp(conn, analysis_id)
            conn.execute("UPDATE analyses SET status = 'stopped', error = NULL, eve_offset = ? WHERE id = ?",
                         (eve_size, analysis_id))
            conn.execute("DELETE FROM settings WHERE key = ?", (key,))
            db.audit(conn, None, "analysis_reprocessed",
                     f"analysis {analysis_id}: {log.n_events} events, {log.n_alerts} alerts, "
                     f"{log.n_ignored} own alerts ignored, "
                     f"{acp['groups']} alert groups, {acp['cases']} cases")
        oui.online_vendors(conn, analysis_id)
        enrich_session(conn, analysis_id)
    except Exception as exc:  # noqa: BLE001 - any failure is recorded on the analysis and shown in the UI
        if conn.in_transaction:     # else the failure record joins the open transaction and close() discards it
            conn.execute("ROLLBACK")
        conn.execute("UPDATE analyses SET status = 'failed', error = ? WHERE id = ?", (str(exc)[:500], analysis_id))
        db.audit(conn, None, "analysis_failed", f"analysis {analysis_id}: {exc}")
    finally:
        with _progress_lock:
            PROGRESS.pop(analysis_id, None)
        conn.close()


def enrich_session(conn, analysis_id: int) -> None:
    """Enrich a session's external IPs with TI (it never changes scores)."""
    try:
        ti.enrich(conn, analysis_id)               # no lock held: lookups can take minutes
    except Exception as exc:  # noqa: BLE001 - TI is optional; never fail a session
        db.audit(conn, None, "ti_failed", f"analysis {analysis_id}: {exc}"[:500])


def enrich_stopped(db_path: Path, analysis_id: int) -> None:
    """Background job: enrich a just-stopped session's external IPs with TI."""
    conn = db.connect(db_path)
    try:
        enrich_session(conn, analysis_id)
    finally:
        conn.close()
