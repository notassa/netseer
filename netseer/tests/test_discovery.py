"""A13 discovery scan: arp-scan/nmap parsing, the scan window, import into devices, own-scan alert filtering."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from netseer.src.config import set_setting
from netseer.src.database import db
from netseer.src.engine import discovery, ingest, live, logger
from netseer.tests.test_contextor import conn  # noqa: F401 - fixture
from netseer.tests.test_live import sys_net  # noqa: F401 - fixture

NMAP_XML = """\
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <address addr="3C:22:FB:11:22:33" addrtype="mac" vendor="Apple, Inc."/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.0.0.8" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


def test_parse_arp_keeps_good_lines_and_lowercases_mac():
    text = "192.168.1.5\t3C:22:FB:11:22:33\n10.0.0.2\tAA:BB:CC:DD:EE:FF\njunk line\n192.168.1.9\n"
    assert discovery.parse_arp(text) == {"192.168.1.5": "3c:22:fb:11:22:33", "10.0.0.2": "aa:bb:cc:dd:ee:ff"}


def test_parse_nmap_reads_hosts_ports_and_macs():
    assert discovery.parse_nmap(NMAP_XML) == {
        "10.0.0.5": {"mac": "3c:22:fb:11:22:33", "ports": [22]},
        "10.0.0.8": {"mac": None, "ports": []},
    }
    assert discovery.parse_nmap("not xml at all") == {}


def test_scan_window_before_start_while_running_and_done(tmp_path):
    out = tmp_path / "eves" / "1"
    out.mkdir(parents=True)
    assert discovery.scan_window(out) is None
    (out / "scan.start").write_text("1700000000\n")
    assert discovery.scan_window(out) == (1700000000.0, None)
    (out / "scan.done").write_text("1700000010\n")
    assert discovery.scan_window(out) == (1700000000.0, 1700000040.0)   # + SCAN_SLACK_S


def test_import_scan_writes_merges_and_is_idempotent(conn, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(discovery, "own_identity", lambda: (frozenset(), frozenset()))
    out = ingest.eve_dir(tmp_path, 1)
    out.mkdir(parents=True, exist_ok=True)
    oui_csv = str(tmp_path / "oui.csv")
    assert discovery.import_scan(conn, 1, out, oui_csv) == 0          # no scan.done yet: nothing
    assert conn.execute("SELECT COUNT(*) FROM devices WHERE analysis_id = 1").fetchone()[0] == 0
    conn.execute("INSERT INTO devices(analysis_id, ip, mac, services_json) "
                 "VALUES (1, '10.0.0.7', 'aa:bb:cc:dd:ee:ff', '[{\"port\": 22, \"proto\": \"TCP\", \"app\": null}]')")
    (out / "scan.done").write_text("1700000000\n")
    (out / "arp-scan.txt").write_text("10.0.0.5\t3C:22:FB:11:22:33\n10.0.0.7\t00:11:22:33:44:55\n")
    (out / "scan.xml").write_text(NMAP_XML)
    assert discovery.import_scan(conn, 1, out, oui_csv) == 3
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices WHERE analysis_id = 1")}
    assert set(devices) == {"10.0.0.5", "10.0.0.7", "10.0.0.8"}
    assert devices["10.0.0.5"]["mac"] == "3c:22:fb:11:22:33"
    assert json.loads(devices["10.0.0.5"]["services_json"]) == [{"port": 22, "proto": "TCP", "app": None}]
    assert devices["10.0.0.7"]["mac"] == "aa:bb:cc:dd:ee:ff"          # existing MAC kept
    assert json.loads(devices["10.0.0.7"]["services_json"]) == [{"port": 22, "proto": "TCP", "app": None}]
    assert devices["10.0.0.8"]["mac"] is None and json.loads(devices["10.0.0.8"]["services_json"]) == []
    assert discovery.import_scan(conn, 1, out, oui_csv) == 0          # scan.imported exists: idempotent


def test_own_scan_drops_alerts_in_window_keeps_outside(tmp_path):
    path = tmp_path / "scan.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    start = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc).timestamp()
    own = frozenset({"192.168.100.24"})
    inside = datetime.fromtimestamp(start + 5, timezone.utc).isoformat()
    outside = datetime.fromtimestamp(start + 60, timezone.utc).isoformat()

    def alert(ts):
        return json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": "192.168.100.24",
                           "dest_ip": "203.0.113.9", "proto": "TCP", "src_port": 4000, "dest_port": 22,
                           "alert": {"signature_id": 1, "signature": "x", "severity": 2,
                                     "category": "Attempted Information Leak"}})

    log = logger.EveLogger(1, logger.parse_networks(["10.0.0.0/24"]), "unused.csv", {},
                           own_scan=(own, start, start + 30))
    log.feed(conn, alert(inside))      # inside the scan window: dropped
    log.feed(conn, alert(outside))     # after the scan: kept
    log.finish(conn)
    assert log.n_ignored == 1
    rows = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1 and rows[0]["ts"] == logger.to_utc(outside)


def test_confirm_starts_scan_when_enabled(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    calls = []
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: calls.append(("capture", action, nic)))
    monkeypatch.setattr(discovery.subprocess, "run",
                        lambda cmd, **k: (calls.append(cmd) or
                                          type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})()))
    set_setting(conn, "live_discovery_scan", True)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'ready' WHERE id = ?", (sid,))
    live.confirm(conn, tmp_path, sid)
    assert ["sudo", "-n", "systemctl", "start", "netseer-scan@eno1.service"] in calls
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == "running"


def test_confirm_scan_failure_keeps_session_running(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: None)
    monkeypatch.setattr(discovery.subprocess, "run",
                        lambda cmd, **k: type("R", (), {"returncode": 1, "stderr": "scan boom", "stdout": ""})())
    set_setting(conn, "live_discovery_scan", True)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'ready' WHERE id = ?", (sid,))
    live.confirm(conn, tmp_path, sid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == "running"
    row = conn.execute("SELECT detail FROM audit_log WHERE action = 'live_scan_error'").fetchone()
    assert row and "scan boom" in row[0]


def test_confirm_no_scan_when_disabled(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    calls = []
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: calls.append(("capture", action, nic)))
    monkeypatch.setattr(discovery.subprocess, "run",
                        lambda cmd, **k: (calls.append(cmd) or
                                          type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})()))
    set_setting(conn, "live_discovery_scan", False)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'ready' WHERE id = ?", (sid,))
    live.confirm(conn, tmp_path, sid)
    assert not any("netseer-scan" in " ".join(c) for c in calls if isinstance(c, list))
