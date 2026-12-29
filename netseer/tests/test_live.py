"""Step 11–12: live NIC discovery, the stall state machine (stubbed sysfs) and the eve.json tailer."""

from __future__ import annotations

import json
import os

import pytest

from netseer.src.database import db
from netseer.src.config import analysis_lan, set_setting, setting_defaults
from netseer.src.engine import ingest, live
from netseer.src.engine.evidence import NetEvidence
from netseer.tests.test_auth import admin_client, csrf  # noqa: F401 - fixture
from netseer.tests.test_contextor import conn  # noqa: F401 - fixture
from netseer.tests.test_logger import commit_during_first_vendor_lookup


def nic(sys_net, name, carrier="1", rx=0, physical=True):
    d = sys_net / name
    (d / "statistics").mkdir(parents=True, exist_ok=True)
    if physical:
        (d / "device").mkdir(exist_ok=True)
    (d / "operstate").write_text("up\n" if carrier == "1" else "down\n")
    (d / "carrier").write_text(f"{carrier}\n")
    (d / "address").write_text("ec:1a:c3:00:52:7e\n")
    (d / "statistics" / "rx_packets").write_text(f"{rx}\n")


@pytest.fixture()
def sys_net(tmp_path, monkeypatch):
    root = tmp_path / "net"
    nic(root, "lo", physical=False)
    nic(root, "tailscale0", physical=False)
    nic(root, "eno1", rx=100)
    nic(root, "mirror0", carrier="0")
    real = live.interfaces

    def only_eno1_has_ip(path=live.SYS_NET):   # never depend on the host's real addresses
        return [{**n, "has_ipv4": n["name"] == "eno1"} for n in real(path)]
    monkeypatch.setattr(live, "interfaces", only_eno1_has_ip)
    return root


@pytest.fixture(autouse=True)
def _unit_active_ok(monkeypatch):
    """No test should call the real systemctl `is-active` for the capture unit."""
    monkeypatch.setattr(live, "_unit_active", lambda nic: True)


def test_interfaces_skip_lo_and_virtual(sys_net):
    names = {n["name"]: n for n in live.interfaces(sys_net)}
    assert set(names) == {"eno1", "mirror0"}
    assert names["eno1"]["carrier"] and not names["mirror0"]["carrier"]


def test_session_record_and_nic_choice(conn, sys_net):  # noqa: F811
    with pytest.raises(live.LiveError, match="different"):
        live.create_session(conn, "eno1", "eno1", sys_net)
    with pytest.raises(live.LiveError, match="mirror0 has no IPv4 address"):
        live.create_session(conn, "eno1", "mirror0", sys_net)
    with pytest.raises(live.LiveError):
        live.create_session(conn, "nope", "eno1", sys_net)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    row = conn.execute("SELECT * FROM analyses WHERE id = ?", (sid,)).fetchone()
    assert (row["mode"], row["status"], row["mirror_if"]) == ("live", "waiting_interfaces", "mirror0")
    assert row["name"].startswith("Live — mirror0 — ")
    with pytest.raises(live.LiveError, match="already open"):
        live.create_session(conn, "mirror0", "eno1", sys_net)


def test_create_session_adopts_lan_subnet_by_default(conn, sys_net, monkeypatch):  # noqa: F811
    conn.execute("DELETE FROM settings WHERE key = 'lan_cidrs'")
    monkeypatch.setattr(live, "nic_subnet", lambda name: "192.168.100.0/24")
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    assert analysis_lan(conn, sid) == ["192.168.100.0/24"]


def test_custom_lan_list_wins_over_detected_subnet(conn, sys_net, monkeypatch):  # noqa: F811
    conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES('lan_cidrs', '[\"10.0.0.0/24\"]')")
    monkeypatch.setattr(live, "nic_subnet", lambda name: "192.168.100.0/24")
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    assert analysis_lan(conn, sid) == ["10.0.0.0/24"]


def test_no_detected_subnet_keeps_default_list(conn, sys_net, monkeypatch):  # noqa: F811
    conn.execute("DELETE FROM settings WHERE key = 'lan_cidrs'")
    monkeypatch.setattr(live, "nic_subnet", lambda name: None)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    assert analysis_lan(conn, sid) == setting_defaults()["lan_cidrs"]


def test_nic_subnet_parses_ip_json(monkeypatch):
    stdout = json.dumps([
        {"ifname": "eno1", "addr_info": [{"local": "192.168.100.24", "prefixlen": 24}]},
        {"ifname": "p2p0", "addr_info": [{"local": "10.0.0.1", "prefixlen": 32}]},
        {"ifname": "veth0", "addr_info": [{"local": "169.254.10.10", "prefixlen": 16}]},
    ])
    monkeypatch.setattr(live.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": stdout})())
    assert live.nic_subnet("eno1") == "192.168.100.0/24"
    assert live.nic_subnet("p2p0") is None
    assert live.nic_subnet("veth0") is None


def test_stall_states_follow_the_links_and_traffic(conn, sys_net, tmp_path):  # noqa: F811
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    status = lambda: conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0]  # noqa: E731
    live.advance(conn, tmp_path, sys_net)
    assert status() == "waiting_interfaces"                    # mirror unplugged
    nic(sys_net, "mirror0", carrier="1", rx=50)
    live.advance(conn, tmp_path, sys_net)
    assert status() == "waiting_traffic"                       # plugged in
    live.advance(conn, tmp_path, sys_net)
    assert status() == "waiting_traffic"                       # idle: rx_packets did not rise
    nic(sys_net, "mirror0", carrier="1", rx=80)
    live.advance(conn, tmp_path, sys_net)
    assert status() == "ready"
    conn.execute("UPDATE analyses SET status = 'running', started_at = 'x' WHERE id = ?", (sid,))
    nic(sys_net, "mirror0", carrier="0", rx=80)
    live.advance(conn, tmp_path, sys_net)
    assert status() == "waiting_interfaces"                    # link dropped while running: banner, data kept
    assert "link dropped" in conn.execute("SELECT error FROM analyses WHERE id = ?", (sid,)).fetchone()[0]
    nic(sys_net, "mirror0", carrier="1", rx=90)
    live.advance(conn, tmp_path, sys_net)
    assert status() == "running"                               # links back: capture carries on


def eve_line(n: int, sid: int = 2000) -> str:
    return json.dumps({"timestamp": f"2026-10-22T10:00:{n:02d}.0+0000", "event_type": "alert", "src_ip": "203.0.113.9",
                       "dest_ip": "10.0.0.5", "proto": "TCP", "src_port": 4000, "dest_port": 22,
                       "alert": {"signature_id": sid, "signature": "ET SCAN test", "severity": 2,
                                 "category": "Attempted Information Leak"}}) + "\n"


def test_tailer_reads_new_lines_keeps_offset_and_follows_rotation(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (5, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 5) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text(eve_line(1) + eve_line(2) + '{"half": ')      # the half-written line waits
    assert live.tick(conn, tmp_path, 5) == 2
    offset = conn.execute("SELECT eve_offset FROM analyses WHERE id = 5").fetchone()[0]
    assert offset == len(eve_line(1) + eve_line(2))
    first = conn.execute("SELECT id FROM cases WHERE analysis_id = 5").fetchone()[0]
    with open(eve, "a") as fh:
        fh.write('"line"}\n' + eve_line(3))
    assert live.tick(conn, tmp_path, 5) == 2                   # completed half line + one new
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 5").fetchone()[0] == 3
    assert conn.execute("SELECT id FROM cases WHERE analysis_id = 5").fetchone()[0] == first   # id kept
    rotated = eve.with_name("eve.new")
    rotated.write_text(eve_line(4))
    os.replace(rotated, eve)                                   # new inode, shorter file: start at 0
    assert live.tick(conn, tmp_path, 5) == 1
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 5").fetchone()[0] == 4


def test_explanations_survive_an_acp_rebuild(conn):  # noqa: F811
    from netseer.src.engine.acp import run_acp
    from netseer.tests.test_contextor import add_alert
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    run_acp(conn, 1)
    inc = conn.execute("SELECT id FROM cases").fetchone()[0]
    conn.execute("INSERT INTO interpretations(case_id, intent, model, evidence_hash, created_at) "
                 "VALUES (?, 'explain_simple', 'm', 'h', 'x')", (inc,))
    add_alert(conn, 1, "203.0.113.9", "10.0.0.5", sid=1)
    run_acp(conn, 1)
    assert conn.execute("SELECT id FROM cases").fetchone()[0] == inc
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == 1


def test_stop_closes_the_record(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    calls = []
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: calls.append((action, nic)))
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'ready' WHERE id = ?", (sid,))
    live.confirm(conn, tmp_path, sid)
    env = (tmp_path / "eves" / "live-mirror0.env").read_text()
    assert f"OUT_DIR={ingest.eve_dir(tmp_path, sid)}" in env and "EXTERNAL_NET=any" in env
    live.stop(conn, tmp_path, sid)
    row = conn.execute("SELECT status, stopped_at FROM analyses WHERE id = ?", (sid,)).fetchone()
    assert row["status"] == "stopped" and row["stopped_at"] and calls == [("start", "mirror0"), ("stop", "mirror0")]
    second = live.create_session(conn, "mirror0", "eno1", sys_net)       # a second session is a new record
    assert second != sid


def test_stop_all_closes_open_sessions(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    calls = []
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: calls.append((action, nic)))
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'running', started_at = 'x' WHERE id = ?", (sid,))
    sid2 = conn.execute("INSERT INTO analyses(name, mode, status, created_at, mirror_if, lan_if) "
                        "VALUES ('Live2', 'live', 'waiting_traffic', 'x', 'mirror0', 'eno1')").lastrowid
    assert live.stop_all(conn, tmp_path) == 2
    rows = conn.execute("SELECT status, stopped_at FROM analyses WHERE id IN (?, ?) ORDER BY id",
                        (sid, sid2)).fetchall()
    assert all(r["status"] == "stopped" and r["stopped_at"] for r in rows)
    assert calls == [("stop", "mirror0")]


def test_create_app_leaves_open_session_until_startup(tmp_path, monkeypatch):
    db_path = tmp_path / "live.db"
    data_dir = tmp_path / "data"
    db.init_db(db_path)
    conn = db.connect(db_path)
    sid = conn.execute("INSERT INTO analyses(name, mode, status, created_at, mirror_if, lan_if) "
                       "VALUES ('Live', 'live', 'ready', 'x', 'mirror0', 'eno1')").lastrowid
    conn.close()

    monkeypatch.setattr(live, "start_monitor", lambda db_path, data_dir: None)
    from netseer.src.api.main import create_app
    app = create_app(db_path=db_path, data_dir=data_dir)
    conn = db.connect(db_path)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == "ready"
    conn.close()

    from fastapi.testclient import TestClient
    with TestClient(app) as client:
        conn = db.connect(db_path)
        assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == "stopped"
        conn.close()


def test_stop_all_records_error_and_keeps_going(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'running', started_at = 'x' WHERE id = ?", (sid,))
    sid2 = conn.execute("INSERT INTO analyses(name, mode, status, created_at, mirror_if, lan_if) "
                        "VALUES ('Live2', 'live', 'waiting_traffic', 'x', 'mirror0', 'eno1')").lastrowid
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: (_ for _ in ()).throw(live.LiveError("boom")))
    assert live.stop_all(conn, tmp_path) == 1
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid2,)).fetchone()[0] == "stopped"
    row = conn.execute("SELECT detail FROM audit_log WHERE action = 'live_error'").fetchone()
    assert row and f"analysis {sid}" in row[0] and "boom" in row[0]


def test_network_page_opens_and_stops_a_live_session(admin_client, monkeypatch):  # noqa: F811
    fake = [{"name": "eno1", "operstate": "up", "carrier": True, "mac": "x", "rx_packets": 1, "has_ipv4": True},
            {"name": "mirror0", "operstate": "down", "carrier": False, "mac": "y", "rx_packets": 0, "has_ipv4": False}]
    monkeypatch.setattr(live, "interfaces", lambda sys_net=None: fake)
    page = admin_client.get("/network?tab=live").text
    assert "Open live session" in page and "mirror0 · no link" in page
    r = admin_client.post("/network/live", data={"csrf_token": csrf(admin_client, "/network"), "mirror": "mirror0",
                                                 "lan": "eno1"})
    assert r.status_code == 303
    page = admin_client.get("/network").text
    assert "Waiting for both network links" in page and "Open live session" not in page
    conn = db.connect(admin_client.app.state.db_path)
    sid = conn.execute("SELECT id FROM analyses WHERE mode = 'live'").fetchone()[0]
    assert admin_client.get(f"/api/analyses/{sid}/status").json()["message"].startswith("Waiting for both")
    conn.execute("UPDATE analyses SET status = 'running', error = ? WHERE id = ?", (live.UNIT_DOWN, sid))
    page = admin_client.get("/network").text
    assert live.UNIT_DOWN in page and "Capturing on" not in page       # a dead capture must not look like a quiet one
    admin_client.post(f"/network/live/{sid}/stop", data={"csrf_token": csrf(admin_client, "/network")})
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == "stopped"


def _flow_line() -> str:
    """One flow whose internal source makes 10.0.0.5 an active device (so the reprocess keeps its type)."""
    return json.dumps({"timestamp": "2026-10-22T10:00:59.0+0000", "event_type": "flow", "src_ip": "10.0.0.5",
                       "dest_ip": "203.0.113.9", "proto": "TCP", "dest_port": 443,
                       "flow": {"start": "2026-10-22T10:00:59.0+0000", "end": "2026-10-22T10:00:59.5+0000",
                                "pkts_toserver": 6, "pkts_toclient": 0, "bytes_toserver": 600,
                                "bytes_toclient": 0}}) + "\n"


def test_tick_links_alerts_and_discovers_networks(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (6, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 6) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text(eve_line(1) + eve_line(2) + _flow_line())
    assert live.tick(conn, tmp_path, 6) == 3
    alerts = lambda: conn.execute("SELECT alerts FROM host_links WHERE analysis_id = 6 AND a = '10.0.0.5' "
                                  "AND b = '203.0.113.9'").fetchone()[0]  # noqa: E731
    assert alerts() == 2
    with open(eve, "a") as fh:
        fh.write(eve_line(3))
    assert live.tick(conn, tmp_path, 6) == 1
    assert alerts() == 3
    assert conn.execute("SELECT flows FROM host_links WHERE analysis_id = 6 AND a = '10.0.0.5' "
                        "AND b = '203.0.113.9'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM analysis_info WHERE analysis_id = 6 "
                        "AND kind = 'network'").fetchone()[0] >= 1


def test_tick_rolls_back_alerts_and_offset_on_failure(conn, tmp_path, monkeypatch):  # noqa: F811
    """A failed finish rolls back alerts, packet stats and the offset; the retry matches a clean single tick."""
    from netseer.src.engine.logger import EveLogger
    for aid in (7, 8):
        conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                     "VALUES (?, 'Live', 'live', 'running', 'x')", (aid,))
        eve = ingest.eve_dir(tmp_path, aid) / "eve.json"
        eve.parent.mkdir(parents=True)
        eve.write_text(eve_line(1) + eve_line(2) + _flow_line())

    real = EveLogger._write_rows
    calls = {"n": 0}

    def flaky_write_rows(self, conn):  # noqa: ANN001 - matches the patched method's signature
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        real(self, conn)

    monkeypatch.setattr(EveLogger, "_write_rows", flaky_write_rows)

    with pytest.raises(RuntimeError, match="boom"):
        live.tick(conn, tmp_path, 7)
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 7").fetchone()[0] == 0
    assert conn.execute("SELECT eve_offset FROM analyses WHERE id = 7").fetchone()[0] == 0

    assert live.tick(conn, tmp_path, 7) == 3                    # retry: same lines, now committed
    assert live.tick(conn, tmp_path, 8) == 3                    # a clean single tick

    for table, expr in (("alerts", "COUNT(*)"), ("packet_stats", "COUNT(*), SUM(packets), SUM(bytes)"),
                        ("traffic_stats", "COUNT(*), SUM(ii_packets), SUM(ie_packets), SUM(ei_packets)"),
                        ("proto_stats", "COUNT(*), SUM(flows), SUM(packets), SUM(bytes)")):
        totals = lambda a, e=expr: tuple(conn.execute(  # noqa: E731
            f"SELECT {e} FROM {table} WHERE analysis_id = ?", (a,)).fetchone())
        assert totals(7) == totals(8)
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 7").fetchone()[0] == 2


def test_names_survive_ticks_between_dhcp_dns_and_flows(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (11, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 11) / "eve.json"
    eve.parent.mkdir(parents=True)
    dhcp = json.dumps({"timestamp": "2026-10-22T10:00:01.0+0000", "event_type": "dhcp",
                       "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
                       "dhcp": {"client_mac": "aa:bb:cc:dd:ee:01", "hostname": "dhcp-host",
                                "assigned_ip": "10.0.0.50"}})
    dns = json.dumps({"timestamp": "2026-10-22T10:00:02.0+0000", "event_type": "dns",
                      "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
                      "dns": {"answers": [{"rrtype": "A", "rrname": "example.com", "rdata": "93.184.216.34"}]}})
    flow = json.dumps({"timestamp": "2026-10-22T10:00:03.0+0000", "event_type": "flow",
                       "src_ip": "10.0.0.50", "dest_ip": "93.184.216.34", "proto": "TCP", "dest_port": 443,
                       "flow": {"start": "2026-10-22T10:00:03.0+0000", "end": "2026-10-22T10:00:03.5+0000",
                                "pkts_toserver": 6, "pkts_toclient": 1, "bytes_toserver": 600,
                                "bytes_toclient": 100}})
    eve.write_text(dhcp + "\n" + dns + "\n")
    assert live.tick(conn, tmp_path, 11) == 2
    with open(eve, "a") as fh:
        fh.write(flow + "\n")
    assert live.tick(conn, tmp_path, 11) == 1
    assert conn.execute("SELECT hostname FROM devices WHERE analysis_id = 11 AND ip = '10.0.0.50'").fetchone()[0] \
        == "dhcp-host"
    assert conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = 11 AND ip = '93.184.216.34'") \
        .fetchone()[0] == "example.com"


def test_dhcp_name_arrives_after_device_is_stored(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (12, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 12) / "eve.json"
    eve.parent.mkdir(parents=True)
    flow = json.dumps({"timestamp": "2026-10-22T10:00:01.0+0000", "event_type": "flow",
                       "src_ip": "10.0.0.51", "dest_ip": "93.184.216.35", "proto": "TCP", "dest_port": 443,
                       "flow": {"start": "2026-10-22T10:00:01.0+0000", "end": "2026-10-22T10:00:01.5+0000",
                                "pkts_toserver": 6, "pkts_toclient": 1, "bytes_toserver": 600,
                                "bytes_toclient": 100}})
    dhcp = json.dumps({"timestamp": "2026-10-22T10:00:02.0+0000", "event_type": "dhcp",
                       "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
                       "dhcp": {"client_mac": "aa:bb:cc:dd:ee:02", "hostname": "late-host",
                                "assigned_ip": "10.0.0.51"}})
    eve.write_text(flow + "\n")
    assert live.tick(conn, tmp_path, 12) == 1
    assert conn.execute("SELECT hostname FROM devices WHERE analysis_id = 12 AND ip = '10.0.0.51'").fetchone()[0] \
        is None
    with open(eve, "a") as fh:
        fh.write(dhcp + "\n")
    assert live.tick(conn, tmp_path, 12) == 1
    assert conn.execute("SELECT hostname FROM devices WHERE analysis_id = 12 AND ip = '10.0.0.51'").fetchone()[0] \
        == "late-host"


def test_dns_name_does_not_replace_stored_sni(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (13, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 13) / "eve.json"
    eve.parent.mkdir(parents=True)
    tls = json.dumps({"timestamp": "2026-10-22T10:00:01.0+0000", "event_type": "tls",
                      "src_ip": "10.0.0.5", "dest_ip": "93.184.216.34", "proto": "TCP", "dest_port": 443,
                      "tls": {"sni": "stored.example"}})
    dns = json.dumps({"timestamp": "2026-10-22T10:00:02.0+0000", "event_type": "dns",
                      "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
                      "dns": {"answers": [{"rrtype": "A", "rrname": "dns-name.example",
                                           "rdata": "93.184.216.34"}]}})
    flow = json.dumps({"timestamp": "2026-10-22T10:00:03.0+0000", "event_type": "flow",
                       "src_ip": "10.0.0.5", "dest_ip": "93.184.216.34", "proto": "TCP", "dest_port": 443,
                       "flow": {"start": "2026-10-22T10:00:03.0+0000", "end": "2026-10-22T10:00:03.5+0000",
                                "pkts_toserver": 6, "pkts_toclient": 1, "bytes_toserver": 600,
                                "bytes_toclient": 100}})
    eve.write_text(tls + "\n")
    assert live.tick(conn, tmp_path, 13) == 1
    assert conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = 13 AND ip = '93.184.216.34'") \
        .fetchone()[0] == "stored.example"
    with open(eve, "a") as fh:
        fh.write(dns + "\n" + flow + "\n")
    assert live.tick(conn, tmp_path, 13) == 2
    assert conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = 13 AND ip = '93.184.216.34'") \
        .fetchone()[0] == "stored.example"


def _live_eve(conn, tmp_path, session):  # noqa: F811
    """A running live session with an empty eve.json; returns the file."""
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (?, 'Live', 'live', 'running', 'x')",
                 (session,))
    eve = ingest.eve_dir(tmp_path, session) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text("")
    return eve


def _append(eve, etype, second, **fields):
    ts = f"2026-10-22T10:00:{second:02d}.0+0000"
    if etype == "flow":
        fields |= {"proto": "TCP", "dest_port": 443,
                   "flow": {"start": ts, "end": ts, "pkts_toserver": 6, "pkts_toclient": 5,
                            "bytes_toserver": 600, "bytes_toclient": 500}}
    with open(eve, "a") as fh:
        fh.write(json.dumps({"timestamp": ts, "event_type": etype, **fields}) + "\n")


def test_dns_name_replaces_a_remembered_name(conn, tmp_path):  # noqa: F811
    eve, ip = _live_eve(conn, tmp_path, 21), "93.184.216.34"
    conn.execute("INSERT INTO ip_names(ip, name, updated_at) VALUES (?, 'old.example', 'x')", (ip,))
    name = lambda: conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = 21 AND ip = ?", (ip,)).fetchone()[0]  # noqa: E731
    _append(eve, "flow", 1, src_ip="10.0.0.5", dest_ip=ip)
    live.tick(conn, tmp_path, 21)
    assert name() == "old.example"
    _append(eve, "dns", 2, src_ip="10.0.0.5", dest_ip="8.8.8.8", proto="UDP", dest_port=53,
            dns={"answers": [{"rrtype": "A", "rrname": "new.example", "rdata": ip}]})
    live.tick(conn, tmp_path, 21)
    assert name() == "new.example"


def test_reassigned_address_takes_the_new_devices_name(conn, tmp_path):  # noqa: F811
    eve, ip = _live_eve(conn, tmp_path, 22), "10.0.0.50"
    old, new = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
    name = lambda: conn.execute("SELECT hostname FROM devices WHERE analysis_id = 22 AND ip = ?", (ip,)).fetchone()[0]  # noqa: E731
    lease = {"src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP"}
    _append(eve, "dhcp", 1, **lease, dhcp={"client_mac": old, "assigned_ip": ip, "hostname": "alice-laptop"})
    _append(eve, "flow", 2, src_ip=ip, dest_ip="93.184.216.34", ether={"src_mac": old})
    live.tick(conn, tmp_path, 22)
    assert name() == "alice-laptop"
    _append(eve, "dhcp", 3, **lease, dhcp={"client_mac": new, "assigned_ip": ip})
    _append(eve, "mdns", 4, src_ip=ip, dest_ip="224.0.0.251", proto="UDP",
            mdns={"type": "response", "answers": [{"rrname": "bob-phone.local", "rrtype": "A", "a": ip}]})
    _append(eve, "flow", 5, src_ip=ip, dest_ip="93.184.216.34", ether={"src_mac": new})
    live.tick(conn, tmp_path, 22)
    assert name() == "bob-phone.local"


def test_acp_runs_next_tick_when_it_failed_after_commit(conn, tmp_path, monkeypatch):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (10, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 10) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text(eve_line(1))
    real = live.run_acp
    calls = {"n": 0}

    def flaky(conn, analysis_id):  # noqa: ANN001
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return real(conn, analysis_id)

    monkeypatch.setattr(live, "run_acp", flaky)
    with pytest.raises(RuntimeError, match="boom"):
        live.tick(conn, tmp_path, 10)
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 10").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = 10").fetchone()[0] == 0
    assert live.tick(conn, tmp_path, 10) == 0                    # no new lines: ACP still runs for the committed alert
    assert conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = 10").fetchone()[0] >= 1


def test_tailer_keeps_u2028_inside_a_signature(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (9, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 9) / "eve.json"
    eve.parent.mkdir(parents=True)
    alert = {"timestamp": "2026-10-22T10:00:01.0+0000", "event_type": "alert", "src_ip": "203.0.113.9",
             "dest_ip": "10.0.0.5", "proto": "TCP", "src_port": 4000, "dest_port": 22,
             "alert": {"signature_id": 1, "signature": "bad\u2028sig", "severity": 2,
                       "category": "Attempted Information Leak"}}
    eve.write_bytes(json.dumps(alert, ensure_ascii=False).encode("utf-8") + b"\n")
    assert live.tick(conn, tmp_path, 9) == 1
    assert conn.execute("SELECT signature FROM alerts WHERE analysis_id = 9").fetchone()[0] == "bad\u2028sig"


def test_evidence_merge_skips_links_and_adds_counts():
    a = NetEvidence()
    b = NetEvidence()
    a.gateway_macs.update({"aa:bb:cc:dd:ee:ff": 2, "11:22:33:44:55:66": 1})
    b.gateway_macs.update({"aa:bb:cc:dd:ee:ff": 3, "77:88:99:aa:bb:cc": 4})
    a.unanswered.update({"10.0.0.255": 2})
    b.unanswered.update({"10.0.0.255": 1, "10.0.1.255": 5})
    a.arp_askers.update({"10.0.0.1": {"10.0.0.5", "10.0.0.6"}})
    b.arp_askers.update({"10.0.0.1": {"10.0.0.7"}, "10.0.1.1": {"10.0.1.2"}})
    a.links[("10.0.0.5", "10.0.0.6")] = [1, 100, None, None]
    b.links[("10.0.0.5", "10.0.0.6")] = [2, 200, None, None]
    a.merge(b)
    assert a.gateway_macs == {"aa:bb:cc:dd:ee:ff": 5, "11:22:33:44:55:66": 1, "77:88:99:aa:bb:cc": 4}
    assert a.unanswered == {"10.0.0.255": 3, "10.0.1.255": 5}
    assert a.arp_askers == {"10.0.0.1": {"10.0.0.5", "10.0.0.6", "10.0.0.7"}, "10.0.1.1": {"10.0.1.2"}}
    assert a.links == {("10.0.0.5", "10.0.0.6"): [1, 100, None, None]}


def test_reprocess_rebuilds_from_eve_and_keeps_device_types(conn, tmp_path):  # noqa: F811
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                       "VALUES (2, 'Live', 'live', 'stopped', 'x')").lastrowid
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) "
                 "VALUES (2, '10.0.0.5', 'server', 3, 1)")
    eve = ingest.eve_dir(tmp_path, sid) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1) + eve_line(2) + eve_line(3) + _flow_line())
    before = eve.read_bytes()
    live.begin_reprocess(conn, tmp_path, sid)
    assert conn.execute("SELECT status FROM analyses WHERE id = 2").fetchone()[0] == "processing"
    live.run_reprocess(tmp_path / "t.db", tmp_path, sid)
    row = conn.execute("SELECT status, n_alerts FROM analyses WHERE id = 2").fetchone()
    assert row["status"] == "stopped" and row["n_alerts"] == 3
    dev = conn.execute("SELECT type, criticality, attributed FROM devices "
                       "WHERE analysis_id = 2 AND ip = '10.0.0.5'").fetchone()
    assert (dev["type"], dev["criticality"], dev["attributed"]) == ("server", 3, 1)
    assert eve.read_bytes() == before


def test_failed_reprocess_keeps_device_types_for_the_retry(conn, tmp_path, monkeypatch):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'Live', 'live', 'stopped', 'x')")
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) "
                 "VALUES (2, '10.0.0.5', 'server', 3, 1)")
    eve = ingest.eve_dir(tmp_path, 2) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1) + _flow_line())
    live.begin_reprocess(conn, tmp_path, 2)
    real = live.run_acp
    monkeypatch.setattr(live, "run_acp", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))
    live.run_reprocess(tmp_path / "t.db", tmp_path, 2)
    assert conn.execute("SELECT status FROM analyses WHERE id = 2").fetchone()[0] == "failed"
    monkeypatch.setattr(live, "run_acp", real)
    conn.execute("UPDATE devices SET type = 'unknown', criticality = 5, attributed = 0 WHERE analysis_id = 2")
    live.begin_reprocess(conn, tmp_path, 2)
    live.run_reprocess(tmp_path / "t.db", tmp_path, 2)
    dev = conn.execute("SELECT type, criticality, attributed FROM devices WHERE analysis_id = 2").fetchone()
    assert (dev["type"], dev["criticality"], dev["attributed"]) == ("server", 3, 1)
    assert conn.execute("SELECT 1 FROM settings WHERE key = 'reprocess_devices:2'").fetchone() is None


def test_reprocess_failure_inside_finish_is_recorded(conn, tmp_path, monkeypatch):  # noqa: F811
    """A failure inside EveLogger.finish's transaction must not swallow the 'failed' status and its audit row."""
    from netseer.src.engine.logger import EveLogger
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'Live', 'live', 'stopped', 'x')")
    eve = ingest.eve_dir(tmp_path, 2) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1) + _flow_line())
    live.begin_reprocess(conn, tmp_path, 2)
    monkeypatch.setattr(EveLogger, "_upsert_device", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))
    live.run_reprocess(tmp_path / "t.db", tmp_path, 2)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = 2").fetchone()
    assert (row["status"], row["error"]) == ("failed", "boom")
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_failed'").fetchone()[0] == 1


def test_reprocess_refuses_open_session_or_missing_eve(conn, tmp_path):  # noqa: F811
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                       "VALUES (2, 'Live', 'live', 'running', 'x')").lastrowid
    eve = ingest.eve_dir(tmp_path, sid) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1))
    with pytest.raises(live.LiveError, match="Only a stopped live session can be reprocessed."):
        live.begin_reprocess(conn, tmp_path, sid)
    conn.execute("UPDATE analyses SET status = 'stopped' WHERE id = 2")
    eve.unlink()
    with pytest.raises(live.LiveError, match="no stored eve.json"):
        live.begin_reprocess(conn, tmp_path, sid)


def test_stop_route_refuses_live_reprocess(admin_client):  # noqa: F811
    conn = db.connect(admin_client.app.state.db_path)
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                       "VALUES (1, 'Live', 'live', 'processing', 'x')").lastrowid
    eve = ingest.eve_dir(admin_client.app.state.data_dir, sid) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1))
    r = admin_client.post(f"/api/analyses/{sid}/stop",
                          headers={"X-CSRF-Token": csrf(admin_client, "/network")})
    assert r.status_code == 400 and "cannot be stopped" in r.json()["detail"]
    assert eve.exists()


def test_restart_fails_interrupted_reprocess(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (2, 'Live', 'live', 'processing', 'x')")
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (3, 'Live', 'live', 'running', 'x')")
    ingest.mark_interrupted(conn, tmp_path)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = 2").fetchone()
    assert (row["status"], row["error"]) == ("failed", "Interrupted by a NetSeer restart; press Reprocess again.")
    assert conn.execute("SELECT status FROM analyses WHERE id = 3").fetchone()[0] == "running"


def test_own_ips_off_by_default_and_on_when_ticked(conn, monkeypatch):  # noqa: F811
    assert live.own_ips(conn, "eno1") == frozenset()          # default off: no `ip` call
    set_setting(conn, "ignore_own_traffic", True)
    stdout = json.dumps([{"ifname": "eno1", "addr_info": [
        {"local": "10.0.0.5", "prefixlen": 24, "scope": "global"},
        {"local": "fd00::1", "prefixlen": 64, "scope": "global"},
        {"local": "fe80::1", "prefixlen": 64, "scope": "link"},
    ]}])
    monkeypatch.setattr(live.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": stdout})())
    assert live.own_ips(conn, "eno1") == frozenset({"10.0.0.5", "fd00::1"})


def test_reprocess_applies_the_filter(conn, tmp_path, monkeypatch):  # noqa: F811
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at, lan_if) "
                       "VALUES (2, 'Live', 'live', 'stopped', 'x', 'eno1')").lastrowid
    eve = ingest.eve_dir(tmp_path, sid) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    own = json.dumps({"timestamp": "2026-10-22T10:00:01.0+0000", "event_type": "alert",
                      "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "proto": "TCP",
                      "src_port": 4000, "dest_port": 443,
                      "alert": {"signature_id": 1, "signature": "own", "severity": 2,
                                "category": "Attempted Information Leak"}}) + "\n"
    other = json.dumps({"timestamp": "2026-10-22T10:00:02.0+0000", "event_type": "alert",
                        "src_ip": "203.0.113.9", "dest_ip": "10.0.0.5", "proto": "TCP",
                        "src_port": 4000, "dest_port": 22,
                        "alert": {"signature_id": 2, "signature": "other", "severity": 2,
                                  "category": "Attempted Information Leak"}}) + "\n"
    eve.write_text(own + other)
    before = eve.read_bytes()
    monkeypatch.setattr(live, "own_ips", lambda conn, lan_if: frozenset({"10.0.0.5"}))
    live.begin_reprocess(conn, tmp_path, sid)
    live.run_reprocess(tmp_path / "t.db", tmp_path, sid)
    rows = conn.execute("SELECT src_ip FROM alerts WHERE analysis_id = 2").fetchall()
    assert [r["src_ip"] for r in rows] == ["203.0.113.9"]
    assert eve.read_bytes() == before


def test_enrich_session_calls_enrich(conn, monkeypatch):  # noqa: F811
    enriched = []
    monkeypatch.setattr(live.ti, "enrich", lambda conn, aid: enriched.append(aid) or 0)
    live.enrich_session(conn, 1)
    assert enriched == [1]


def test_enrich_session_exception_is_audited_and_swallowed(conn, monkeypatch):  # noqa: F811
    monkeypatch.setattr(live.ti, "enrich", lambda conn, aid: (_ for _ in ()).throw(RuntimeError("ti boom")))
    live.enrich_session(conn, 1)                            # must not raise
    row = conn.execute("SELECT detail FROM audit_log WHERE action = 'ti_failed'").fetchone()
    assert row and "ti boom" in row[0] and "analysis 1" in row[0]


def test_reprocess_calls_enrich_session(conn, tmp_path, monkeypatch):  # noqa: F811
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                       "VALUES (2, 'Live', 'live', 'stopped', 'x')").lastrowid
    eve = ingest.eve_dir(tmp_path, sid) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(eve_line(1))
    called = []
    monkeypatch.setattr(live, "enrich_session", lambda conn, aid: called.append(aid))
    live.begin_reprocess(conn, tmp_path, sid)
    live.run_reprocess(tmp_path / "t.db", tmp_path, sid)
    assert called == [sid]


def test_traffic_source_tabs_and_live_labels(admin_client, monkeypatch):  # noqa: F811
    fake = [{"name": "eno1", "operstate": "up", "carrier": True, "mac": "x", "rx_packets": 1, "has_ipv4": True},
            {"name": "mirror0", "operstate": "down", "carrier": False, "mac": "y", "rx_packets": 0, "has_ipv4": False}]
    monkeypatch.setattr(live, "interfaces", lambda sys_net=None: fake)
    offline = admin_client.get("/network").text                       # no live session: Offline is the default
    assert 'id="upload-form"' in offline and 'id="live-form"' not in offline and "Network Adapter" not in offline
    assert 'href="/network?tab=offline"' in offline and 'href="/network?tab=live"' in offline
    page = admin_client.get("/network?tab=live").text
    assert 'id="upload-form"' not in page and "Network Adapter" not in page
    assert all(s in page for s in ("Mirror port", "LAN port", 'data-ip="1"', 'data-ip="0"', 'id="live-form"',
                                   'id="live-choice-dialog"'))
    assert 'id="live-form"' not in admin_client.get("/network?tab=offline").text
    r = admin_client.post("/network/live", data={"csrf_token": csrf(admin_client, "/network"), "mirror": "eno1",
                                                 "lan": "mirror0"})     # LAN port without IPv4
    assert r.status_code == 303 and r.headers["location"] == "/network?tab=live"
    conn = db.connect(admin_client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0
    admin_client.post("/network/live", data={"csrf_token": csrf(admin_client, "/network"), "mirror": "mirror0",
                                             "lan": "eno1"})
    page = admin_client.get("/network").text                          # a live session is open: Live is the default
    assert 'id="upload-form"' not in page and "A live session is open below" in page
    assert 'id="upload-form"' in admin_client.get("/network?tab=offline").text


def test_stop_route_schedules_enrichment(admin_client, monkeypatch):  # noqa: F811
    fake = [{"name": "eno1", "operstate": "up", "carrier": True, "mac": "x", "rx_packets": 1, "has_ipv4": True},
            {"name": "mirror0", "operstate": "down", "carrier": False, "mac": "y", "rx_packets": 0, "has_ipv4": False}]
    monkeypatch.setattr(live, "interfaces", lambda sys_net=None: fake)
    assert admin_client.post("/network/live", data={"csrf_token": csrf(admin_client, "/network"), "mirror": "mirror0",
                                                    "lan": "eno1"}).status_code == 303
    conn = db.connect(admin_client.app.state.db_path)
    sid = conn.execute("SELECT id FROM analyses WHERE mode = 'live'").fetchone()[0]
    scheduled = []
    monkeypatch.setattr(live, "enrich_stopped", lambda db_path, aid: scheduled.append((db_path, aid)))
    assert admin_client.post(f"/network/live/{sid}/stop",
                             data={"csrf_token": csrf(admin_client, "/network")}).status_code == 303
    assert scheduled == [(admin_client.app.state.db_path, sid)]


def test_a_page_commit_during_a_tick_does_not_lock_it(conn, tmp_path, monkeypatch):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (8, 'Live', 'live', 'running', 'x')")
    eve = ingest.eve_dir(tmp_path, 8) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text(_flow_line())            # no alerts: the device read is the transaction's first statement
    path = conn.execute("PRAGMA database_list").fetchone()["file"]
    page = commit_during_first_vendor_lookup(monkeypatch, path)
    assert live.tick(conn, tmp_path, 8) == 1
    page.join(5)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'page'").fetchone()[0] == 1


def test_down_capture_unit_sets_error_once_then_clears(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    state = {"active": False}
    monkeypatch.setattr(live, "_unit_active", lambda nic: state["active"])
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'running', started_at = 'x' WHERE id = ?", (sid,))
    nic(sys_net, "mirror0", carrier="1", rx=50)
    live.advance(conn, tmp_path, sys_net)
    live.advance(conn, tmp_path, sys_net)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (sid,)).fetchone()
    assert row["status"] == "running" and row["error"] == live.UNIT_DOWN
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'live_capture_down'").fetchone()[0] == 1
    state["active"] = True                                   # back within a minute: the warning stays
    live.advance(conn, tmp_path, sys_net)
    assert conn.execute("SELECT error FROM analyses WHERE id = ?", (sid,)).fetchone()[0] == live.UNIT_DOWN
    live._unit_down[sid] -= live.UNIT_OK_S + 1               # a minute has passed
    live.advance(conn, tmp_path, sys_net)
    assert conn.execute("SELECT error FROM analyses WHERE id = ?", (sid,)).fetchone()[0] is None


def test_monitor_thread_survives_failed_advance_and_audit(conn, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(live, "POLL_S", 0.01)
    calls = {"n": 0}

    def failing_advance(conn, data_dir):
        if data_dir != tmp_path:
            return  # a monitor thread left over from another test's app
        calls["n"] += 1
        if calls["n"] == 3:
            raise SystemExit
        raise RuntimeError("boom")

    monkeypatch.setattr(live, "advance", failing_advance)
    monkeypatch.setattr(live.db, "audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("audit boom")))
    thread = live.start_monitor(tmp_path / "t.db", tmp_path)
    thread.join(5)
    assert not thread.is_alive()
    assert calls["n"] == 3


def test_stop_records_last_read_failure_and_closes(conn, sys_net, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(live, "_systemctl", lambda action, nic: None)
    monkeypatch.setattr(live.discovery, "stop_scan", lambda lan_if: None)
    sid = live.create_session(conn, "mirror0", "eno1", sys_net)
    conn.execute("UPDATE analyses SET status = 'running', started_at = 'x' WHERE id = ?", (sid,))
    monkeypatch.setattr(live, "tick", lambda conn, data_dir, analysis_id: (_ for _ in ()).throw(RuntimeError("boom")))
    live.stop(conn, tmp_path, sid)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (sid,)).fetchone()
    assert row["status"] == "stopped" and "Reprocess" in row["error"]
    audited = conn.execute("SELECT detail FROM audit_log WHERE action = 'live_error'").fetchone()
    assert audited and f"analysis {sid}" in audited[0] and "last read failed" in audited[0] and "boom" in audited[0]


def test_reprocess_reimports_scan_only_devices_with_mac(conn, tmp_path):  # noqa: F811
    sid = conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                       "VALUES (2, 'Live', 'live', 'stopped', 'x')").lastrowid
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) "
                 "VALUES (2, '10.0.0.9', 'server', 3, 1)")
    out = ingest.eve_dir(tmp_path, sid)
    out.mkdir(parents=True, exist_ok=True)
    (out / "scan.done").write_text("1730000000\n")
    (out / "arp-scan.txt").write_text("10.0.0.9\taa:bb:cc:dd:ee:ff\n")
    (out / "scan.imported").write_text("done\n")            # imported during the live session
    (out / "eve.json").write_text(eve_line(1))
    live.begin_reprocess(conn, tmp_path, sid)
    live.run_reprocess(tmp_path / "t.db", tmp_path, sid)
    row = conn.execute("SELECT ip, mac, type, criticality, attributed FROM devices "
                       "WHERE analysis_id = 2 AND ip = '10.0.0.9'").fetchone()
    assert row is not None and row["mac"] == "aa:bb:cc:dd:ee:ff"
    assert (row["type"], row["criticality"], row["attributed"]) == ("server", 3, 1)


def _probe(eve, ports, minute=0):
    """Append one internal TCP flow per port, all started in the given clock minute."""
    ts = f"2026-10-22T10:{minute:02d}:00.0+0000"
    with open(eve, "a") as fh:
        for port in ports:
            fh.write(json.dumps({"timestamp": ts, "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.6",
                                 "proto": "TCP", "src_port": 40000, "dest_port": port,
                                 "flow": {"start": ts, "end": ts, "pkts_toserver": 1, "pkts_toclient": 1}}) + "\n")


def test_port_scan_split_over_ticks_raises_one_alert(conn, tmp_path, monkeypatch):  # noqa: F811
    from netseer.src.engine.logger import SCAN_SID, EveLogger
    eve = _live_eve(conn, tmp_path, 41)
    scans = lambda: [r[0] for r in conn.execute(  # noqa: E731
        "SELECT signature FROM alerts WHERE analysis_id = 41 AND sid = ?", (SCAN_SID,))]
    _probe(eve, range(1000, 1030))
    live.tick(conn, tmp_path, 41)
    assert scans() == []

    _probe(eve, range(1030, 1060))
    real = EveLogger._write_rows
    monkeypatch.setattr(EveLogger, "_write_rows", lambda self, conn: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        live.tick(conn, tmp_path, 41)
    monkeypatch.setattr(EveLogger, "_write_rows", real)
    assert scans() == []
    live.tick(conn, tmp_path, 41)                                # the failed tick is retried with the first tick's counts
    assert scans() == ["NETSEER Port scan: 60 ports probed"]

    _probe(eve, range(1060, 1090))
    live.tick(conn, tmp_path, 41)
    assert len(scans()) == 1                                     # same source, target and minute: no second alert
    _probe(eve, range(1000, 1050), minute=1)
    live.tick(conn, tmp_path, 41)
    assert len(scans()) == 2                                     # the next minute is a new scan


def test_recent_scans_drops_old_minutes():
    old, new = ("a", "b", "TCP", "2026-10-22T09:54"), ("a", "b", "TCP", "2026-10-22T10:05")
    assert live._recent_scans({old: ["x", {1}, False], new: ["y", {2}, True]}) == {new: ["y", {2}, True]}
    assert live._recent_scans({}) == {}
