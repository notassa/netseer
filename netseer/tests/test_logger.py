"""ACP 1–2 logger over the eve fixture: alerts, enrichment, devices, packet statistics."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from netseer.src.config import CONFIG_DIR, setting_defaults
from netseer.src.database import db
from netseer.src.engine import ingest, logger
from netseer.src.engine.alert_mix import alert_mix
from netseer.src.engine.oui import PRIVATE_MAC, vendor_for

FIXTURE = Path(__file__).parent / "fixtures" / "eve_sample.json"
OUI = "/usr/share/ieee-data/oui.csv"
CLASSIFICATION = str(CONFIG_DIR / "suricata" / "classification.config")


@pytest.fixture()
def processed(tmp_path):
    path = tmp_path / "l.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    log = logger.process_eve_file(conn, 1, FIXTURE, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    return conn, log


def test_alerts_are_normalised_and_enriched(processed):
    conn, log = processed
    assert log.n_alerts == 4 and log.n_bad_lines == 1
    rows = {r["sid"]: r for r in conn.execute("SELECT * FROM alerts")}
    root = rows[2100498]
    assert root["classtype"] == "bad-unknown"           # description mapped to the short name
    assert root["priority"] == 2 and root["sig_severity"] == "Informational"
    assert root["direction"] == "ext->int"
    assert root["ts"] == "2025-10-09T08:53:20.100000+00:00"
    assert json.loads(root["raw_json"])["alert"]["signature_id"] == 2100498
    nmap = rows[2024364]                                # ET SCAN: read as recon; the rule's category is kept
    assert nmap["classtype"] == "attempted-recon" and nmap["category"] == "Web Application Attack"
    assert nmap["direction"] == "int->int"
    c2 = rows[2999001]
    assert (c2["classtype"], c2["sig_severity"], c2["mitre_tactic"], c2["mitre_technique"]) == \
        ("command-and-control", "Critical", "TA0011", "T1071,T1573")
    assert c2["direction"] == "int->ext"


def test_missing_values_stay_null(processed):
    conn, _ = processed
    bare = conn.execute("SELECT * FROM alerts WHERE sid = 2999002").fetchone()
    assert bare["classtype"] is None and bare["sig_severity"] is None and bare["mitre_tactic"] is None
    assert bare["app_proto"] is None


def test_devices_are_internal_hosts_that_sent_or_answered(processed):
    conn, _ = processed
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices")}
    # .255 (broadcast) and .99 (unanswered scan target) are not devices; external IPs never are.
    assert set(devices) == {"192.168.100.1", "192.168.100.24", "192.168.100.50", "192.168.100.60"}
    laptop = devices["192.168.100.50"]
    assert laptop["mac"] == "3c:22:fb:11:22:33" and laptop["vendor"] == "Apple, Inc."
    assert laptop["hostname"] == "alice-laptop"
    assert laptop["type"] == "unknown" and laptop["attributed"] == 0
    server = devices["192.168.100.24"]
    assert json.loads(server["services_json"]) == [{"port": 80, "proto": "tcp", "app": "http"}]   # not closed 23
    assert devices["192.168.100.60"]["hostname"] is None
    assert server["first_seen"].startswith("2025-10-09T09:53")    # from flow start, not the flush timestamp


def test_packet_stats_per_minute(processed):
    conn, _ = processed
    stats = {r["minute"]: r["packets"] for r in conn.execute("SELECT minute, packets FROM packet_stats")}
    assert stats == {"2025-10-09T08:53": 11, "2025-10-09T09:53": 11, "2025-10-09T10:17": 3, "2025-10-09T10:18": 2}
    a = conn.execute("SELECT n_events, n_alerts FROM analyses WHERE id = 1").fetchone()
    assert (a["n_events"], a["n_alerts"]) == (17, 4)


def test_packet_stats_split_by_direction(tmp_path):
    path = tmp_path / "d.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    flows = [
        # INT->EXT: leg 1 (src->dest) is egress, leg 2 (dest->src) is ingress.
        {"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "8.8.8.8", "proto": "TCP", "dest_port": 443,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 3, "pkts_toclient": 2,
                  "bytes_toserver": 300, "bytes_toclient": 200}},
        # INT->multicast never leaves the LAN, so it counts as INT>INT.
        {"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "224.0.0.251", "proto": "UDP", "dest_port": 5353,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 5, "pkts_toclient": 0,
                  "bytes_toserver": 500, "bytes_toclient": 0}},
        # EXT->EXT adds to the totals but to no direction column.
        {"event_type": "flow", "src_ip": "8.8.8.8", "dest_ip": "1.1.1.1", "proto": "TCP", "dest_port": 443,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 7, "pkts_toclient": 0,
                  "bytes_toserver": 700, "bytes_toclient": 0}},
    ]
    eve.write_text("\n".join(map(json.dumps, flows)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    row = conn.execute("SELECT * FROM packet_stats WHERE minute = '2026-10-21T10:00'").fetchone()
    assert (row["packets"], row["bytes"]) == (17, 1700)
    t = conn.execute("SELECT * FROM traffic_stats").fetchone()
    assert (t["ii_packets"], t["ii_bytes"]) == (5, 500)
    assert (t["ie_packets"], t["ie_bytes"]) == (3, 300)
    assert (t["ei_packets"], t["ei_bytes"]) == (2, 200)


def test_device_software_profile(tmp_path):
    path = tmp_path / "p.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    events = [
        {"event_type": "http", "src_ip": "192.168.1.5", "dest_ip": "8.8.8.8", "proto": "TCP", "dest_port": 80,
         "timestamp": "2026-10-21T10:00:00.0+0000",
         "http": {"hostname": "example.com", "http_user_agent": "curl/8.5"}},
        {"event_type": "tls", "src_ip": "192.168.1.5", "dest_ip": "192.168.1.9", "proto": "TCP", "dest_port": 443,
         "timestamp": "2026-10-21T10:00:01.0+0000",
         "tls": {"ja3": {"hash": "aaa", "string": "x"}, "ja4": "t13d_x_y",
                 "subject": "CN=nas", "issuerdn": "CN=nas"}},
        {"event_type": "ssh", "src_ip": "192.168.1.5", "dest_ip": "192.168.1.9", "proto": "TCP", "dest_port": 22,
         "timestamp": "2026-10-21T10:00:02.0+0000",
         "ssh": {"client": {"software_version": "OpenSSH_9.6"}, "server": {"software_version": "dropbear"}}},
        # a flow makes the server (which only ever appears as dest) an active device
        {"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "192.168.1.9", "proto": "TCP", "dest_port": 443,
         "flow": {"start": "2026-10-21T10:00:03.0+0000", "pkts_toserver": 3, "pkts_toclient": 2,
                  "bytes_toserver": 300, "bytes_toclient": 200}},
        # a flow-only host has no software profile
        {"event_type": "flow", "src_ip": "192.168.1.7", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
         "flow": {"start": "2026-10-21T10:00:04.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                  "bytes_toserver": 70, "bytes_toclient": 90}},
    ]
    events += [
        {"event_type": "http", "src_ip": "192.168.1.5", "dest_ip": "8.8.8.8", "proto": "TCP", "dest_port": 80,
         "timestamp": "2026-10-21T10:00:10.0+0000", "http": {"http_user_agent": f"ua{i}"}}
        for i in range(7)
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices")}
    client = json.loads(devices["192.168.1.5"]["profile_json"])
    assert client["ja3"] == ["aaa"]
    assert client["ja4"] == ["t13d_x_y"]
    assert client["ssh_client"] == ["OpenSSH_9.6"]
    assert len(client["user_agents"]) == 5                # capped at PROFILE_MAX
    assert "tls_subject" not in client
    server = json.loads(devices["192.168.1.9"]["profile_json"])
    assert server["tls_subject"] == ["CN=nas"]
    assert server["tls_issuer"] == ["CN=nas"]
    assert server["ssh_server"] == ["dropbear"]
    assert devices["192.168.1.7"]["profile_json"] is None
    # reprocessing merges the lists instead of duplicating them
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    assert json.loads(conn.execute("SELECT profile_json FROM devices WHERE ip = '192.168.1.5'").fetchone()[0]) == client
    assert json.loads(conn.execute("SELECT profile_json FROM devices WHERE ip = '192.168.1.9'").fetchone()[0]) == server


def test_migration_adds_traffic_stats_and_keeps_packet_stats(tmp_path):
    path = tmp_path / "m.db"
    conn = db.connect(path)
    conn.execute("CREATE TABLE packet_stats (analysis_id INTEGER NOT NULL, minute TEXT NOT NULL, "
                 "packets INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, "
                 "PRIMARY KEY (analysis_id, minute))")
    conn.execute("INSERT INTO packet_stats(analysis_id, minute, packets, bytes) VALUES (1, '2026-10-21T10:00', 5, 500)")
    conn.close()
    db.init_db(path)
    conn = db.connect(path)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "traffic_stats" in tables
    row = conn.execute("SELECT * FROM packet_stats").fetchone()
    assert (row["packets"], row["bytes"]) == (5, 500)
    conn.close()


def test_reprocessing_merges_devices_instead_of_duplicating(processed):
    conn, _ = processed
    logger.process_eve_file(conn, 1, FIXTURE, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 4


def test_alert_mix_shares(processed):
    conn, _ = processed
    mix = alert_mix(conn, 1)
    assert sum(m["count"] for m in mix["classtype"]) == 4
    assert abs(sum(m["share"] for m in mix["priority"]) - 1.0) < 1e-9
    assert {m["key"] for m in mix["classtype"]} == {"bad-unknown", "attempted-recon", "command-and-control", None}


@pytest.mark.parametrize("src,dest,expected", [
    ("192.168.1.2", "8.8.8.8", "int->ext"), ("8.8.8.8", "10.1.1.1", "ext->int"),
    ("172.16.0.1", "172.31.255.1", "int->int"), ("1.1.1.1", "8.8.8.8", "ext->ext"), (None, "8.8.8.8", None),
])
def test_direction(src, dest, expected):
    assert logger.direction(src, dest, logger.parse_networks(setting_defaults()["lan_cidrs"])) == expected


def test_vendor_lookup():
    assert vendor_for("3c:22:fb:11:22:33", OUI) == "Apple, Inc."
    assert vendor_for("da:a1:19:00:00:01", OUI) == PRIVATE_MAC
    assert vendor_for(None, OUI) is None


def test_progress_callback_reaches_one(tmp_path, monkeypatch):
    path = tmp_path / "p.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    monkeypatch.setattr(logger, "PROGRESS_EVERY", 5)
    seen = []
    logger.process_eve_file(conn, 1, FIXTURE, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION, seen.append)
    assert seen == sorted(seen) and len(seen) >= 3 and seen[-1] == 1.0


def test_spread_minutes_keeps_totals():
    parts = logger.spread_minutes("2025-10-09T08:53:40+00:00", "2025-10-09T08:55:05+00:00", 10, 1001)
    assert [p[0] for p in parts] == ["2025-10-09T08:53", "2025-10-09T08:54", "2025-10-09T08:55"]
    assert sum(p[1] for p in parts) == 10 and sum(p[2] for p in parts) == 1001
    assert logger.spread_minutes("2025-10-09T08:53:40+00:00", "2025-10-09T08:53:10+00:00", 4, 4) == \
        [("2025-10-09T08:53", 4, 4)]


def test_spread_seconds_keeps_totals():
    parts = logger.spread_seconds("2025-10-09T08:53:40+00:00", "2025-10-09T08:53:52+00:00", 12, 1201)
    assert len(parts) >= 3
    assert all(t % 5 == 0 for t, _, _ in parts)
    assert sum(p[1] for p in parts) == 12 and sum(p[2] for p in parts) == 1201
    clamped = logger.spread_seconds("2025-10-09T08:53:40+00:00", "2025-10-09T08:53:30+00:00", 4, 4)
    assert len(clamped) == 1 and clamped[0][1] == 4 and clamped[0][2] == 4


@pytest.mark.parametrize("minutes,expected", [
    (1, 86), (5, 18), (60, 3), (1440, 1),     # empty bins between the two demo files count as 0
])
def test_packet_bins_keep_total(processed, minutes, expected):
    from netseer.src.api.routers.alerts import default_bin_minutes, packet_series
    conn, _ = processed
    series = packet_series(conn, 1, minutes)
    assert len(series) == expected and sum(p["packets"] for p in series) == 27
    assert default_bin_minutes(conn, 1) == 1


def test_live_session_defaults_to_finer_bins(tmp_path):
    from netseer.src.api.routers.alerts import default_bin_minutes, traffic_series

    path = tmp_path / "live-default.db"
    db.init_db(path)
    conn = db.connect(path)
    lo, hi = 1_000_000, 1_000_000 + 10 * 3600     # 10 hours of traffic
    for aid, mode in ((1, "live"), (2, "offline")):
        conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (?, 't', ?, 'running', 'x')",
                     (aid, mode))
        conn.execute("INSERT INTO traffic_stats(analysis_id, second) VALUES (?, ?), (?, ?)", (aid, lo, aid, hi))
        conn.execute("INSERT INTO packet_stats(analysis_id, minute, packets, bytes) VALUES (?, '2026-10-21T10:00', 1, 1), "
                     "(?, '2026-10-21T20:00', 1, 1)", (aid, aid))
    live = traffic_series(conn, 1)
    assert live["default_seconds"] == 60 and default_bin_minutes(conn, 1) == 1
    offline = traffic_series(conn, 2)
    assert offline["default_seconds"] != 60 and default_bin_minutes(conn, 2) != 1
    conn.close()


def test_external_sources(processed):
    conn, _ = processed
    rows = {r["ip"]: r for r in conn.execute("SELECT * FROM external_hosts")}
    assert set(rows) == {"203.0.113.10", "198.51.100.7"}          # no internal, broadcast or 0.0.0.0
    web = rows["203.0.113.10"]
    assert (web["hostname"], web["direction"], web["n_flows"], web["n_alerts"]) == ("testmynids.org", "outbound", 1, 1)
    assert json.loads(web["ports_json"]) == [80] and json.loads(web["peers_json"]) == ["192.168.100.50"]
    c2 = rows["198.51.100.7"]
    assert c2["n_alerts"] == 2 and c2["n_flows"] == 0 and c2["direction"] is None


def test_external_hosts_merge_across_live_ticks(tmp_path):
    path = tmp_path / "live.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'live', 'processing', 'x')")
    nets = logger.parse_networks(setting_defaults()["lan_cidrs"])
    classtypes = logger.load_classtypes(CLASSIFICATION)

    def flow(src, dest, port):
        return json.dumps({"timestamp": "2026-10-21T10:00:00.0+0000", "event_type": "flow",
                           "src_ip": src, "dest_ip": dest, "proto": "TCP", "dest_port": port,
                           "flow": {"start": "2026-10-21T10:00:00.0+0000", "end": "2026-10-21T10:00:00.5+0000",
                                    "pkts_toserver": 6, "pkts_toclient": 0,
                                    "bytes_toserver": 600, "bytes_toclient": 0}})

    # Batch 1: an internal host opens a flow to 8.8.8.8:443 (outbound).
    log = logger.EveLogger(1, nets, OUI, classtypes)
    log.feed(conn, flow("192.168.100.50", "8.8.8.8", 443))
    log.finish(conn)

    # Batch 2: 8.8.8.8 opens a flow to another internal host (inbound).
    log = logger.EveLogger(1, nets, OUI, classtypes)
    log.feed(conn, flow("8.8.8.8", "192.168.100.60", 443))
    log.finish(conn)

    row = conn.execute("SELECT * FROM external_hosts WHERE ip = '8.8.8.8'").fetchone()
    assert row["direction"] == "both"
    assert json.loads(row["ports_json"]) == [443]
    assert json.loads(row["peers_json"]) == ["192.168.100.50", "192.168.100.60"]
    assert row["n_flows"] == 2

    # Cap: 20 stored ports keep the list unchanged when a new one arrives.
    log = logger.EveLogger(1, nets, OUI, classtypes)
    for port in range(1, 21):
        log.feed(conn, flow("192.168.100.50", "8.8.4.4", port))
    log.finish(conn)

    log = logger.EveLogger(1, nets, OUI, classtypes)
    log.feed(conn, flow("192.168.100.50", "8.8.4.4", 9999))
    log.finish(conn)

    row = conn.execute("SELECT * FROM external_hosts WHERE ip = '8.8.4.4'").fetchone()
    ports = json.loads(row["ports_json"])
    assert ports == list(range(1, 21)) and 9999 not in ports


def test_is_external():
    nets = logger.parse_networks(setting_defaults()["lan_cidrs"])
    assert logger.is_external("8.8.8.8", nets)
    for ip in ("192.168.1.5", "255.255.255.255", "0.0.0.0", "224.0.0.251", "fe80::1", "127.0.0.1", None, "junk"):
        assert not logger.is_external(ip, nets), ip


def test_merge_services_unites_lowercases_and_keeps_named_apps():
    merged = logger.merge_services(
        [{"port": 22, "proto": "TCP", "app": None}],
        [{"port": 22, "proto": "tcp", "app": "ssh"}],
    )
    assert merged == [{"port": 22, "proto": "tcp", "app": "ssh"}]
    two = logger.merge_services([
        {"port": 80, "proto": "tcp", "app": "http"},
        {"port": 80, "proto": "tcp", "app": "https"},
    ])
    assert two == [{"port": 80, "proto": "tcp", "app": "http"}, {"port": 80, "proto": "tcp", "app": "https"}]


def _process_scan(tmp_path, ports, *, proto="TCP", src="192.168.1.139", dest="192.168.1.142"):
    """Write one flow per (dest_port, minute) and run the logger; returns the connection."""
    path = tmp_path / "s.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    flows = [{"event_type": "flow", "src_ip": src, "dest_ip": dest, "proto": proto,
              "src_port": 40000, "dest_port": port,
              "flow": {"start": f"2026-10-21T17:{20 + minute}:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1}}
             for port, minute in ports]
    eve.write_text("\n".join(map(json.dumps, flows)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    return conn


def test_port_scan_fifty_ports_in_one_minute(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in range(1, 51)])
    rows = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1
    a = rows[0]
    assert a["sid"] == logger.SCAN_SID and a["classtype"] == "attempted-recon" and a["priority"] == 3
    assert a["direction"] == "int->int" and a["mitre_technique"] == "T1046"
    assert a["signature"] == "NETSEER Port scan: 50 ports probed"


def test_port_scan_forty_nine_ports_does_not(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in range(1, 50)])
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_port_scan_spread_over_two_minutes_does_not(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in range(1, 26)] + [(p, 1) for p in range(26, 51)])
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_port_scan_five_sensitive_ports(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in (21, 22, 23, 445, 3389)])
    rows = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1
    assert rows[0]["signature"] == "NETSEER Port scan: 5 ports probed"


def test_port_scan_four_sensitive_ports_does_not(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in (21, 22, 23, 445)])
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_port_scan_external_source_does_not(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in range(1, 51)], src="8.8.8.8")
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_port_scan_udp_works(tmp_path):
    conn = _process_scan(tmp_path, [(p, 0) for p in range(1, 51)], proto="UDP")
    rows = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1 and rows[0]["proto"] == "UDP"


def test_ip_names_are_remembered_across_analyses(tmp_path):
    path = tmp_path / "n.db"
    db.init_db(path)
    conn = db.connect(path)
    for aid in (1, 2):
        conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (?, 't', 'offline', 'processing', 'x')", (aid,))
    dns = {"event_type": "http", "src_ip": "192.168.1.5", "dest_ip": "93.184.216.34", "proto": "TCP", "dest_port": 80,
           "timestamp": "2026-10-21T10:00:00.0+0000", "http": {"hostname": "example.com"}}
    bare = {**dns, "event_type": "flow", "http": None, "flow": {"start": "2026-10-21T11:00:00.0+0000", "pkts_toserver": 9,
                                                                "pkts_toclient": 9}}
    for aid, event in ((1, dns), (2, bare)):
        eve = tmp_path / f"{aid}.json"
        eve.write_text(json.dumps(event))
        logger.process_eve_file(conn, aid, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    assert conn.execute("SELECT name FROM ip_names WHERE ip = '93.184.216.34'").fetchone()[0] == "example.com"
    assert conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = 2").fetchone()[0] == "example.com"


def test_link_local_traffic_counts_as_on_the_lan():
    from netseer.src.engine.logger import _on_lan, parse_networks
    nets = parse_networks(["192.168.0.0/16"])
    assert _on_lan("fe80::1", nets) and _on_lan("169.254.10.1", nets) and _on_lan("ff02::fb", nets)
    assert not _on_lan("8.8.8.8", nets) and not _on_lan("2001:4860:4860::8888", nets)


def test_is_own_traffic_rule():
    own = frozenset({"192.168.100.24"})
    # a reply: this machine started the flow, so the packet source is the outside host.
    assert logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "192.168.100.24", "proto": "TCP",
         "flow": {"src_ip": "192.168.100.24"}}, own)
    # Tailscale UDP to this machine, started by an outside host.
    assert logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "192.168.100.24", "proto": "UDP",
         "src_port": 50000, "dest_port": 41641}, own)
    # plain TCP from outside to this machine is not ours.
    assert not logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "192.168.100.24", "proto": "TCP"}, own)
    # Tailscale UDP between two other hosts.
    assert not logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "198.51.100.7", "proto": "UDP",
         "dest_port": 41641}, own)
    # an empty own set drops nothing.
    assert not logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "192.168.100.24", "dest_ip": "203.0.113.9", "proto": "TCP"}, frozenset())
    # IPv6 own in compressed form matches the fully written event address.
    assert logger.is_own_traffic(
        {"event_type": "alert", "src_ip": "fd00:0:0:0:0:0:0:1", "dest_ip": "2001:db8::2", "proto": "TCP"},
        frozenset({"fd00::1"}))


def test_logger_drops_own_alerts_but_keeps_flows(tmp_path):
    path = tmp_path / "own.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    log = logger.EveLogger(1, logger.parse_networks(setting_defaults()["lan_cidrs"]), OUI,
                           logger.load_classtypes(CLASSIFICATION), own_ips=frozenset({"192.168.100.24"}))

    def alert(src, dest, sid):
        return json.dumps({"timestamp": "2026-10-21T10:00:00.0+0000", "event_type": "alert",
                           "src_ip": src, "dest_ip": dest, "proto": "TCP", "src_port": 4000, "dest_port": 22,
                           "alert": {"signature_id": sid, "signature": "x", "severity": 2,
                                     "category": "Attempted Information Leak"}})

    log.feed(conn, alert("192.168.100.24", "203.0.113.9", 1))      # own: dropped
    log.feed(conn, alert("203.0.113.9", "192.168.100.24", 2))      # other: kept
    log.feed(conn, json.dumps({"timestamp": "2026-10-21T10:00:00.0+0000", "event_type": "flow",
                               "src_ip": "192.168.100.24", "dest_ip": "8.8.8.8", "proto": "TCP", "dest_port": 443,
                               "flow": {"start": "2026-10-21T10:00:00.0+0000", "end": "2026-10-21T10:00:00.5+0000",
                                        "pkts_toserver": 6, "pkts_toclient": 0,
                                        "bytes_toserver": 600, "bytes_toclient": 0}}))
    log.finish(conn)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    assert log.n_ignored == 1 and log.n_events == 3
    assert conn.execute("SELECT packets, bytes FROM packet_stats").fetchone() is not None


def test_mdns_response_names_device_and_adds_service(tmp_path):
    path = tmp_path / "mdns.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    events = [
        # a flow makes 192.168.1.20 an active device
        {"event_type": "flow", "src_ip": "192.168.1.20", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                  "bytes_toserver": 70, "bytes_toclient": 90}},
        {"event_type": "mdns", "src_ip": "192.168.1.20", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "answers": [{"rrname": "_dosvc._tcp.local", "ptr": "DESKTOP-4CVO3UB._dosvc._tcp.local"}],
                  "additionals": [
                      {"rrname": "DESKTOP-4CVO3UB._dosvc._tcp.local",
                       "srv": {"priority": 0, "weight": 0, "port": 7680, "name": "DESKTOP-4CVO3UB.local"}},
                      {"rrname": "DESKTOP-4CVO3UB.local", "a": "192.168.1.20"}]}},
        # a request only queries: no name
        {"event_type": "mdns", "src_ip": "192.168.1.21", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "request", "queries": [{"rrname": "_dosvc._tcp.local"}]}},
        # a UUID (privacy) name is skipped
        {"event_type": "mdns", "src_ip": "192.168.1.22", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "additionals": [{"rrname": "8eca5399-163c-46e7-a330-dd618336a6b5.local", "a": "192.168.1.22"}]}},
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices")}
    assert devices["192.168.1.20"]["hostname"] == "DESKTOP-4CVO3UB.local"
    services = {s["port"]: s for s in json.loads(devices["192.168.1.20"]["services_json"])}
    assert services[7680] == {"port": 7680, "proto": "tcp", "app": "dosvc"}
    assert devices["192.168.1.22"]["hostname"] is None          # UUID name skipped
    assert devices["192.168.1.21"]["hostname"] is None          # request adds no name


def test_dhcp_hostname_beats_mdns(tmp_path):
    path = tmp_path / "dhcp.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    events = [
        {"event_type": "dhcp", "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
         "dhcp": {"client_mac": "aa:bb:cc:dd:ee:01", "hostname": "dhcp-wins", "assigned_ip": "192.168.1.20"}},
        {"event_type": "flow", "src_ip": "192.168.1.20", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
         "ether": {"src_macs": ["aa:bb:cc:dd:ee:01"]},
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                  "bytes_toserver": 70, "bytes_toclient": 90}},
        {"event_type": "mdns", "src_ip": "192.168.1.20", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "additionals": [{"rrname": "DESKTOP-4CVO3UB.local", "a": "192.168.1.20"}]}},
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    device = conn.execute("SELECT * FROM devices WHERE ip = '192.168.1.20'").fetchone()
    assert device["hostname"] == "dhcp-wins"


def test_junk_names_are_rejected_at_every_source(tmp_path):
    path = tmp_path / "junk-names.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"

    def flow(src, dest="8.8.8.8", mac=None):
        ev = {"event_type": "flow", "src_ip": src, "dest_ip": dest, "proto": "UDP", "dest_port": 53,
              "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                       "bytes_toserver": 70, "bytes_toclient": 90}}
        if mac:
            ev["ether"] = {"src_macs": [mac]}
        return ev

    events = [
        # DHCP hostname with a control character: rejected, the IP lease still records the MAC.
        {"event_type": "dhcp", "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
         "dhcp": {"client_mac": "aa:bb:cc:dd:ee:10", "hostname": "bad\x07name", "assigned_ip": "192.168.1.10"}},
        flow("192.168.1.10", mac="aa:bb:cc:dd:ee:10"),
        # DHCP with the all-zero MAC: malformed, names nothing even though the hostname is normal.
        {"event_type": "dhcp", "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
         "dhcp": {"client_mac": "00:00:00:00:00:00", "hostname": "zero-mac-ok", "assigned_ip": "192.168.1.11"}},
        flow("192.168.1.11"),
        # mDNS A record whose name carries a literal \xc4 escape: rejected.
        {"event_type": "mdns", "src_ip": "192.168.1.20", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "additionals": [{"rrname": "printer\\xc4.local", "a": "192.168.1.20"}]}},
        # mDNS SRV name over 253 characters: rejected.
        {"event_type": "mdns", "src_ip": "192.168.1.30", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "answers": [{"rrname": "_svc._tcp.local", "ptr": "x._svc._tcp.local"}],
                  "additionals": [{"rrname": "x._svc._tcp.local",
                                   "srv": {"priority": 0, "weight": 0, "port": 9000, "name": "a" * 254}}]}},
        # DNS answer rrname with a control character: rejected, so the external is never named by it.
        {"event_type": "dns", "src_ip": "192.168.1.50", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
         "dns": {"answers": [{"rrtype": "A", "rrname": "evil\x01.example", "rdata": "203.0.113.10"}]}},
        flow("192.168.1.50", dest="203.0.113.10"),
        # HTTP host with a literal \xc4 escape: rejected.
        {"event_type": "http", "src_ip": "192.168.1.60", "dest_ip": "203.0.113.20", "proto": "TCP", "dest_port": 80,
         "http": {"hostname": "site\\xc4.example"}},
        # TLS SNI over 253 characters: rejected.
        {"event_type": "tls", "src_ip": "192.168.1.70", "dest_ip": "203.0.113.30", "proto": "TCP", "dest_port": 443,
         "tls": {"sni": "x" * 254}},
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    devices = {r["ip"]: r for r in conn.execute("SELECT ip, hostname FROM devices")}
    for ip in ("192.168.1.10", "192.168.1.11", "192.168.1.20", "192.168.1.30"):
        assert devices[ip]["hostname"] is None
    externals = {r["ip"]: r for r in conn.execute("SELECT ip, hostname FROM external_hosts")}
    for ip in ("203.0.113.10", "203.0.113.20", "203.0.113.30"):
        assert externals[ip]["hostname"] is None


def test_valid_names_are_kept_from_every_source(tmp_path):
    path = tmp_path / "valid-names.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"

    def flow(src, dest="8.8.8.8", mac=None):
        ev = {"event_type": "flow", "src_ip": src, "dest_ip": dest, "proto": "UDP", "dest_port": 53,
              "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                       "bytes_toserver": 70, "bytes_toclient": 90}}
        if mac:
            ev["ether"] = {"src_macs": [mac]}
        return ev

    events = [
        {"event_type": "dhcp", "src_ip": "0.0.0.0", "dest_ip": "255.255.255.255", "proto": "UDP",
         "dhcp": {"client_mac": "aa:bb:cc:dd:ee:12", "hostname": "dhcp-ok", "assigned_ip": "192.168.1.12"}},
        flow("192.168.1.12", mac="aa:bb:cc:dd:ee:12"),
        {"event_type": "mdns", "src_ip": "192.168.1.21", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "additionals": [{"rrname": "DESKTOP-OK.local", "a": "192.168.1.21"}]}},
        {"event_type": "mdns", "src_ip": "192.168.1.31", "src_port": 5353, "dest_ip": "224.0.0.251", "proto": "UDP",
         "mdns": {"type": "response",
                  "answers": [{"rrname": "_svc._tcp.local", "ptr": "printer-ok._svc._tcp.local"}],
                  "additionals": [{"rrname": "printer-ok._svc._tcp.local",
                                   "srv": {"priority": 0, "weight": 0, "port": 9000, "name": "printer-ok.local"}}]}},
        {"event_type": "dns", "src_ip": "192.168.1.50", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53,
         "dns": {"answers": [{"rrtype": "A", "rrname": "good.example", "rdata": "203.0.113.11"}]}},
        flow("192.168.1.50", dest="203.0.113.11"),
        {"event_type": "http", "src_ip": "192.168.1.60", "dest_ip": "203.0.113.21", "proto": "TCP", "dest_port": 80,
         "http": {"hostname": "site.example"}},
        {"event_type": "tls", "src_ip": "192.168.1.70", "dest_ip": "203.0.113.31", "proto": "TCP", "dest_port": 443,
         "tls": {"sni": "tls.example"}},
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    devices = {r["ip"]: r for r in conn.execute("SELECT ip, hostname FROM devices")}
    assert devices["192.168.1.12"]["hostname"] == "dhcp-ok"
    assert devices["192.168.1.21"]["hostname"] == "DESKTOP-OK.local"
    assert devices["192.168.1.31"]["hostname"] == "printer-ok.local"
    externals = {r["ip"]: r for r in conn.execute("SELECT ip, hostname FROM external_hosts")}
    assert externals["203.0.113.11"]["hostname"] == "good.example"
    assert externals["203.0.113.21"]["hostname"] == "site.example"
    assert externals["203.0.113.31"]["hostname"] == "tls.example"


def test_proto_stats(tmp_path):
    path = tmp_path / "proto.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    events = [
        # INT->EXT UDP dns: packets 2, bytes 160
        {"event_type": "flow", "src_ip": "192.168.1.20", "dest_ip": "8.8.8.8", "proto": "UDP", "app_proto": "dns",
         "dest_port": 53,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 1,
                  "bytes_toserver": 70, "bytes_toclient": 90}},
        # INT->INT TCP app_proto "failed" -> "unknown": packets 5, bytes 500
        {"event_type": "flow", "src_ip": "192.168.1.20", "dest_ip": "192.168.1.30", "proto": "TCP",
         "app_proto": "failed", "dest_port": 80,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 3, "pkts_toclient": 2,
                  "bytes_toserver": 300, "bytes_toclient": 200}},
        # INT->EXT ICMP: no dest_port, so no kind='port' row
        {"event_type": "flow", "src_ip": "192.168.1.20", "dest_ip": "9.9.9.9", "proto": "ICMP",
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 1, "pkts_toclient": 0,
                  "bytes_toserver": 100, "bytes_toclient": 0}},
    ]
    eve.write_text("\n".join(map(json.dumps, events)))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    rows = {(r["ip"], r["kind"], r["name"]): r for r in conn.execute("SELECT * FROM proto_stats")}
    assert (rows[("", "proto", "UDP")]["flows"], rows[("", "proto", "UDP")]["packets"],
            rows[("", "proto", "UDP")]["bytes"]) == (1, 2, 160)
    assert (rows[("", "proto", "TCP")]["flows"], rows[("", "proto", "TCP")]["packets"],
            rows[("", "proto", "TCP")]["bytes"]) == (1, 5, 500)
    assert rows[("", "app", "dns")]["flows"] == 1 and rows[("", "app", "unknown")]["flows"] == 2
    assert (rows[("", "port", "UDP 53")]["flows"], rows[("", "port", "UDP 53")]["packets"],
            rows[("", "port", "UDP 53")]["bytes"]) == (1, 2, 160)
    assert (rows[("", "port", "TCP 80")]["flows"], rows[("", "port", "TCP 80")]["packets"],
            rows[("", "port", "TCP 80")]["bytes"]) == (1, 5, 500)
    assert {k for k in rows if k[1] == "port"} == {("", "port", "UDP 53"), ("", "port", "TCP 80")}
    assert rows[("192.168.1.20", "proto", "UDP")]["flows"] == 1
    assert rows[("192.168.1.20", "proto", "TCP")]["flows"] == 1
    assert rows[("192.168.1.30", "proto", "TCP")]["flows"] == 1
    assert ("8.8.8.8", "proto", "UDP") not in rows
    ingest._clear_results(conn, 1)                       # re-analysis clears the new table too
    assert conn.execute("SELECT COUNT(*) FROM proto_stats").fetchone()[0] == 0


def test_own_host_named_netseer_by_ip(tmp_path):
    path = tmp_path / "own-host-ip.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps(
        {"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "192.168.1.9", "proto": "TCP", "dest_port": 443,
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 3, "pkts_toclient": 2,
                  "bytes_toserver": 300, "bytes_toclient": 200}}))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION,
                            own_host=(frozenset({"192.168.1.9"}), frozenset()))
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices")}
    assert devices["192.168.1.9"]["hostname"] == "NetSeer"
    assert devices["192.168.1.5"]["hostname"] is None


def test_own_host_named_netseer_by_mac(tmp_path):
    path = tmp_path / "own-host-mac.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps(
        {"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "192.168.1.9", "proto": "TCP", "dest_port": 443,
         "ether": {"src_macs": ["aa:bb:cc:dd:ee:01"], "dest_macs": ["00:11:22:33:44:55"]},
         "flow": {"start": "2026-10-21T10:00:00.0+0000", "pkts_toserver": 3, "pkts_toclient": 2,
                  "bytes_toserver": 300, "bytes_toclient": 200}}))
    logger.process_eve_file(conn, 1, eve, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION,
                            own_host=(frozenset({"192.168.1.9"}), frozenset({"aa:bb:cc:dd:ee:01"})))
    devices = {r["ip"]: r for r in conn.execute("SELECT * FROM devices")}
    assert devices["192.168.1.5"]["hostname"] == "NetSeer"
    assert devices["192.168.1.9"]["hostname"] is None    # own IP, but another machine's MAC


def test_own_identity_parses_ip_json(monkeypatch):
    class Result:
        stdout = json.dumps([
            {"ifname": "lo", "address": "00:00:00:00:00:00",
             "addr_info": [{"local": "127.0.0.1", "scope": "host"}]},
            {"ifname": "eno1", "address": "AA:BB:CC:DD:EE:FF",
             "addr_info": [{"local": "192.168.100.24", "scope": "global"},
                           {"local": "fe80::1", "scope": "link"}]},
        ])

    monkeypatch.setattr(logger.subprocess, "run", lambda *args, **kwargs: Result())
    assert logger.own_identity() == (frozenset({"192.168.100.24"}), frozenset({"aa:bb:cc:dd:ee:ff"}))


def commit_during_first_vendor_lookup(monkeypatch, path):
    """Make another connection commit, like a page request, between finish()'s first read and its first write."""
    def page() -> None:
        other = db.connect(path)
        db.audit(other, None, "page")
        other.close()
    thread = threading.Thread(target=page)

    def lookup(mac, oui_csv):
        if thread.ident is None:
            thread.start()
            thread.join(0.5)        # with the write lock held the page waits, so don't wait for it here
        return vendor_for(mac, oui_csv)
    monkeypatch.setattr(logger, "vendor_for", lookup)
    return thread


def test_a_page_commit_during_finish_does_not_lock_the_analysis(tmp_path, monkeypatch):
    path = tmp_path / "l.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    page = commit_during_first_vendor_lookup(monkeypatch, path)
    logger.process_eve_file(conn, 1, FIXTURE, setting_defaults()["lan_cidrs"], OUI, CLASSIFICATION)
    page.join(5)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 4
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'page'").fetchone()[0] == 1
