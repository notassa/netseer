"""Step 4: Devices page and the Device Attribution modal."""

from __future__ import annotations

import json
import re

import pytest

from netseer.src.api.deps import COLUMN_HELP, page_qs
from netseer.src.api.routers.alerts import top_devices
from netseer.ai.summary import format_total
from netseer.src.config import CONFIG_DIR, setting_defaults
from netseer.src.database import db
from netseer.src.engine import logger, oui
from netseer.tests.test_auth import USER_PW, csrf, do_setup, login
from netseer.tests.test_ingest import needs_suricata, upload
from netseer.tests.test_logger import FIXTURE, OUI
from netseer.tests import pcapgen

INTERNAL_HOSTS = ["192.168.100.1", "192.168.100.24", "192.168.100.50", "192.168.100.60"]


@pytest.fixture()
def analysed(client):
    """Admin signed in; analysis 1 processed from the eve fixture and awaiting attribution, and selected."""
    do_setup(client)
    login(client)
    conn = db.connect(client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (1, 'Offline — demo', 'offline', 'awaiting_attribution', 'x')")
    logger.process_eve_file(conn, 1, FIXTURE, setting_defaults()["lan_cidrs"], OUI,
                            str(CONFIG_DIR / "suricata" / "classification.config"))
    client.cookies.set("netseer_analysis", "1")
    return client, conn


def _device_ids(conn) -> dict[str, int]:
    return {r["ip"]: r["id"] for r in conn.execute("SELECT id, ip FROM devices WHERE analysis_id = 1")}


def test_modal_lists_internal_hosts_after_upload(analysed):
    client, _ = analysed
    page = client.get("/devices?tab=devices").text
    assert 'class="modal-backdrop open"' in page
    modal = page.split('id="attribution-modal"', 1)[1]
    for ip in INTERNAL_HOSTS:
        assert ip in modal
    internal = page.split('id="devices-table"', 1)[1].split("</table>", 1)[0]
    assert "203.0.113.10" not in internal and "192.168.100.255" not in page
    assert "203.0.113.10" not in modal
    assert "alice-laptop" in modal and "Apple, Inc." in modal
    assert len(re.findall(r"[\d,]+ alerts? from \d+ rules?</span>", page)) >= 2     # table and modal


def test_device_row_opens_popup_data(analysed):
    client, conn = analysed
    page = client.get("/devices?tab=devices").text
    assert 'id="device-modal"' in page
    assert 'data-device="' in page and 'aria-haspopup="dialog"' in page
    device_id = _device_ids(conn)["192.168.100.24"]
    assert f'data-device="{device_id}"' in page
    assert '/alerts?src_ip=' in page
    assert '<select name="type"' in page


def test_saved_types_persist_and_finish_the_analysis(analysed):
    client, conn = analysed
    ids = _device_ids(conn)
    form = {"csrf_token": csrf(client, "/devices"), "analysis_id": "1", "action": "save",
            f"type_{ids['192.168.100.24']}": "server", f"type_{ids['192.168.100.1']}": "network",
            f"type_{ids['192.168.100.50']}": "workstation", f"type_{ids['192.168.100.60']}": "unknown"}
    assert client.post("/devices/attribute", data=form).status_code == 303
    rows = {r["ip"]: r for r in conn.execute("SELECT ip, type, criticality, attributed FROM devices")}
    assert (rows["192.168.100.24"]["type"], rows["192.168.100.24"]["criticality"]) == ("server", 5)
    assert (rows["192.168.100.1"]["type"], rows["192.168.100.1"]["criticality"]) == ("network", 5)
    assert (rows["192.168.100.50"]["type"], rows["192.168.100.50"]["criticality"]) == ("workstation", 5)
    assert all(r["attributed"] == 1 for r in rows.values())
    assert conn.execute("SELECT status FROM analyses WHERE id = 1").fetchone()[0] == "done"
    page = client.get("/devices?tab=devices").text
    assert 'class="modal-backdrop open"' not in page
    assert '<option value="server" selected>' in page


def test_skip_keeps_unknown_and_finishes(analysed):
    client, conn = analysed
    client.post("/devices/attribute", data={"csrf_token": csrf(client, "/devices"), "analysis_id": "1", "action": "skip"})
    assert {r[0] for r in conn.execute("SELECT type FROM devices")} == {"unknown"}
    assert conn.execute("SELECT status FROM analyses WHERE id = 1").fetchone()[0] == "done"


def test_type_can_be_changed_later(analysed):
    client, conn = analysed
    token = csrf(client, "/devices")
    client.post("/devices/attribute", data={"csrf_token": token, "analysis_id": "1", "action": "skip"})
    device = _device_ids(conn)["192.168.100.60"]
    assert client.post(f"/devices/{device}/type", data={"csrf_token": token, "type": "guest"}).status_code == 303
    row = conn.execute("SELECT type, criticality FROM devices WHERE id = ?", (device,)).fetchone()
    assert (row["type"], row["criticality"]) == ("guest", 5)
    assert client.post(f"/devices/{device}/type", data={"csrf_token": token, "type": "toaster"}).status_code == 400


def test_user_sees_devices_but_cannot_attribute(analysed):
    client, conn = analysed
    token = csrf(client, "/settings")
    client.post("/settings/users", data={"csrf_token": token, "username": "viewer", "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": token})
    login(client, "viewer", USER_PW)
    page = client.get("/devices?tab=devices").text
    assert "192.168.100.50" in page and 'id="attribution-modal"' not in page
    token = csrf(client, "/devices")
    r = client.post("/devices/attribute", data={"csrf_token": token, "analysis_id": "1", "action": "skip"})
    assert r.status_code == 403


@pytest.mark.integration
@needs_suricata
def test_upload_then_modal_then_type_persists(client, tmp_path):
    """Brief §10 step 4 Check, end to end through Suricata."""
    do_setup(client)
    login(client)
    upload(client, [("a.pcap", pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()),
                    ("b.pcap", pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes())])
    page = client.get("/devices?tab=devices").text
    assert 'class="modal-backdrop open"' in page
    for ip in INTERNAL_HOSTS:
        assert ip in page
    conn = db.connect(client.app.state.db_path)
    server = conn.execute("SELECT id FROM devices WHERE ip = '192.168.100.24'").fetchone()[0]
    client.post("/devices/attribute", data={"csrf_token": csrf(client, "/devices"), "analysis_id": "1",
                                            "action": "save", f"type_{server}": "server"})
    assert conn.execute("SELECT type FROM devices WHERE id = ?", (server,)).fetchone()[0] == "server"
    assert '<option value="server" selected>' in client.get("/devices?tab=devices").text


def test_external_sources_table_search_and_sort(analysed):
    client, _ = analysed
    page = client.get("/devices?tab=external").text
    assert "External sources" in page and "203.0.113.10" in page and "testmynids.org" in page
    assert 'list="ext-q-list"' in page and '<option value="testmynids.org">' in page
    found = client.get("/devices?tab=external&ext_q=testmynids").text.split('id="external-table"', 1)[1]
    assert "203.0.113.10" in found and "198.51.100.7" not in found
    table = lambda url: client.get(url).text.split('id="external-table"', 1)[1]
    asc = table("/devices?tab=external&sort=alerts&dir=asc")
    assert asc.index("203.0.113.10") < asc.index("198.51.100.7")
    desc = table("/devices?tab=external&sort=alerts&dir=desc")
    assert desc.index("198.51.100.7") < desc.index("203.0.113.10")
    assert client.get("/devices?sort=ip;DROP TABLE devices&dir=asc").status_code == 200   # unknown key ignored


def test_alerts_sort_whitelist_and_search_lists(analysed):
    client, conn = analysed
    table = lambda url: client.get(url).text.split('id="alerts-table"', 1)[1]
    row = lambda signature: 'data-alert="%d"' % conn.execute("SELECT id FROM alerts WHERE signature = ?",
                                                             (signature,)).fetchone()[0]
    beacon, plain = row("TEST Malware C2 beacon"), row("TEST alert without metadata")
    asc = table("/alerts?sort=severity&dir=asc")
    assert asc.index(beacon) < asc.index(plain)
    desc = table("/alerts?sort=severity&dir=desc")
    assert desc.index(plain) < desc.index(beacon)
    page = client.get("/alerts?tab=alerts").text
    assert client.get("/alerts?sort=1;DROP TABLE alerts").status_code == 200
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 4
    assert 'list="f-src-list"' in page and '<option value="192.168.100.60">' in page
    assert 'data-key="severity"' in page and 'id="alerts-table" data-server-sort' in page


def test_alert_tick_filters_combine_values(analysed):
    client, _ = analysed
    count = lambda url: int(client.get(url).text.split("Alert table", 1)[1].split("(", 1)[1].split(" matching")[0])
    assert count("/alerts?priority=1") == 2
    assert count("/alerts?priority=1&priority=3") == 3                          # any ticked value
    assert count("/alerts?priority=9&direction=nowhere") == 4                    # values outside the lists are ignored
    assert count("/alerts?sig_severity=Critical") == 4          # sig_severity no longer filters the table
    page = client.get("/alerts?priority=1&priority=3").text
    assert '<details class="filter-frame" open>' in page and "2 active" not in page and "1 active" in page
    assert 'name="priority" value="3" checked' in page and 'name="priority" value="2" checked' not in page
    assert page_qs({"priority": ["1", "3"], "page": "2"}) == "priority=1&priority=3"           # paging keeps ticks


def _matching(client, url: str) -> int:
    return int(client.get(url).text.split("Alert table", 1)[1].split("(", 1)[1].split(" matching")[0])


def test_alert_ip_filters_exact_prefix_and_cidr(analysed):
    client, conn = analysed
    for i, ip in enumerate(("10.0.0.1", "10.0.0.10"), start=1):
        conn.execute("INSERT INTO alerts(analysis_id, ts, src_ip, src_port, dest_ip, dest_port, proto, sid, priority, raw_json) "
                     "VALUES (1, '2025-10-09T10:20:00.000000+0000', ?, 1, '10.0.0.9', 2, 'TCP', ?, 1, '{}')",
                     (ip, 9000 + i))
    conn.commit()
    assert _matching(client, "/alerts?src_ip=10.0.0.1") == 1          # exact; 10.0.0.10 must not match
    assert _matching(client, "/alerts?src_ip=10.0.0.") == 2           # partial prefix
    assert _matching(client, "/alerts?src_ip=10.0.0.0%2F24") == 2     # CIDR covers both


def test_alert_port_and_time_range_filters(analysed):
    client, _ = analysed
    assert _matching(client, "/alerts?port=80") == 2                   # src_port on one row, dest_port on another
    assert _matching(client, "/alerts?ts_from=2025-10-09T10:15&ts_to=2025-10-09T10:15") == 1  # to-minute is inclusive
    assert _matching(client, "/alerts?ts_from=2025-10-09T10:15") == 2


def test_alert_invalid_typed_filters_are_ignored(analysed):
    client, _ = analysed
    page = client.get("/alerts?sid=abc").text
    assert _matching(client, "/alerts?sid=abc") == 4                   # invalid sid dropped, all rows returned
    assert "Ignored" in page and "SID &#34;abc&#34;" in page
    assert "1 active" not in page
    page = client.get("/alerts?port=notaport").text
    assert _matching(client, "/alerts?port=notaport") == 4
    assert "Ignored" in page and "Port &#34;notaport&#34;" in page
    assert "1 active" not in page


def test_alert_proto_tick_and_filter_chips(analysed):
    client, conn = analysed
    conn.execute("INSERT INTO alerts(analysis_id, ts, src_ip, src_port, dest_ip, dest_port, proto, sid, priority, raw_json) "
                 "VALUES (1, '2025-10-09T10:20:00.000000+0000', '10.0.0.1', 1, '10.0.0.2', 2, 'UDP', 9001, 1, '{}')")
    conn.commit()
    assert _matching(client, "/alerts?proto=UDP") == 1
    assert _matching(client, "/alerts?proto=TCP") == 4
    page = client.get("/alerts?proto=TCP&proto=UDP&sort=time&dir=desc").text
    assert 'aria-label="Remove filter Proto: TCP"' in page
    assert 'aria-label="Remove filter Proto: UDP"' in page
    tcp_href = re.search(r'<a class="badge info" href="([^"]+)" aria-label="Remove filter Proto: TCP"', page).group(1)
    assert "sort=time" in tcp_href and "proto=UDP" in tcp_href and "proto=TCP" not in tcp_href


def test_alert_filters_resist_sql_injection(analysed):
    client, conn = analysed
    total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    url = "/alerts?src_ip=1%27%20OR%20%271%27%3D%271"                  # src_ip=1' OR '1'='1
    page = client.get(url).text
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == total
    assert _matching(client, url) == total                              # dropped as invalid, all rows returned
    assert "Ignored" in page


@pytest.mark.parametrize("query", ["sid=%C2%B2", f"sid={'9' * 30}", "port=%C2%B2", f"port={'9' * 5000}",
                                   "ts_to=9999-12-31T23:59"])
def test_alert_odd_filter_values_are_ignored_not_a_crash(analysed, query):
    client, _ = analysed
    response = client.get(f"/alerts?{query}")
    assert response.status_code == 200 and "Ignored" in response.text
    assert _matching(client, f"/alerts?{query}") == 4


def test_alert_time_filter_pads_short_dates(analysed):
    client, _ = analysed
    assert _matching(client, "/alerts?ts_from=2025-10-9T10:15") == _matching(client, "/alerts?ts_from=2025-10-09T10:15")


def test_alerts_per_minutes_and_top_devices(analysed):
    client, conn = analysed
    rows = client.get("/api/analyses/1/alert-series?minutes=60").json()
    assert sum(r["alerts"] for r in rows) == conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    page = client.get("/alerts?tab=overview").text
    assert 'id="alerts-chart"' in page and "Top 5 devices by alerts" in page
    top = top_devices(conn, 1)
    assert top and all(t["total"] >= t["sent"] and t["total"] >= t["received"] for t in top)
    assert [t["total"] for t in top] == sorted((t["total"] for t in top), reverse=True)


def test_column_heads_get_their_meaning_as_tooltips(analysed):
    client, _ = analysed
    page = client.get("/alerts?tab=alerts").text
    assert "Suricata rule priority as severity" in page and 'th:not([title])' in page
    assert 'class="band high">High' in page
    head = page.split('id="alerts-table"', 1)[1].split("</thead>", 1)[0]
    assert re.findall(r'data-key="([^"]+)"', head) == \
        ["id", "time", "signature", "src", "dest", "proto", "class", "severity"]
    heads = set(re.findall(r"<th[^>]*>([^<{]+)</th>", page + client.get("/alerts?tab=overview").text))
    assert heads and heads <= set(COLUMN_HELP), heads - set(COLUMN_HELP)     # every alerts-page column is explained


def test_traffic_api_bin_validation(analysed):
    client, _ = analysed
    data = client.get("/api/analyses/1/traffic?seconds=7").json()
    assert data["seconds"] == 10 and data["raised"] is True
    data = client.get("/api/analyses/1/traffic?seconds=4").json()
    assert data["seconds"] == 5 and data["raised"] is True
    assert client.get("/api/analyses/1/traffic?seconds=0").status_code == 422
    assert client.get("/api/analyses/1/traffic?seconds=3600001").status_code == 422
    data = client.get("/api/analyses/1/traffic?seconds=5").json()
    assert data["points"]
    assert "default_seconds" in client.get("/api/analyses/1/traffic").json()


def test_alert_series_minutes_limits(analysed):
    client, _ = analysed
    assert client.get("/api/analyses/1/alert-series?minutes=60000").status_code == 200
    assert client.get("/api/analyses/1/alert-series?minutes=60001").status_code == 422


def test_bin_settings_replace_inline_controls(analysed):
    client, _ = analysed
    home = client.get("/").text
    assert "/static/js/binsettings.js" in home
    assert 'id="traffic-bin"' not in home
    assert "js-bin-form" not in client.get("/alerts?tab=alerts").text


def test_home_shows_traffic_volume_not_alert_trend(analysed):
    client, _ = analysed
    page = client.get("/").text
    assert "Traffic Volume" in page
    assert "Traffic Rate" not in page
    assert "Alert trend" not in page
    assert 'id="alerts-time-chart"' in page and "Alerts over time" in page


def test_traffic_volume_has_no_ingress_egress(analysed):
    client, _ = analysed
    for path in ("/", "/network"):
        page = client.get(path).text
        assert "Traffic Volume" in page
        assert "traffic-mode-ie" not in page
        assert "Ingress-Egress" not in page


def test_network_shows_traffic_volume_and_shared_chart(analysed):
    client, _ = analysed
    page = client.get("/network").text
    assert "Traffic Volume" in page
    assert "/static/js/traffic.js" in page
    js = client.get("/static/js/traffic.js")
    assert js.status_code == 200
    assert "trafficChart" in js.text


def test_time_charts_load_chartscroll_and_view(analysed):
    client, _ = analysed
    for path in ("/network", "/alerts?tab=overview"):
        page = client.get(path).text
        assert "/static/js/chartscroll.js" in page
        assert 'class="chart-view"' in page


def test_format_total_bytes(analysed):
    assert format_total(999, 0, "byte") == ("999 B", "Total bytes")
    assert format_total(7773808617, 0, "byte") == ("7.77 GB", "Total bytes")
    assert format_total(12500, 0, "byte") == ("12.5 KB", "Total bytes")


def test_format_total_bits_and_packets():
    assert format_total(1000, 0, "bit") == ("8.00 kb", "Total bits")
    assert format_total(0, 12345, "packet") == ("12,345 pkt", "Total packets")


def test_home_shows_total_traffic_not_alert_groups(analysed):
    client, _ = analysed
    page = client.get("/").text
    stats = page.split('id="home-stats"', 1)[1].split('class="home-split', 1)[0]
    assert ">Events<" in stats and ">Alerts<" in stats
    assert re.search(r'\d (B|KB|MB|GB)</div><div class="label">Traffic<', stats)
    assert "Alert groups" not in page


def test_traffic_series_raised_and_needs_reanalysis(tmp_path):
    from netseer.src.api.routers.alerts import traffic_series
    path = tmp_path / "t.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'processing', 'x')")
    lo, hi = 1000000, 1000000 + 2500 * 5          # 2501 buckets of 5 s
    for second in (lo, hi):
        conn.execute("INSERT INTO traffic_stats(analysis_id, second) VALUES (1, ?)", (second,))
    series = traffic_series(conn, 1, 5)
    assert series["raised"] is True and len(series["points"]) <= 2500
    conn.execute("DELETE FROM traffic_stats")
    conn.execute("INSERT INTO packet_stats(analysis_id, minute, packets, bytes) VALUES (1, '2026-10-21T10:00', 1, 1)")
    assert traffic_series(conn, 1)["needs_reanalysis"] is True
    conn.close()


def test_traffic_series_with_alerts_counts_every_alert(tmp_path):
    from datetime import datetime, timezone
    from netseer.src.api.routers.alerts import traffic_series
    path = tmp_path / "t.db"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'done', 'x')")
    base = 1_800_000_000                                   # 2027-01-15 UTC, whole minute
    for second in (base, base + 120):
        conn.execute("INSERT INTO traffic_stats(analysis_id, second) VALUES (1, ?)", (second,))
    stamps = [base - 600, base + 5, base + 6, base + 120, base + 900]     # one before, one after the traffic bins
    for t in stamps:
        iso = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")
        conn.execute("INSERT INTO alerts(analysis_id, ts, raw_json) VALUES (1, ?, '{}')", (iso,))
    plain = traffic_series(conn, 1)
    assert all("alerts" not in p for p in plain["points"])
    series = traffic_series(conn, 1, with_alerts=True)
    assert sum(p["alerts"] for p in series["points"]) == len(stamps)
    assert len(series["points"]) <= 2500 and len(series["points"]) > len(plain["points"])
    assert series["points"][0]["alerts"] == 1 and series["points"][-1]["alerts"] == 1
    conn.close()


def test_traffic_api_alerts_parameter(analysed):
    client, conn = analysed
    conn.execute("INSERT INTO traffic_stats(analysis_id, second) VALUES (1, 1000000)")
    conn.commit()
    assert all("alerts" in p for p in client.get("/api/analyses/1/traffic?alerts=1").json()["points"])
    assert all("alerts" not in p for p in client.get("/api/analyses/1/traffic").json()["points"])


def test_data_unit_setting_persists_and_invalid_refused(analysed):
    client, conn = analysed
    form = {"csrf_token": csrf(client, "/settings"), "max_upload_mb": "2048", "live_interval_s": "30", "retention_days": "90",
            "inside_rules": "on", "lan_cidrs": "192.168.100.0/24", "data_unit": "packet"}
    assert client.post("/settings/config", data=form).status_code == 303
    stored = lambda: json.loads(conn.execute("SELECT value FROM settings WHERE key = 'data_unit'").fetchone()[0])
    assert stored() == "packet"
    form["data_unit"] = "bananas"
    client.post("/settings/config", data=form)
    assert stored() == "packet"


def test_protocols_api(analysed):
    client, conn = analysed
    data = client.get("/api/analyses/1/protocols").json()
    assert data["proto"] and data["app"]
    for item in data["proto"] + data["app"]:
        for key in ("name", "flows", "packets", "bytes"):
            assert key in item
    total = conn.execute("SELECT SUM(bytes) FROM proto_stats WHERE analysis_id = 1 AND ip = '' AND kind = 'proto'") \
        .fetchone()[0]
    assert sum(r["bytes"] for r in data["proto"]) == total
    assert client.get("/api/analyses/1/protocols?ip=192.168.100.24").json()["proto"]
    assert client.get("/api/analyses/1/protocols?ip=203.0.113.99").json() == {"proto": [], "app": [], "port": []}
    assert client.get("/api/analyses/999/protocols").status_code == 404


def test_protocols_port_api(analysed):
    client, conn = analysed
    conn.execute("DELETE FROM proto_stats WHERE analysis_id = 1 AND kind = 'port'")
    for i in range(9):
        conn.execute("INSERT INTO proto_stats(analysis_id, ip, kind, name, flows, packets, bytes) "
                     "VALUES (1, '', 'port', ?, ?, ?, ?)",
                     (f"P{i}", i + 1, (i + 1) * 10, (i + 1) * 100))
    conn.commit()
    data = client.get("/api/analyses/1/protocols").json()["port"]
    assert [r["name"] for r in data] == ["P8", "P7", "P6", "P5", "P4", "P3", "P2", "Other (2 ports)"]
    assert (data[-1]["flows"], data[-1]["packets"], data[-1]["bytes"]) == (3, 30, 300)
    assert client.get("/api/analyses/1/protocols?ip=192.168.100.24").json()["port"] == []


def test_protocols_port_api_packet_rank(analysed):
    client, conn = analysed
    conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('data_unit', ?)", (json.dumps("packet"),))
    conn.execute("DELETE FROM proto_stats WHERE analysis_id = 1 AND kind = 'port'")
    # P0 has the most bytes but the fewest packets: packet ranking folds it into "Other".
    conn.executemany("INSERT INTO proto_stats(analysis_id, ip, kind, name, flows, packets, bytes) "
                     "VALUES (1, '', 'port', ?, 1, ?, ?)",
                     [("P0", 10, 9999)] + [(f"P{i}", (i + 1) * 10, i + 1) for i in range(1, 9)])
    conn.commit()
    data = client.get("/api/analyses/1/protocols").json()["port"]
    assert [r["name"] for r in data] == ["P8", "P7", "P6", "P5", "P4", "P3", "P2", "Other (2 ports)"]
    assert (data[-1]["flows"], data[-1]["packets"], data[-1]["bytes"]) == (2, 30, 10001)


def test_protocols_port_api_exactly_seven(analysed):
    client, conn = analysed
    conn.execute("DELETE FROM proto_stats WHERE analysis_id = 1 AND kind = 'port'")
    conn.executemany("INSERT INTO proto_stats(analysis_id, ip, kind, name, flows, packets, bytes) "
                     "VALUES (1, '', 'port', ?, 1, ?, ?)", [(f"P{i}", i, i) for i in range(7)])
    conn.commit()
    data = client.get("/api/analyses/1/protocols").json()["port"]
    assert len(data) == 7 and not any(r["name"].startswith("Other") for r in data)


def test_protocols_port_api_none(analysed):
    client, conn = analysed
    conn.execute("DELETE FROM proto_stats WHERE analysis_id = 1 AND kind = 'port'")
    conn.commit()
    assert client.get("/api/analyses/1/protocols").json()["port"] == []


def test_randomised_mac_noted_in_type(analysed):
    client, conn = analysed
    conn.execute("UPDATE devices SET mac = 'b2:18:57:dc:ab:20' WHERE analysis_id = 1 AND ip = '192.168.100.50'")
    conn.execute("UPDATE devices SET mac = '00:50:56:00:00:01' WHERE analysis_id = 1 AND ip = '192.168.100.60'")
    conn.commit()
    page = client.get("/devices?tab=devices").text
    assert "Randomized MAC" in page
    assert page.count("Randomized MAC") == 2      # table cell plus the one device's popup


def test_is_randomised():
    assert oui.is_randomised("b2:18:57:dc:ab:20") is True
    assert oui.is_randomised("00:50:56:00:00:01") is False
    assert oui.is_randomised(None) is False
    assert oui.is_randomised("zz") is False


def test_devices_table_has_data_column(analysed):
    client, _ = analysed
    page = client.get("/devices?tab=devices").text
    head = page.split('id="devices-table"', 1)[1].split("</thead>", 1)[0]
    assert ">Data</th>" in head
    assert "/static/js/protopies.js" in page
    assert 'class="device-protos"' in page
    assert 'id="devices-rows" data-live' in page


def test_network_has_protocol_bars(analysed):
    client, _ = analysed
    page = client.get("/network").text
    assert 'id="network-protos"' in page
    assert "/static/js/protopies.js" in page
    assert (page.index("Traffic Source</h2>") < page.index('id="network-protos"')
            < page.index("Traffic Volume"))


def _clickable_rows(page: str) -> list[str]:
    internal = page.split('id="devices-table"', 1)[1].split("</table>", 1)[0]
    return re.findall(r'<tr class="clickable"[^>]*>.*?</tr>', internal, re.S)


def test_devices_grouped_by_mac(analysed):
    client, conn = analysed
    conn.execute("UPDATE devices SET mac = '00:50:56:00:00:01' WHERE analysis_id = 1 "
                 "AND ip IN ('192.168.100.50', '192.168.100.60')")
    conn.commit()
    page = client.get("/devices?tab=devices").text
    rows = _clickable_rows(page)
    assert len(rows) == conn.execute("SELECT COUNT(*) FROM devices WHERE analysis_id = 1").fetchone()[0] - 1
    grouped = [r for r in rows if "192.168.100.50" in r and "192.168.100.60" in r]
    assert len(grouped) == 1
    ids = _device_ids(conn)
    for ip in ("192.168.100.50", "192.168.100.60"):
        assert f'id="device-popup-{ids[ip]}"' in page
    assert page.count("Same MAC") == 2


def _service_cells(client, conn, services: list[dict]) -> list[list[str]]:
    """Badges of 192.168.100.24 in the table, the attribution modal and its pop-up, plus the "not shown" note."""
    conn.execute("UPDATE devices SET services_json = '[]' WHERE analysis_id = 1")
    conn.execute("UPDATE devices SET services_json = ? WHERE analysis_id = 1 AND ip = '192.168.100.24'",
                 (json.dumps(services),))
    conn.commit()
    cells = [c for c in re.findall(r"<td>(.*?)</td>", client.get("/devices?tab=devices").text, re.S) if 'class="badge">21/tcp' in c]
    return [re.findall(r'<span class="badge">(.*?)</span>', c) + re.findall(r"[\d,]+ more not shown", c) for c in cells]


def test_long_service_list_is_capped_with_identified_first(analysed):
    services = [{"port": 21, "proto": "tcp", "app": "ftp"}, {"port": 22, "proto": "tcp", "app": None},
                {"port": 23, "proto": "tcp", "app": "failed"}, {"port": 24, "proto": "tcp", "app": "ftp-data"}]
    services += [{"port": p, "proto": "tcp", "app": "failed"} for p in range(1000, 5000)]
    services.append({"port": 60000, "proto": "tcp", "app": "http"})
    cells = _service_cells(*analysed, services)
    assert len(cells) == 3
    for cell in cells:
        assert cell[:5] == ["21/tcp ftp", "60000/tcp http", "24/tcp ftp-data", "23/tcp failed", "1000/tcp failed"]
        assert len(cell) == 51 and cell[-1] == "3,955 more not shown"


def test_service_list_of_fifty_is_unchanged(analysed):
    services = [{"port": p, "proto": "tcp", "app": "http" if p == 70 else None} for p in range(21, 71)]
    cells = _service_cells(*analysed, services)
    assert len(cells) == 3
    for cell in cells:
        assert cell == [f"{p}/tcp" for p in range(21, 70)] + ["70/tcp http"]


def test_router_mac_not_grouped(analysed):
    client, conn = analysed
    conn.execute("UPDATE devices SET mac = '00:50:56:00:00:01' WHERE analysis_id = 1 "
                 "AND ip IN ('192.168.100.1', '192.168.100.50', '192.168.100.60')")
    conn.commit()
    rows = _clickable_rows(client.get("/devices?tab=devices").text)
    assert len(rows) == conn.execute("SELECT COUNT(*) FROM devices WHERE analysis_id = 1").fetchone()[0]


def test_group_type_change_applies_to_all(analysed):
    client, conn = analysed
    conn.execute("UPDATE devices SET mac = '00:50:56:00:00:01' WHERE analysis_id = 1 "
                 "AND ip IN ('192.168.100.50', '192.168.100.60')")
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (2, 'Other', 'offline', 'processing', 'x')")
    conn.execute("INSERT INTO devices(analysis_id, ip, mac, type) VALUES (2, '10.0.0.9', '00:50:56:00:00:02', 'unknown')")
    conn.commit()
    ids = _device_ids(conn)
    other = conn.execute("SELECT id FROM devices WHERE analysis_id = 2").fetchone()[0]
    token = csrf(client, "/devices")
    r = client.post(f"/devices/{ids['192.168.100.50']}/type",
                    data={"csrf_token": token, "type": "guest",
                          "also": [str(ids['192.168.100.60']), str(other)]})
    assert r.status_code == 303
    types = {row["ip"]: row["type"] for row in conn.execute("SELECT ip, type FROM devices WHERE analysis_id = 1")}
    assert types["192.168.100.50"] == "guest" and types["192.168.100.60"] == "guest"
    assert conn.execute("SELECT type FROM devices WHERE id = ?", (other,)).fetchone()[0] == "unknown"


def test_devices_page_without_selected_analysis(analysed):
    client, _ = analysed
    client.cookies.delete("netseer_analysis")
    for url in ("/devices", "/devices?tab=devices"):
        assert client.get(url).status_code == 200


def test_devices_tabs_show_one_section_each(analysed):
    client, conn = analysed
    marks = {"devices": 'id="devices-table"', "map": 'id="netmap"', "networks": 'id="networks-table"',
             "external": 'id="external-table"'}
    for tab, mark in marks.items():
        page = client.get(f"/devices?tab={tab}").text
        assert [m for m in marks.values() if m in page] == [mark]
        assert 'aria-current="page"' in page
    assert marks["devices"] in client.get("/devices?tab=devices").text and marks["map"] in client.get("/devices?tab=bogus").text
    assert "cytoscape" in client.get("/devices?tab=map").text and "cytoscape" not in client.get("/devices?tab=devices").text
    n_dev = len(_clickable_rows(client.get("/devices?tab=devices").text))
    n_ext = conn.execute("SELECT COUNT(*) FROM external_hosts WHERE analysis_id = 1").fetchone()[0]
    nav = client.get("/devices?tab=external&ext_q=testmynids").text.split('id="page-tabs"', 1)[1].split("</nav>", 1)[0]
    assert f'Devices <span class="muted">{n_dev}</span>' in nav
    assert f'External sources <span class="muted">{n_ext}</span>' in nav     # all external IPs, not the filtered count
    assert 'Networks <span class="muted">' in nav


def test_devices_services_one_line_with_more(analysed):
    client, conn = analysed
    conn.execute("UPDATE devices SET services_json = ? WHERE analysis_id = 1 AND ip = '192.168.100.24'",
                 (json.dumps([{"port": p, "proto": "tcp", "app": None} for p in (21, 22, 23, 24)]),))
    conn.commit()
    row = next(r for r in _clickable_rows(client.get("/devices?tab=devices").text) if "192.168.100.24" in r)
    cell = re.search(r'<div style="white-space:nowrap">(.*?)</div></td>', row, re.S).group(1)
    assert cell.count('class="badge"') == 4 and "+2 more" in cell
    assert cell.index("22/tcp") < cell.index("+2 more") < cell.index("23/tcp")


def test_external_filters_keep_tab(analysed):
    client, conn = analysed
    page = client.get("/devices?tab=external&ext_q=203").text
    assert '<input type="hidden" name="tab" value="external">' in page and 'href="/devices?tab=external"' in page
    for i in range(40):
        conn.execute("INSERT INTO external_hosts(analysis_id, ip) VALUES (1, ?)", (f"198.18.0.{i}",))
    conn.commit()
    page = client.get("/devices?tab=external&sort=ip&dir=asc").text
    assert "?tab=external&amp;sort=ip&amp;dir=asc&page=2" in page


def test_attribution_modal_on_every_tab(analysed):
    client, _ = analysed
    for tab in ("devices", "map", "networks", "external"):
        page = client.get(f"/devices?tab={tab}").text
        assert 'id="attribution-modal"' in page and 'id="open-attribution"' in page
        assert ('class="modal-backdrop open" id="attribution-modal"' in page) == (tab == "devices")   # opens itself once


def test_map_is_the_default_tab_and_does_not_open_the_pop_up(analysed):
    client, _ = analysed
    page = client.get("/devices").text
    assert 'id="netmap"' in page and 'class="modal-backdrop open"' not in page
    assert 'class="modal-backdrop open"' in client.get("/devices?tab=devices").text
