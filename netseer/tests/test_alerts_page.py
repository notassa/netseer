"""Alerts overview charts: the top targeted ports bar chart and its page markup."""

from __future__ import annotations

import re
from datetime import timedelta

from netseer.src.api.routers.alerts import rarest_signatures, top_ports
from netseer.src.database import db
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture
from netseer.tests.test_contextor import T0, add_alert, conn  # noqa: F401 - fixture


def add_port(conn, port: int, proto: str = "TCP", n: int = 1, analysis_id: int = 1) -> None:
    """Insert `n` alerts for one (proto, port) pair."""
    for _ in range(n):
        add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1000, dest_port=port, proto=proto,
                  analysis_id=analysis_id)


def test_top_ports(conn):  # noqa: F811
    for proto, port, n in [("TCP", 80, 5), ("TCP", 443, 4), ("UDP", 443, 4), ("TCP", 53, 3), ("UDP", 53, 3),
                           ("TCP", 21, 2), ("TCP", 22, 2), ("TCP", 25, 1), ("TCP", 110, 1), ("TCP", 8080, 1),
                           ("UDP", 123, 1), ("UDP", 500, 1)]:
        add_port(conn, port, proto, n)
    for _ in range(3):                                    # ICMP has no port: skipped
        add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=2000, dest_port=None, proto="ICMP")
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'b', 'offline', 'done', 'x')")
    add_port(conn, 80, "TCP", n=99, analysis_id=2)         # another analysis: not counted

    rows = top_ports(conn, 1)
    assert [p["label"] for p in rows] == ["TCP 80", "TCP 443", "UDP 443", "TCP 53", "UDP 53", "TCP 21", "TCP 22",
                                          "TCP 25", "TCP 110", "TCP 8080"]          # 12 ports → 10, by count then proto/port
    assert [p["count"] for p in rows] == [5, 4, 4, 3, 3, 2, 2, 1, 1, 1]
    assert top_ports(conn, 3) == []                        # analysis with no alerts


def test_alerts_page_shows_top_ports(admin_client):  # noqa: F811
    c = db.connect(admin_client.app.state.db_path)
    c.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
    add_alert(c, 0, "203.0.113.9", "10.0.0.5", sid=1, dest_port=6881, proto="TCP")
    admin_client.cookies.set("netseer_analysis", "1")
    assert "Top targeted ports" in admin_client.get("/alerts?tab=overview").text
    c.close()


def test_rarest_signatures(conn):  # noqa: F811
    plan = {100: 1, 101: 1, 102: 2, 103: 2, 104: 3, 105: 4, 106: 5, 107: 6,
            108: 7, 109: 8, 110: 9, 111: 10}
    for sid, n in plan.items():
        for i in range(n):
            add_alert(conn, float(i), "203.0.113.9", "10.0.0.5", sid=sid)
    rows = rarest_signatures(conn, 1)
    assert [r["sid"] for r in rows] == [100, 101, 102, 103, 104, 105, 106, 107, 108, 109]  # 12 SIDs → 10
    assert [r["n"] for r in rows] == [1, 1, 2, 2, 3, 4, 5, 6, 7, 8]
    assert rows[0]["signature"] == "Signature 100"


def test_rarest_signatures_last_seen_is_latest(conn):  # noqa: F811
    for minute in (0, 9, 4):
        add_alert(conn, minute, "203.0.113.9", "10.0.0.5", sid=77)
    (row,) = rarest_signatures(conn, 1)
    assert row["n"] == 3
    assert row["last_seen"] == (T0 + timedelta(minutes=9)).isoformat()


def test_rarest_signatures_scopes_to_analysis_and_skips_null_sid(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=500)
    add_alert(conn, 1, "203.0.113.9", "10.0.0.5", sid=None)          # NULL sid: skipped
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'b', 'offline', 'done', 'x')")
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=600, analysis_id=2)  # another analysis: not counted
    assert [r["sid"] for r in rarest_signatures(conn, 1)] == [500]
    assert rarest_signatures(conn, 3) == []                           # analysis with no alerts


def test_alerts_page_shows_rarest_signatures(admin_client):  # noqa: F811
    c = db.connect(admin_client.app.state.db_path)
    c.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
    add_alert(c, 0, "203.0.113.9", "10.0.0.5", sid=2100498, dest_port=6881, proto="TCP")
    admin_client.cookies.set("netseer_analysis", "1")
    html = admin_client.get("/alerts?tab=overview").text
    assert "Rarest signatures" in html
    assert "/alerts?sid=2100498" in html
    c.close()


def _seed(admin_client):
    c = db.connect(admin_client.app.state.db_path)
    c.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
    add_alert(c, 0, "203.0.113.9", "10.0.0.5", sid=2100498, dest_port=6881, proto="TCP")
    add_alert(c, 1, "203.0.113.9", "10.0.0.5", sid=2100499, dest_port=80, proto="TCP")
    admin_client.cookies.set("netseer_analysis", "1")
    return c


def test_default_tab_has_table_no_charts_and_overview_the_reverse(admin_client):  # noqa: F811
    c = _seed(admin_client)
    page = admin_client.get("/alerts?tab=alerts").text
    assert 'id="alerts-table"' in page and 'id="alerts-rows"' in page
    assert 'id="alerts-chart"' not in page and 'id="alerts-mix-data"' not in page
    ov = admin_client.get("/alerts?tab=overview").text
    assert 'id="alerts-chart"' in ov and 'id="alerts-mix-data"' in ov and "Top targeted ports" in ov
    assert 'id="alerts-table"' not in ov and 'id="alert-modal"' not in ov
    assert 'id="alerts-table"' in admin_client.get("/alerts?tab=bogus&src_ip=203.0.113.9").text
    c.close()


def test_signature_column_after_time_and_sortable(admin_client):  # noqa: F811
    c = _seed(admin_client)
    page = admin_client.get("/alerts?tab=alerts").text
    head = page.split('id="alerts-table"', 1)[1].split("</thead>", 1)[0]
    assert re.findall(r'data-key="([^"]+)"', head) == \
        ["id", "time", "signature", "src", "dest", "proto", "class", "severity"]
    first = lambda url: admin_client.get(url).text.split('id="alerts-rows"', 1)[1].split("<tr", 2)[1]
    assert "Signature 2100498" in first("/alerts?sort=signature&dir=asc")
    assert "Signature 2100499" in first("/alerts?sort=signature&dir=desc")
    c.close()


def test_tab_is_not_a_filter_or_chip(admin_client):  # noqa: F811
    c = _seed(admin_client)
    page = admin_client.get("/alerts?tab=alerts&sid=2100498").text
    assert page.count('aria-label="Remove filter') == 1                      # only the SID chip
    assert "Remove filter Tab" not in page and "(1 matching)" in page
    c.close()


def test_plain_alerts_opens_overview_and_filtered_links_the_table(admin_client):  # noqa: F811
    c = _seed(admin_client)
    plain = admin_client.get("/alerts").text
    assert 'id="alerts-chart"' in plain and 'id="alerts-table"' not in plain
    assert 'href="/alerts" aria-current="page">Overview' in plain
    assert 'id="alerts-table"' in admin_client.get("/alerts?src_ip=203.0.113.9").text
    c.close()


def test_removing_the_last_chip_stays_on_the_table(admin_client):  # noqa: F811
    c = _seed(admin_client)
    page = admin_client.get("/alerts?sid=2100498").text
    href = re.search(r'href="([^"]+)" aria-label="Remove filter', page).group(1)
    assert 'id="alerts-table"' in admin_client.get(href).text
    c.close()
