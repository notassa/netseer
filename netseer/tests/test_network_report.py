"""Network report: the Home PDF export route and its download link."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from netseer.ai.guidance import ALERTS_REVIEW, EVIDENCE_LIMIT
from netseer.src.api import network_report
from netseer.src.database import db
from netseer.src.engine.acp import run_acp
from netseer.tests.test_auth import admin_client, csrf  # noqa: F401 - fixture
from netseer.tests.test_scorer import worked_example

T0 = datetime(2026, 10, 21, 9, 0, tzinfo=timezone.utc)


@pytest.fixture()
def report_client(admin_client):  # noqa: F811
    """Admin signed in; analysis 1 populated (scored), analysis 2 empty."""
    conn = db.connect(admin_client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at, n_events) "
                 "VALUES (1, 'Populated', 'offline', 'done', 'x', 100)")
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at, n_events) "
                 "VALUES (2, 'Empty', 'offline', 'done', 'x', 0)")
    conn.execute("INSERT INTO settings(key, value) VALUES ('lan_cidrs', ?)", (json.dumps(["10.0.0.0/24"]),))
    worked_example(conn)
    run_acp(conn, 1)
    for minute, packets, nbytes in ((0, 5, 100), (1, 8, 200), (3, 12, 300), (4, 2, 50)):
        ts = (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M")
        conn.execute("INSERT INTO packet_stats(analysis_id, minute, packets, bytes) VALUES (1, ?, ?, ?)",
                     (ts, packets, nbytes))
    for kind, name, nbytes in (("proto", "TCP", 500), ("proto", "UDP", 100),
                               ("app", "http", 300), ("app", "dns", 80)):
        conn.execute("INSERT INTO proto_stats(analysis_id, ip, kind, name, flows, packets, bytes) "
                     "VALUES (1, '', ?, ?, 1, 1, ?)", (kind, name, nbytes))
    conn.execute("INSERT INTO analysis_info(analysis_id, kind, level, title, detail_json, created_at) "
                 "VALUES (1, 'capture', 'info', '1 file, 25 packets', ?, 'x')",
                 (json.dumps({"files": [{"name": "a.pcap", "start": 1750000000.0, "end": 1750000060.0}]}),))
    for title in ("a.pcap: truncated", "a capture file may be missing"):
        conn.execute("INSERT INTO analysis_info(analysis_id, kind, level, title, detail_json, created_at) "
                     "VALUES (1, 'capture', 'warning', ?, '{}', 'x')", (title,))
    yield admin_client, conn
    conn.close()


def test_report_headers(report_client):
    client, _ = report_client
    r = client.get("/api/analyses/1/report.pdf")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"] == 'attachment; filename="analysis-1.pdf"'
    assert r.headers["cache-control"] == "private, no-store"
    assert isinstance(r.content, bytes) and r.content


def test_report_requires_auth(report_client):
    client, _ = report_client
    client.post("/logout", data={"csrf_token": csrf(client, "/settings")})
    r = client.get("/api/analyses/1/report.pdf")
    assert r.status_code == 401
    assert r.json()["detail"] == "Not signed in."


def test_home_link_only_when_selected(report_client):
    client, _ = report_client
    assert "report.pdf" not in client.get("/").text           # no analysis selected yet
    client.cookies.set("netseer_analysis", "1")
    page = client.get("/")
    assert page.status_code == 200
    assert 'href="/api/analyses/1/report.pdf"' in page.text
    assert "Generate PDF Report" in page.text


def test_populated_and_empty_pdfs(report_client):
    client, _ = report_client
    full = client.get("/api/analyses/1/report.pdf")
    assert full.status_code == 200 and full.headers["content-type"] == "application/pdf"
    assert full.content.startswith(b"%PDF-1.4\n")
    for expected in (b"(Analysis  Populated)", b"(Alerts across 5 destination addresses)", b"(Traffic Volume)",
                     b"(Application Protocol)", b"(http)", b"(N/A)"):
        assert expected in full.content
    empty = client.get("/api/analyses/2/report.pdf")
    assert empty.status_code == 200 and empty.headers["content-type"] == "application/pdf"
    assert b"(No traffic data for this period.)" in empty.content
    assert b"(No cases recorded for this period.)" in empty.content


def test_stale_404(report_client):
    client, _ = report_client
    r = client.get("/api/analyses/9999/report.pdf")
    assert r.status_code == 404
    assert r.json()["detail"] == "No such analysis."


def test_report_first_check_and_evidence_limit(report_client):
    client, conn = report_client
    case_id = conn.execute(
        "SELECT id FROM cases WHERE analysis_id = 1 AND band != 'Note' "
        "ORDER BY score DESC, first_seen, id LIMIT 1").fetchone()[0]
    full = client.get("/api/analyses/1/report.pdf")
    assert (f"(First check: Case #{case_id}. Open the selected case in NetSeer and "
            f"review its linked alerts.)").encode() in full.content
    assert f"({EVIDENCE_LIMIT})".encode() in full.content
    empty = client.get("/api/analyses/2/report.pdf")
    assert b"First check:" not in empty.content
    assert EVIDENCE_LIMIT.encode() not in empty.content
    conn.execute("INSERT INTO alerts(analysis_id, ts, raw_json) VALUES (2, '2026-10-21T09:00', '{}')")
    conn.execute("INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, "
                 "last_seen, n_alerts, band, score) VALUES (2, 'Note case', 'single', '[]', '[]', "
                 "'2026-10-21T09:00', '2026-10-21T09:00', 1, 'Note', 0)")
    note = client.get("/api/analyses/2/report.pdf")
    assert f"(First check: {ALERTS_REVIEW})".encode() in note.content
    assert f"({EVIDENCE_LIMIT})".encode() in note.content


def test_analysis_isolation(report_client, monkeypatch):
    client, conn = report_client
    seen = {}

    def fake(**kwargs):
        seen.update(kwargs)
        return b"%PDF-1.4"

    monkeypatch.setattr(network_report, "render_report", fake)
    client.cookies.set("netseer_analysis", "1")
    client.get("/api/analyses/2/report.pdf")
    assert seen["name"] == "Empty"
    assert seen["metrics"][0] == ("Events", "0")
    assert seen["devices"] == [] and seen["cases"] == []
    assert seen["protocols"] == [] and seen["apps"] == []
    assert seen["traffic"] == []
    assert seen["first_check"] == "" and seen["evidence_limit"] == ""
    client.cookies.set("netseer_analysis", "2")
    client.get("/api/analyses/1/report.pdf")
    assert seen["name"] == "Populated"
    assert len(seen["devices"]) >= 1 and len(seen["cases"]) >= 1
    assert seen["protocols"] == [("TCP", 500), ("UDP", 100)] and seen["apps"] == [("http", 300), ("dns", 80)]
    assert seen["warning"].startswith("a.pcap: truncated (+1 more)")
    assert seen["period"].startswith("Capture · ")
    case_id = conn.execute("SELECT id FROM cases WHERE analysis_id = 1 AND band != 'Note' "
                           "ORDER BY score DESC, first_seen, id LIMIT 1").fetchone()[0]
    assert seen["first_check"].startswith(f"Case #{case_id}. ")
    assert seen["evidence_limit"] == EVIDENCE_LIMIT
