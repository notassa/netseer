"""Overall Summary facts: ranking, tie-breakers, grouping and the analysis summary."""

from __future__ import annotations

import json

import pytest

from netseer.ai.summary import analysis_summary, ranked_cases, report_period, summary_cases
from netseer.src.database import db
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture

TS = "2026-01-01T00:00:00+00:00"


def _evidence(tactics=0, signatures=0, classtypes=None, hosts=()):
    ev = {}
    if tactics:
        ev["tactics"] = [{"id": f"TA{i:04d}"} for i in range(tactics)]
    if signatures:
        ev["signatures"] = [{"sid": i} for i in range(signatures)]
    if classtypes is not None:
        ev["classtypes"] = classtypes
    if hosts:
        ev["internal_hosts"] = list(hosts)
    return json.dumps(ev)


def add_case(conn, analysis_id, title, ip, *, score=None, band="High", risk=None, last_seen=TS,
             evidence=None, n_alerts=1):
    """Insert one case (and its device when `risk` is given); returns the case id."""
    if risk is not None:
        conn.execute("INSERT INTO devices(analysis_id, ip, type, risk, attributed) "
                     "VALUES (?, ?, 'workstation', ?, 1)", (analysis_id, ip, risk))
    return conn.execute(
        "INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
        "n_alerts, band, score, evidence_json) VALUES (?, ?, 'single', ?, '[]', ?, ?, ?, ?, ?, ?)",
        (analysis_id, title, json.dumps([ip]), last_seen, last_seen, n_alerts, band, score, evidence)).lastrowid


@pytest.fixture()
def conn(admin_client):  # noqa: F811
    c = db.connect(admin_client.app.state.db_path)
    c.execute("INSERT INTO analyses(id, name, mode, status, created_at, n_events) "
              "VALUES (1, 'Test', 'offline', 'done', 'x', 0)")
    yield c
    c.close()


def test_ranked_tie_breakers_and_score_dominate(conn):
    cases = [
        ("10.0.0.1", 0.9, 1, 1, TS),            # device risk decides
        ("10.0.0.2", 0.8, 2, 1, TS),            # tactics decides
        ("10.0.0.3", 0.8, 1, 2, TS),            # signatures decides
        ("10.0.0.4", 0.8, 1, 1, "2026-01-02T00:00:00+00:00"),   # last_seen decides
        ("10.0.0.5", 0.8, 1, 1, TS),            # id decides (inserted after .6)
        ("10.0.0.6", 0.8, 1, 1, TS),            # id decides (inserted first)
    ]
    for ip, risk, tactics, signatures, last_seen in reversed(cases):        # worst first, so ids alone would give the wrong order
        add_case(conn, 1, ip, ip, score=50, band="High", risk=risk, last_seen=last_seen,
                 evidence=_evidence(tactics=tactics, signatures=signatures))
    add_case(conn, 1, "top", "10.0.0.99", score=90, band="High", risk=0.1, evidence=_evidence())

    ranked = [r["title"] for r in ranked_cases(conn, 1) if r["band"] != "Note"]
    assert ranked == ["top", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.6", "10.0.0.5"]


def test_note_case_excluded_from_summary_but_counted_in_classes(conn):
    note_id = add_case(conn, 1, "note", "10.0.0.10", score=0, band="Note", risk=0.99,
                       evidence=_evidence(classtypes={"attempted-dos": 5}, hosts=["10.0.0.10"]))
    add_case(conn, 1, "real", "10.0.0.11", score=50, band="High", risk=0.5,
             evidence=_evidence(classtypes={"trojan-activity": 3}, hosts=["10.0.0.11"]))

    assert note_id not in [r["id"] for r in summary_cases(conn, 1)]
    classes = {c["name"]: c for c in analysis_summary(conn, 1)["classes"]}
    assert classes["attempted-dos"]["cases"] == 1


def test_classes_cover_every_case_including_null_evidence(conn):
    add_case(conn, 1, "a", "10.0.0.1", score=50, band="High", risk=0.5,
             evidence=_evidence(classtypes={"trojan-activity": 3}))
    add_case(conn, 1, "b", "10.0.0.2", score=50, band="Medium", risk=0.5,
             evidence=_evidence(classtypes={"attempted-recon": 2}))
    add_case(conn, 1, "c", "10.0.0.3", band="Note", risk=0.5, evidence=None)   # NULL evidence → "unknown"

    classes = analysis_summary(conn, 1)["classes"]
    assert sum(c["cases"] for c in classes) == 3
    by_name = {c["name"]: c for c in classes}
    assert "unknown" in by_name and by_name["unknown"]["cases"] == 1


def test_more_than_ten_at_risk_devices_cap_and_top_case(conn):
    ips = [f"10.0.0.{i}" for i in range(1, 13)]
    for i, ip in enumerate(ips):
        conn.execute("INSERT INTO devices(analysis_id, ip, type, risk, attributed) "
                     "VALUES (1, ?, 'workstation', ?, 1)", (ip, (12 - i) / 100))
    top_id = conn.execute(
        "INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
        "n_alerts, band, score, evidence_json) VALUES (1, 'top', 'single', ?, '[]', ?, ?, 1, 'High', 90, ?)",
        (json.dumps([ips[0]]), TS, TS, _evidence())).lastrowid
    all_id = conn.execute(
        "INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
        "n_alerts, band, score, evidence_json) VALUES (1, 'all', 'single', ?, '[]', ?, ?, 1, 'High', 50, ?)",
        (json.dumps(ips), TS, TS, _evidence())).lastrowid

    devices = {d["ip"]: d for d in analysis_summary(conn, 1)["devices"]}
    assert len(devices) == 10
    assert devices[ips[0]]["top_case"] == {"id": top_id, "title": "top"}
    assert devices[ips[1]]["top_case"] == {"id": all_id, "title": "all"}


def test_empty_analysis_summary(conn):
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at, n_events) "
                 "VALUES (2, 'Empty', 'offline', 'done', 'x', 0)")
    s = analysis_summary(conn, 2)
    assert s["classes"] == [] and s["top_cases"] == []
    assert s["tied"] == 0 and s["more"] == 0 and s["top_band"] is None


def test_report_period_with_overlapping_capture_files(conn):
    a = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('x', 'offline', 'done', ?)",
                     (TS,)).lastrowid
    for detail in ({"files": [{"name": "a.pcap", "start": 1750000000.0, "end": 1750000060.0},
                              {"name": "b.pcap", "start": 1750000030.0, "end": 1750000120.0}]},
                   {"files": ["a.pcap", "b.pcap"], "seconds": 30}):
        conn.execute("INSERT INTO analysis_info(analysis_id, kind, level, title, detail_json, created_at) "
                     "VALUES (?, 'capture', 'info', 't', ?, ?)", (a, json.dumps(detail), TS))
    assert report_period(conn, a) == "Capture · 2025-06-15 15:06 to 2025-06-15 15:08 UTC"
