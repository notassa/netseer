"""Overall Summary page (ai.html summary view + _overall_summary.html): code facts, model prose and Do-first steps."""

from __future__ import annotations

import json

from netseer.ai import explain
from netseer.src.engine.acp import run_acp
from netseer.tests.test_ai import StubBackend, case, clean_summary  # noqa: F401 - case is a fixture
from netseer.tests.test_auth import admin_client  # noqa: F401 - case depends on it
from netseer.tests.test_cases import scored  # noqa: F401 - case depends on it
from netseer.tests.test_contextor import add_alert
from netseer.tests.test_scorer import WORKSTATION


def test_summary_sections_and_counts_render_without_generating(case):
    client, conn, _ = case
    before = conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0]
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    for heading in ("Overview", "What was found", "Devices at risk", "Do first"):
        assert f"<h2>{heading}</h2>" in page.text
    assert "NetSeer recorded 0 events and 5 alerts across 2 devices" in page.text
    assert "The alerts form 3 cases: 1 High, 1 Medium, 1 Note" in page.text
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == before


def test_three_top_cases_listed_with_tie_sentence(case):
    client, conn, _ = case
    add_alert(conn, 0, "203.0.113.10", "10.0.0.5", sid=41, priority=1, classtype="attempted-admin")
    add_alert(conn, 1, "203.0.113.11", "10.0.0.5", sid=42, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "3 cases share the top score" in page.text
    assert "1 more scored cases" in page.text
    assert page.text.count("#raw-alerts") == 3


def test_note_only_analysis_shows_nothing_urgent(case):
    client, conn, _ = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'notes', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band) "
                 "VALUES (700, 2, 'note case', 'single', '[]', '[]', 1, 'Note')")
    client.cookies.set("netseer_analysis", "2")
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "Nothing urgent was found" in page.text
    assert "no case has a scored priority" in page.text


def test_case_title_with_script_is_escaped(case):
    client, conn, inc = case
    conn.execute("UPDATE cases SET title = ? WHERE id = ?", ("<script>alert(1)</script>", inc["id"]))
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text


def test_summary_page_has_no_escalation_to_it(case, monkeypatch):
    client, conn, _ = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    explain.generate(conn, 1, "summarise_analysis", stub)
    page = client.get("/ai?intent=summarise_analysis").text
    assert "send IT" not in page and "with IT" not in page


def test_stored_summary_shows_ai_text_and_outdated_does_not(case, monkeypatch):
    client, conn, _ = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "AI:" in page.text
    assert "This analysis groups several cases worth reviewing." in page.text
    conn.execute("UPDATE devices SET type = 'guest' WHERE ip = ?", (WORKSTATION,))
    old = client.get(f"/ai?interpretation={sid}")
    assert old.status_code == 200
    assert "AI:" not in old.text
