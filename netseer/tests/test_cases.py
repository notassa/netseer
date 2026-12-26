"""Cases, Home and NetSeer configuration under the ACP model."""

from __future__ import annotations

import json

import pytest

from netseer.src.database import db
from netseer.src.engine.acp import ensure_acp, needs_acp
from netseer.tests.test_auth import USER_PW, admin_client, csrf, login  # noqa: F401 - fixture
from netseer.tests.test_scorer import SERVER, WORKSTATION, worked_example


@pytest.fixture()
def scored(admin_client):  # noqa: F811
    """Admin signed in; analysis 1 holds a flagged High case, a Medium case and a Note case."""
    conn = db.connect(admin_client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) "
                 "VALUES (1, 'Offline — A5', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO settings(key, value) VALUES ('lan_cidrs', ?)", (json.dumps(["10.0.0.0/24"]),))
    worked_example(conn)
    admin_client.cookies.set("netseer_analysis", "1")
    yield admin_client, conn
    conn.close()


def test_cases_page_builds_and_shows_left_out_checksum(scored):
    client, conn = scored
    assert needs_acp(conn, 1)
    page = client.get("/cases")
    assert page.status_code == 200 and not needs_acp(conn, 1)
    assert page.text.count('data-href="/cases/') == 3
    assert '1 "invalid checksum" alerts left out of cases.' in page.text
    assert "within 5 hours" in page.text
    assert client.get("/cases?band=High").text.count('data-href="/cases/') == 1
    assert client.get("/cases?rule=pair").text.count('data-href="/cases/') == 3


def test_home_shows_top_cases(scored):
    client, conn = scored
    page = client.get("/")
    assert page.status_code == 200
    assert "Top cases" in page.text and "Top 10 Devices at Risk" in page.text
    assert "Worst case:" in page.text


def test_live_update_in_place_ids(scored):
    client, conn = scored
    home = client.get("/")
    assert home.status_code == 200
    for id_ in ("home-stats", "home-top-cases", "live-flash"):
        assert f'id="{id_}" data-live' in home.text
    cases = client.get("/cases")
    assert cases.status_code == 200
    for id_ in ("cases-rows", "live-flash"):
        assert f'id="{id_}" data-live' in cases.text


def test_case_detail_and_missing_case(scored):
    client, conn = scored
    client.get("/cases")
    flagged = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    page = client.get(f"/cases/{flagged}")
    assert page.status_code == 200
    for text in ("Why this score", "Rules that fired", "C2 beacon", "Explain with AI",
                 "Attack → Victim", WORKSTATION, "Workstation/Laptop", "outside the LAN",
                 "Same source and destination", "Multi-tactic host", "Group ID",
                 "This flag raises the device's risk. It does not change this case's band."):
        assert text in page.text
    assert '<div class="value">73</div>' in page.text and "73.0" not in page.text
    assert client.get("/cases/9999").status_code == 404


def test_note_case_page_and_missing_case(scored):
    client, conn = scored
    client.get("/cases")
    note = conn.execute("SELECT id FROM cases WHERE band = 'Note'").fetchone()["id"]
    page = client.get(f"/cases/{note}")
    assert page.status_code == 200
    assert "This case is Note: no alert in it has a scored priority." in page.text
    assert "—" in page.text            # Note score shows an em dash


def test_changing_a_device_type_does_not_rescore(scored):
    client, conn = scored
    client.get("/")                      # first view runs ACP
    server = conn.execute("SELECT id FROM devices WHERE ip = ?", (SERVER,)).fetchone()["id"]
    score_before = conn.execute("SELECT score FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["score"]
    r = client.post(f"/devices/{server}/type", data={"csrf_token": csrf(client, "/devices"), "type": "guest"})
    assert r.status_code == 303
    row = conn.execute("SELECT type, criticality, attributed FROM devices WHERE id = ?", (server,)).fetchone()
    assert row["type"] == "guest" and row["criticality"] == 5 and row["attributed"] == 1
    after = conn.execute("SELECT score FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["score"]
    assert after == score_before


def test_config_validation(scored):
    client, conn = scored
    base = {"csrf_token": csrf(client, "/settings"), "max_upload_mb": "2048", "live_interval_s": "30",
            "inside_rules": "on", "lan_cidrs": "10.0.0.0/24"}
    for field, value in (("max_upload_mb", "5000"), ("lan_cidrs", "not-a-network"), ("live_interval_s", "abc")):
        client.post("/settings/config", data={**base, field: value})
        assert conn.execute("SELECT 1 FROM settings WHERE key = ?", (field,)).fetchone() is None or field == "lan_cidrs"
    assert json.loads(conn.execute("SELECT value FROM settings WHERE key = 'lan_cidrs'").fetchone()[0]) == ["10.0.0.0/24"]


def test_user_can_view_but_not_configure(scored):
    client, conn = scored
    client.post("/settings/users", data={"csrf_token": csrf(client, "/settings"), "username": "viewer",
                                         "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": csrf(client, "/settings")})
    login(client, "viewer", USER_PW)
    assert client.get("/").status_code == 200 and client.get("/cases").status_code == 200
    assert "NetSeer configuration" not in client.get("/settings").text
    r = client.post("/settings/config", data={"csrf_token": csrf(client, "/settings"), "live_interval_s": "60"})
    assert r.status_code == 403


def test_ensure_acp_rebuilds_old_factor_cases_once(scored, monkeypatch):
    client, conn = scored
    client.get("/cases")                 # build cases under the current model
    conn.execute("UPDATE cases SET factors_json = ? WHERE analysis_id = 1",
                 (json.dumps({"L1": {"value": 5, "why": "x"}, "_meta": {"model_version": "A5-1.2"}}),))
    assert needs_acp(conn, 1)
    from netseer.src.engine import acp
    real = acp.run_acp
    calls = []

    def counting(c, aid):
        calls.append(aid)
        return real(c, aid)
    monkeypatch.setattr(acp, "run_acp", counting)
    analysis = conn.execute("SELECT * FROM analyses WHERE id = 1").fetchone()
    ensure_acp(conn, analysis)
    ensure_acp(conn, analysis)
    assert calls == [1]
    assert all(json.loads(r["factors_json"])["model_version"] == "A5-2.0"
               for r in conn.execute("SELECT factors_json FROM cases WHERE analysis_id = 1"))


def test_ensure_acp_rebuilds_stopped_live_once(scored, monkeypatch):
    client, conn = scored
    client.get("/cases")
    conn.execute("UPDATE analyses SET mode = 'live', status = 'stopped' WHERE id = 1")
    conn.execute("UPDATE cases SET factors_json = ? WHERE analysis_id = 1",
                 (json.dumps({"L1": {"value": 5, "why": "x"}, "_meta": {"model_version": "A5-1.2"}}),))
    from netseer.src.engine import acp
    real = acp.run_acp
    calls = []

    def counting(c, aid):
        calls.append(aid)
        return real(c, aid)
    monkeypatch.setattr(acp, "run_acp", counting)
    analysis = conn.execute("SELECT * FROM analyses WHERE id = 1").fetchone()
    ensure_acp(conn, analysis)
    ensure_acp(conn, analysis)
    assert calls == [1]
    assert not needs_acp(conn, 1)


def test_paging_twenty_rows_and_show_all():
    from netseer.src.api.deps import page_qs, paging
    assert paging({}, 45) | {} == {"page": 1, "pages": 3, "total": 45, "show_all": False, "cap": 2000,
                                    "limit": 20, "offset": 0}
    assert paging({"page": "3"}, 45)["offset"] == 40 and paging({"page": "9"}, 45)["page"] == 3
    assert paging({"all": "1", "page": "2"}, 45) | {} == {"page": 1, "pages": 3, "total": 45, "show_all": True,
                                                          "cap": 2000, "limit": 2000, "offset": 0}
    assert page_qs({"q": "x", "page": "2", "all": "1"}) == "q=x"


def _how_sources(rule):
    """A rule's source ids in order (its own plus those of its numbers, deduped)."""
    ids = list(rule.sources)
    for _value, src_ids in rule.numbers.values():
        for sid in src_ids:
            if sid not in ids:
                ids.append(sid)
    return ids


def test_how_it_works_dialog_flagged_case(scored):
    from markupsafe import escape

    from netseer.src.engine.rules import RULES, SOURCES
    client, conn = scored
    client.get("/cases")
    flagged = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    page = client.get(f"/cases/{flagged}").text
    assert 'id="how-dialog"' in page
    dialog = page.split('id="how-dialog"', 1)[1].split("</dialog>", 1)[0]
    for rule_id in ("pair", "multi-tactic", "alert-score", "case-band", "device-risk", "checksum"):
        assert f'id="how-{rule_id}"' in dialog
        for sid in _how_sources(RULES[rule_id]):
            assert escape(SOURCES[sid].url) in dialog
            assert escape(SOURCES[sid].quote) in dialog
    assert "Band High, score 73" in dialog
    assert "port-scan" not in dialog


def test_how_it_works_dialog_note_case(scored):
    client, conn = scored
    client.get("/cases")
    note = conn.execute("SELECT id FROM cases WHERE band = 'Note'").fetchone()["id"]
    page = client.get(f"/cases/{note}").text
    dialog = page.split('id="how-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "No alert in this case has a scored priority." in dialog
    assert 'id="how-multi-tactic"' not in dialog


def test_cases_page_has_no_how_dialog(scored):
    client, conn = scored
    assert 'id="how-dialog"' not in client.get("/cases").text


def test_migrate_renames_incident_tables(tmp_path):
    """A pre-rename database keeps its rows while incidents/incident_groups become cases/case_groups."""
    path = tmp_path / "old.db"
    conn = db.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE analyses (id INTEGER PRIMARY KEY);
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY,
                analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
                title TEXT
            );
            CREATE TABLE incident_groups (
                incident_id INTEGER REFERENCES incidents(id),
                group_id INTEGER
            );
            CREATE TABLE interpretations (
                id INTEGER PRIMARY KEY,
                incident_id INTEGER REFERENCES incidents(id)
            );
            INSERT INTO analyses (id) VALUES (1);
            INSERT INTO incidents (id, analysis_id, title) VALUES (10, 1, 'hello');
            INSERT INTO incident_groups (incident_id, group_id) VALUES (10, 5);
            INSERT INTO interpretations (id, incident_id) VALUES (7, 10);
            """
        )
        db._migrate(conn)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "cases" in tables and "case_groups" in tables
        assert "incidents" not in tables and "incident_groups" not in tables
        row = conn.execute("SELECT analysis_id, title FROM cases WHERE id = 10").fetchone()
        assert row["analysis_id"] == 1 and row["title"] == "hello"
        g = conn.execute("SELECT case_id, group_id FROM case_groups").fetchone()
        assert g["case_id"] == 10 and g["group_id"] == 5
        assert conn.execute("SELECT case_id FROM interpretations WHERE id = 7").fetchone()["case_id"] == 10
        fk = conn.execute("PRAGMA foreign_key_list(interpretations)").fetchall()
        assert any(r["table"] == "cases" and r["from"] == "case_id" for r in fk)
    finally:
        conn.close()
