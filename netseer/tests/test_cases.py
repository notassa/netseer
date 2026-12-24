"""Step 7: Cases, Home and NetSeer configuration; changing a device type or a window re-scores Home."""

from __future__ import annotations

import json

import pytest

from netseer.src.database import db
from netseer.src.engine.acp import needs_acp
from netseer.tests.test_auth import USER_PW, admin_client, csrf, login  # noqa: F401 - fixture
from netseer.tests.test_contextor import add_alert
from netseer.tests.test_scorer import SERVER, worked_example


@pytest.fixture()
def scored(admin_client):  # noqa: F811
    """Admin signed in; analysis 1 holds the A5.6 example (+ a late probe of the server), analysed before C2."""
    conn = db.connect(admin_client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'Offline — A5.6', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO settings(key, value) VALUES ('lan_cidrs', ?)", (json.dumps(["10.0.0.0/24"]),))
    worked_example(conn)
    add_alert(conn, 60, "203.0.113.9", SERVER, sid=2003, dest_port=22, priority=3, classtype="attempted-recon")
    admin_client.cookies.set("netseer_analysis", "1")
    yield admin_client, conn
    conn.close()


def test_pages_build_cases_for_analyses_from_before_c2(scored):
    client, conn = scored
    assert needs_acp(conn, 1)
    page = client.get("/cases")
    assert page.status_code == 200 and not needs_acp(conn, 1)
    assert page.text.count('data-href="/cases/') == 3
    assert "Alerts across 5 destination addresses" in page.text
    assert client.get("/cases?band=High").text.count('data-href="/cases/') == 1
    assert client.get("/cases?rule=R2").text.count('data-href="/cases/') == 1


def test_home_shows_top_cases(scored):
    client, conn = scored
    conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('half_life_days', '7')")
    page = client.get("/")
    assert page.status_code == 200
    assert "Top cases" in page.text and "Top 10 Devices at Risk" in page.text
    assert "Network health" not in page.text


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
    inc = conn.execute("SELECT id FROM cases WHERE rule = 'R2'").fetchone()["id"]
    page = client.get(f"/cases/{inc}")
    assert page.status_code == 200
    for text in ("Why this band", "Activity volume", "60 alerts", "attempted-recon", "Explain with AI",
                 "Attack → Victim", SERVER, "Server/NAS", "outside the LAN",                    # the attacker is outside
                 "R2: one source matched the same signature across multiple destinations",
                 "How alert groups were linked", "Group ID",
                 "One source showed the same signature across the recorded destinations."):
        assert text in page.text
    # Legacy evidence without provenance renders a clear legacy state, no GET-triggered rebuild.
    conn.execute(
        "UPDATE cases SET evidence_json = ? WHERE id = ?",
        (json.dumps({k: v for k, v in json.loads(
            conn.execute("SELECT evidence_json FROM cases WHERE id = ?", (inc,)).fetchone()[0]).items()
            if k not in ("link_version", "links", "link_window_min")}), inc))
    legacy = client.get(f"/cases/{inc}")
    assert legacy.status_code == 200
    assert "How alert groups were linked" not in legacy.text
    assert "become available after reprocessing" in legacy.text
    assert client.get("/cases/9999").status_code == 404


def test_changing_a_device_type_rescores(scored):
    client, conn = scored
    client.get("/")                      # first view runs ACP
    server = conn.execute("SELECT id FROM devices WHERE ip = ?", (SERVER,)).fetchone()["id"]
    score_before = conn.execute("SELECT score FROM cases WHERE rule = 'R2'").fetchone()["score"]
    r = client.post(f"/devices/{server}/type", data={"csrf_token": csrf(client, "/devices"), "type": "guest"})
    assert r.status_code == 303
    after = conn.execute("SELECT score, factors_json FROM cases WHERE rule = 'R2'").fetchone()
    assert json.loads(after["factors_json"])["I1"]["value"] == 3 and after["score"] == score_before


def test_changing_the_correlation_window_rebuilds_cases_and_updates_home(scored):
    client, conn = scored
    client.get("/")                      # first view runs ACP
    before = [tuple(r) for r in conn.execute("SELECT ip, risk FROM devices WHERE analysis_id = 1 ORDER BY ip")]
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 3
    form = {"csrf_token": csrf(client, "/settings"), "aggregation_gap_s": "300", "correlation_window_min": "60",
            "half_life_days": "7", "max_upload_mb": "2048", "live_interval_s": "30", "inside_rules": "on",
            "lan_cidrs": "10.0.0.0/24"}
    r = client.post("/settings/config", data=form)
    assert r.status_code == 303
    # The probe 40 minutes after the sweep now joins it (R1 with the server), leaving 2 cases.
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 2
    assert conn.execute("SELECT value FROM settings WHERE key = 'correlation_window_min'").fetchone()[0] == "60"
    after = [tuple(r) for r in conn.execute("SELECT ip, risk FROM devices WHERE analysis_id = 1 ORDER BY ip")]
    assert after != before
    assert conn.execute("SELECT 1 FROM audit_log WHERE action = 'config_changed'").fetchone()


@pytest.mark.parametrize("field, value", [("correlation_window_min", "0"), ("aggregation_gap_s", "abc"),
                                          ("lan_cidrs", "not-a-network"), ("max_upload_mb", "5000")])
def test_config_validation(scored, field, value):
    client, conn = scored
    form = {"csrf_token": csrf(client, "/settings"), "aggregation_gap_s": "300", "correlation_window_min": "30",
            "half_life_days": "7", "max_upload_mb": "2048", "live_interval_s": "30", "inside_rules": "on",
            "lan_cidrs": "10.0.0.0/24", field: value}
    client.post("/settings/config", data=form)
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
    r = client.post("/settings/config", data={"csrf_token": csrf(client, "/settings"), "correlation_window_min": "60"})
    assert r.status_code == 403


def test_paging_twenty_rows_and_show_all():
    from netseer.src.api.deps import page_qs, paging
    assert paging({}, 45) | {} == {"page": 1, "pages": 3, "total": 45, "show_all": False, "cap": 2000,
                                    "limit": 20, "offset": 0}
    assert paging({"page": "3"}, 45)["offset"] == 40 and paging({"page": "9"}, 45)["page"] == 3
    assert paging({"all": "1", "page": "2"}, 45) | {} == {"page": 1, "pages": 3, "total": 45, "show_all": True,
                                                          "cap": 2000, "limit": 2000, "offset": 0}
    assert page_qs({"q": "x", "page": "2", "all": "1"}) == "q=x"



def test_case_links_the_recon_before_it(scored):
    client, conn = scored
    add_alert(conn, 90, "203.0.113.9", SERVER, sid=2004, dest_port=22, classtype="attempted-admin")   # exploit after the sweep
    client.get("/cases")                                                                         # runs ACP
    exploit = conn.execute("SELECT id FROM cases WHERE title LIKE 'Signature 2004%'").fetchone()["id"]
    sweep = conn.execute("SELECT id FROM cases WHERE rule = 'R2'").fetchone()["id"]
    page = client.get(f"/cases/{exploit}").text
    assert "Preceded by recon" in page and f'href="/cases/{sweep}"' in page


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


def test_migrate_rewrites_legacy_r2_title_and_reason(tmp_path):
    path = tmp_path / "legacy_r2.db"
    db.init_db(path)
    conn = db.connect(path)
    factors = {"L1": {"value": 4, "why": "keep"}, "L3": {"value": 5, "why": "R2: one source → 5 or more destinations (sweep/scan)"}}
    try:
        conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
        conn.execute(
            "INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
            "n_alerts, evidence_json, factors_json) VALUES (42, 1, 'Sweep from 203.0.113.9 to 5 hosts (Signature 2001)', "
            "'R2', '[\"203.0.113.9\"]', '[\"10.0.0.5\", \"10.0.0.50\", \"10.0.0.51\", \"10.0.0.52\", \"10.0.0.53\"]', "
            "'2026-10-21T09:00:00', '2026-10-21T09:20:00', 60, '{}', ?)",
            (json.dumps(factors),),
        )
    finally:
        conn.close()
    db.init_db(path)
    db.init_db(path)
    conn = db.connect(path)
    try:
        row = conn.execute("SELECT id, title, rule, dest_ips_json, factors_json FROM cases").fetchone()
        assert row["id"] == 42 and row["rule"] == "R2"
        assert row["title"] == "Alerts across 5 destination addresses"
        assert json.loads(row["dest_ips_json"]) == ["10.0.0.5", "10.0.0.50", "10.0.0.51", "10.0.0.52", "10.0.0.53"]
        migrated = json.loads(row["factors_json"])
        assert migrated["L3"]["why"] == "R2: one source matched the same signature across multiple destinations"
        assert migrated["L3"]["value"] == 5 and migrated["L1"] == {"value": 4, "why": "keep"}
    finally:
        conn.close()
