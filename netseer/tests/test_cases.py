"""Cases, Home and NetSeer configuration under the ACP model."""

from __future__ import annotations

import ipaddress
import json
import re

import pytest

from netseer.src.api.routers.cases import _what_was_seen
from netseer.src.database import db
from netseer.src.engine.acp import ensure_acp, needs_acp
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE
from netseer.tests.test_auth import USER_PW, admin_client, csrf, login  # noqa: F401 - fixture
from netseer.tests.test_contextor import add_alert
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


def test_case_pages_use_neutral_host_labels(scored):
    """Alert direction is not attribution: ordinary and SSDP cases both say source and destination."""
    client, conn = scored
    add_alert(conn, 0, "203.0.113.77", SERVER, sid=2019102, dest_port=1900, proto="UDP",
              classtype="attempted-dos", signature="ET DOS Possible SSDP Amplification Scan in Progress")
    client.get("/cases")
    rows = conn.execute("SELECT id, title FROM cases").fetchall()
    assert SSDP_DISCOVERY_TITLE in {r["title"] for r in rows} and len(rows) > 1
    for r in rows:
        main = client.get(f"/cases/{r['id']}").text.split('id="case-pairs"', 1)[1].split('id="case-links"', 1)[0]
        assert "<th>Source host</th>" in main and "<th>Destination host</th>" in main
        assert not re.search(r"attacker|victim|attack to", main, re.I)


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


def test_home_shows_review_card_and_devices(scored):
    client, conn = scored
    page = client.get("/")
    assert page.status_code == 200
    assert "Review</h2>" in page.text and "Do first" not in page.text and "Top 10 Devices at Risk" in page.text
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
                 "Source → Destination", "Source host", "Destination host", WORKSTATION, "Workstation/Laptop", "outside the LAN",
                 "Same source and destination", "Multi-tactic host", "Group ID",
                 "This flag raises the device's risk. It does not change this case's band."):
        assert text in page.text
    assert '<div class="value">73</div>' in page.text and "73.0" not in page.text
    assert re.search(r"\d+% \(\w+, [\d,]+ alerts? from \d+ rules?\)", page.text)
    assert client.get("/cases/9999").status_code == 404


NETS = [ipaddress.ip_network("192.168.1.0/24")]


def test_what_was_seen_sentence():
    dev = {"192.168.1.105": {"hostname": "NWin1"}}
    assert _what_was_seen(2, ["162.125.72.18"], ["192.168.1.105"], 1, dev, NETS) == (
        "Suricata raised 2 alerts on traffic from 162.125.72.18 (outside the LAN) to 192.168.1.105 (NWin1). "
        "They came from 1 signature.")
    assert _what_was_seen(1, ["162.125.72.18"], ["192.168.1.105"], 1, dev, NETS).endswith("It came from 1 signature.")
    assert "1,234 alerts" in _what_was_seen(1234, [], [], 3, {}, NETS)
    assert "an unknown source to an unknown destination" in _what_was_seen(3, [], [], 3, {}, NETS)


def test_what_was_seen_counts_and_multicast():
    many = _what_was_seen(9, ["1.1.1.1", "2.2.2.2", "3.3.3.3"], ["192.168.1.105"] * 1, 2, {}, NETS)
    assert "from 3 sources to 192.168.1.105." in many
    assert "to 4 destinations" in _what_was_seen(9, ["192.168.1.7"], list("abcd"), 2, {}, NETS)
    mcast = _what_was_seen(1, ["192.168.1.7"], ["239.255.255.250"], 1, {}, NETS)
    assert "outside the LAN" not in mcast and "to 239.255.255.250." in mcast


def test_case_detail_order_and_hostname_escaped(scored):
    client, conn = scored
    client.get("/cases")
    conn.execute("UPDATE devices SET hostname = '<b>evil</b>' WHERE ip = ?", (WORKSTATION,))
    conn.commit()
    cid = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    page = client.get(f"/cases/{cid}").text
    assert "&lt;b&gt;evil&lt;/b&gt;" in page and "<b>evil</b>" not in page
    marks = ['id="case-seen"', 'id="first-check"', 'id="timeline"', 'id="alert-groups"', 'id="raw-alerts"']
    pos = [page.index(m) for m in marks]
    assert pos == sorted(pos)


def test_note_case_page_and_missing_case(scored):
    client, conn = scored
    client.get("/cases")
    note = conn.execute("SELECT id FROM cases WHERE band = 'Note'").fetchone()["id"]
    page = client.get(f"/cases/{note}")
    assert page.status_code == 200
    assert "This case is Note: no alert in it has a scored priority." in page.text
    assert "—" in page.text            # Note score shows an em dash


def _progression_rows(page: str) -> list[tuple]:
    """(ts, tactic, signature, alert_id) rows from the tactic-progression table."""
    region = page.split('id="tactic-progression"', 1)[1].split('id="why-this-score"', 1)[0]
    return re.findall(r'<tr><td>(.*?)</td><td>(.*?)</td><td>(.*?)</td><td>#(\d+)</td></tr>', region)


def test_tactic_progression_seen_order_not_sorted(scored):
    client, conn = scored
    # Seen order TA0011, TA0007, TA0001; sorted by id it would be TA0001, TA0007, TA0011.
    add_alert(conn, 100, "203.0.113.200", "10.0.0.99", sid=101, tactic="TA0011", priority=1)
    add_alert(conn, 101, "203.0.113.200", "10.0.0.99", sid=102, tactic="TA0007", priority=2)
    add_alert(conn, 102, "203.0.113.200", "10.0.0.99", sid=103, tactic="TA0001", priority=2)
    client.get("/cases")
    cid = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic' AND dest_ips_json LIKE '%10.0.0.99%'"
                       ).fetchone()["id"]
    page = client.get(f"/cases/{cid}").text
    assert [tactic for _, tactic, _, _ in _progression_rows(page)] == \
        ["Command and Control", "Discovery", "Initial Access"]


def test_tactic_progression_two_tactics_one_alert(scored):
    client, conn = scored
    client.get("/cases")
    cid = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    alert11 = conn.execute("SELECT id FROM alerts WHERE sid = 11").fetchone()["id"]
    rows = _progression_rows(client.get(f"/cases/{cid}").text)
    assert rows[0][1] == "Initial Access" and rows[0][3] == str(alert11)
    assert rows[1][1] == "Execution" and rows[1][3] == str(alert11)


def test_tactic_progression_outside_window(scored):
    client, conn = scored
    add_alert(conn, 0, "203.0.113.50", "10.0.0.77", sid=201, tactic="TA0001", priority=1)
    add_alert(conn, 1, "203.0.113.50", "10.0.0.77", sid=202, tactic="TA0002", priority=2)
    add_alert(conn, 2, "203.0.113.50", "10.0.0.77", sid=203, tactic="TA0003", priority=2)
    add_alert(conn, 6000, "203.0.113.60", "10.0.0.77", sid=204, priority=2)  # far outside the 8 h flag window
    client.get("/cases")
    inside = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic' AND src_ips_json LIKE '%203.0.113.50%'"
                          ).fetchone()["id"]
    outside = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic' AND src_ips_json LIKE '%203.0.113.60%'"
                           ).fetchone()["id"]
    sentence = "This case is outside that time window. The flag covers the whole host, so these alerts belong to other cases."
    assert sentence not in client.get(f"/cases/{inside}").text
    assert sentence in client.get(f"/cases/{outside}").text


def test_unflagged_case_has_no_tactic_progression(scored):
    client, conn = scored
    client.get("/cases")
    note = conn.execute("SELECT id FROM cases WHERE band = 'Note'").fetchone()["id"]
    assert 'id="tactic-progression"' not in client.get(f"/cases/{note}").text


def test_tactic_progression_does_not_write(scored):
    client, conn = scored
    client.get("/cases")
    flagged = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    before = conn.execute("SELECT evidence_json FROM cases WHERE id = ?", (flagged,)).fetchone()["evidence_json"]
    client.get(f"/cases/{flagged}")
    after = conn.execute("SELECT evidence_json FROM cases WHERE id = ?", (flagged,)).fetchone()["evidence_json"]
    assert before == after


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
    base = {"csrf_token": csrf(client, "/settings"), "max_upload_mb": "2048", "live_interval_s": "30", "retention_days": "90",
            "inside_rules": "on", "lan_cidrs": "10.0.0.0/24"}
    for field, value in (("max_upload_mb", "8193"), ("lan_cidrs", "not-a-network"), ("live_interval_s", "abc")):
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
    assert all(json.loads(r["factors_json"])["model_version"] == "A5-2.2"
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


def _finding(conn, *, host, band="High", role="target", category="attempted-recon",
             n_signatures=1, n_peers=2, first_seen="2026-10-21T09:00:00",
             last_seen="2026-10-21T10:00:00", case_ids=()):
    """Insert one finding (and its case links) into analysis 1 after the ACP has run."""
    fid = conn.execute(
        "INSERT INTO findings(analysis_id, rule, role, host, category, anchor_alert_id, first_seen, last_seen, "
        "band, n_alerts, n_signatures, n_peers) VALUES (1, 'shared-host', ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)",
        (role, host, category, first_seen, last_seen, band, n_signatures, n_signatures, n_peers)).lastrowid
    for cid in case_ids:
        conn.execute("INSERT INTO finding_cases(finding_id, case_id) VALUES (?, ?)", (fid, cid))
    return fid


def test_findings_wrapper_empty_with_no_findings(scored):
    client, conn = scored
    page = client.get("/cases")                  # runs the ACP; the worked example yields no findings
    assert page.status_code == 200
    assert 'id="findings" data-live' in page.text
    assert '<h2>Findings ' not in page.text


def test_findings_pager_ten_and_eleven(scored):
    client, conn = scored
    client.get("/cases")                         # run ACP first so the inserted rows survive
    for i in range(10):
        _finding(conn, host=f"10.0.0.{i + 1}")
    page = client.get("/cases?tab=findings")
    assert page.status_code == 200
    assert "Previous" not in page.text and "Next" not in page.text and "Page 1 of" not in page.text
    _finding(conn, host="10.0.0.11")
    page1 = client.get("/cases?tab=findings")
    assert "Page 1 of 2" in page1.text and "Next" in page1.text and "Previous" not in page1.text
    assert "tab=findings&amp;findings_page=2#findings" in page1.text or "tab=findings&findings_page=2#findings" in page1.text
    page2 = client.get("/cases", params={"tab": "findings", "findings_page": "2"})
    assert "Page 2 of 2" in page2.text and "Previous" in page2.text and "Next" not in page2.text
    assert page2.text.count('aria-label="Why ') == 1


def test_findings_order(scored):
    client, conn = scored
    client.get("/cases")
    _finding(conn, host="10.0.0.1", band="Medium", n_signatures=9, first_seen="2026-10-21T11:00:00")
    _finding(conn, host="10.0.0.2", band="High", n_signatures=3, first_seen="2026-10-21T09:00:00")
    _finding(conn, host="10.0.0.3", band="High", n_signatures=7, first_seen="2026-10-21T10:00:00")
    _finding(conn, host="10.0.0.4", band="High", n_signatures=3, first_seen="2026-10-21T12:00:00")
    page = client.get("/cases?tab=findings").text
    hosts = [m.split()[0] for m in re.findall(r'aria-label="Why ([^"]+)"', page)]
    assert hosts == ["10.0.0.3", "10.0.0.4", "10.0.0.2", "10.0.0.1"]


def test_findings_pager_keeps_filters(scored):
    client, conn = scored
    client.get("/cases")
    for i in range(11):
        _finding(conn, host=f"10.0.0.{i + 1}")
    page = client.get("/cases", params={"tab": "findings", "q": "foo", "band": "High"}).text
    assert "findings_page=2#findings" in page
    assert "q=foo" in page and "band=High" in page


def test_findings_page_parameter_is_safe(scored):
    client, conn = scored
    client.get("/cases")
    for i in range(11):
        _finding(conn, host=f"10.0.0.{i + 1}")
    for value, expected in (("abc", 1), ("0", 1), ("-1", 1), ("999", 2), ("²", 1), ("9" * 5000, 2)):
        page = client.get("/cases", params={"tab": "findings", "findings_page": value})
        assert page.status_code == 200
        assert f"Page {expected} of 2" in page.text


def test_findings_escape_category(scored):
    client, conn = scored
    client.get("/cases")
    _finding(conn, host="10.0.0.9", category="<script>alert(1)</script>")
    page = client.get("/cases?tab=findings").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_findings_linked_case_and_how_sources(scored):
    client, conn = scored
    client.get("/cases")
    cid = conn.execute("SELECT id FROM cases WHERE analysis_id = 1 LIMIT 1").fetchone()["id"]
    _finding(conn, host="10.0.0.9", case_ids=(cid,))
    page = client.get("/cases?tab=findings").text
    region = page.split('aria-label="Linked cases"', 1)[1].split("</div>", 1)[0]
    assert f'href="/cases/{cid}"' in region
    assert "Case ID</th>" in region and f"<td>{cid}</td>" in region
    assert "Microsoft Sentinel, Scheduled analytics rules" in page


def test_findings_column_heads_have_help():
    from netseer.src.api.deps import COLUMN_HELP
    for head in ("Band", "Host", "Host role", "Category", "Signatures", "Peers", "Cases", "Span (UTC)"):
        assert head in COLUMN_HELP


def test_tabs_default_and_findings_only_on_findings_tab(scored):
    client, conn = scored
    client.get("/cases")
    page = client.get("/cases?tab=findings").text          # no findings: no tab, Cases tab shown
    assert "tab=findings" not in page and 'id="case-preview"' in page
    _finding(conn, host="10.0.0.5")
    default, findings = client.get("/cases").text, client.get("/cases?tab=findings").text
    assert 'href="?tab=findings"' in default and 'aria-current="page">Cases' in default
    assert 'aria-label="Why ' not in default and 'id="case-preview"' in default
    assert client.get("/cases?tab=bogus").text.count('data-href="/cases/') == 3
    assert 'aria-label="Why 10.0.0.5' in findings and 'id="case-preview"' not in findings
    assert 'data-href="/cases/' not in findings and 'id="findings" data-live' in findings


def test_findings_pager_keeps_tab(scored):
    client, conn = scored
    client.get("/cases")
    for i in range(11):
        _finding(conn, host=f"10.0.0.{i + 1}")
    assert "tab=findings&findings_page=2#findings" in client.get("/cases?tab=findings").text


def test_status_tiles_count_whole_analysis_not_filters(scored):
    client, conn = scored
    cid = _case(client, conn)
    assert _review(client, cid, "Closed").status_code in (200, 303)
    page = client.get("/cases?band=High").text
    tiles = re.search(r'id="cases-status" data-live>(.*?)</div>\s*</section>', page, re.S).group(1)
    counts = dict(re.findall(r'<div class="value">(\d+)</div><div class="label">(\w+)</div>', tiles))
    assert counts == {"3": "New", "0": "Reviewed", "1": "Closed"}
    assert 'href="/cases?status=Closed"' in tiles


def test_preview_data_for_outside_and_named_host(scored):
    client, conn = scored
    client.get("/cases")
    conn.execute("UPDATE devices SET hostname = '<b>evil</b>' WHERE ip = ?", (WORKSTATION,))
    conn.commit()
    cid = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    page = client.get("/cases").text
    row = re.search(rf'<tr class="clickable" data-href="/cases/{cid}".*?>', page, re.S).group(0)
    assert 'tabindex="0"' in row and f'data-id="{cid}"' in row
    assert 'data-dest-tag="&lt;b&gt;evil&lt;/b&gt;"' in row and "<b>evil</b>" not in page
    assert 'data-src-tag="outside the LAN"' in row
    assert 'aria-label="Selected case"' in page and "Explain with AI" in page


# ---- case review status ----

def _case(client, conn, dest: str = "10.0.0.97") -> int:
    """Build a one-alert case from a fresh source to `dest` and return its id."""
    add_alert(conn, 300, "203.0.113.201", dest, sid=201, priority=2)
    client.get("/cases")
    return conn.execute("SELECT id FROM cases WHERE dest_ips_json LIKE ?", (f"%{dest}%",)).fetchone()["id"]


def _review(client, cid: int, status: str = "Reviewed", note: str = "", token: str | None = None,
            seen: int = 1):
    token = csrf(client, f"/cases/{cid}") if token is None else token
    return client.post(f"/cases/{cid}/review", data={"csrf_token": token, "status": status, "note": note, "seen": seen})


def _n_cases(client, query: str = "") -> int:
    return client.get(f"/cases{query}").text.count('data-href="/cases/')


def test_review_saved_shown_and_audited(scored):
    client, conn = scored
    cid = _case(client, conn)
    assert "Last changed" not in client.get(f"/cases/{cid}").text
    assert _review(client, cid, "Reviewed", "  checked the host  ").status_code == 303
    page = client.get(f"/cases/{cid}").text
    assert "checked the host</textarea>" in page and "Last changed" in page and "<option selected>Reviewed" in page
    row = conn.execute("SELECT status, note, n_alerts FROM case_reviews").fetchone()
    assert tuple(row) == ("Reviewed", "checked the host", 1)
    assert conn.execute("SELECT detail FROM audit_log WHERE action = 'case_review'").fetchone()[0] == f"case {cid}: Reviewed"
    assert "Reviewed" in client.get("/cases").text


def test_review_rejects_bad_input(scored):
    client, conn = scored
    cid = _case(client, conn)
    assert _review(client, cid, "Bogus").status_code == 303
    assert _review(client, cid, "Closed", "x" * 1001).status_code == 303
    assert _review(client, cid, "Closed", token="wrong").status_code == 400
    assert _review(client, 9999, "Closed").status_code == 404
    assert conn.execute("SELECT COUNT(*) FROM case_reviews").fetchone()[0] == 0


def test_user_role_can_save_review(scored):
    client, conn = scored
    cid = _case(client, conn)
    client.post("/settings/users", data={"csrf_token": csrf(client, "/settings"), "username": "viewer",
                                         "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": csrf(client, "/settings")})
    login(client, "viewer", USER_PW)
    assert _review(client, cid, "Closed", "ok").status_code == 303
    assert conn.execute("SELECT status FROM case_reviews").fetchone()[0] == "Closed"


def test_status_filter_new_includes_cases_without_a_row(scored):
    client, conn = scored
    cid = _case(client, conn)
    _review(client, cid, "Closed")
    assert _n_cases(client) == 4 and _n_cases(client, "?status=Closed") == 1 and _n_cases(client, "?status=New") == 3
    assert _n_cases(client, "?status=Reviewed") == 0 and _n_cases(client, "?status=bogus") == 4


def test_review_survives_run_acp_and_clear_and_reinsert(scored):
    from netseer.src.engine import ingest
    from netseer.src.engine.acp import run_acp
    client, conn = scored
    cid = _case(client, conn)
    _review(client, cid, "Closed", "benign")
    run_acp(conn, 1)
    assert "<option selected>Closed" in client.get(f"/cases/{cid}").text
    cols = [r[1] for r in conn.execute("PRAGMA table_info(alerts)") if r[1] != "id"]
    names = ", ".join(cols)
    alerts = conn.execute(f"SELECT {names} FROM alerts WHERE analysis_id = 1 ORDER BY id").fetchall()
    ingest._clear_results(conn, 1)
    add_alert(conn, -60, "203.0.113.250", "10.0.0.250", sid=250)   # an earlier case takes the old id
    conn.executemany(f"INSERT INTO alerts({names}) VALUES ({', '.join('?' * len(cols))})", [tuple(a) for a in alerts])
    run_acp(conn, 1)
    new_id = conn.execute("SELECT id FROM cases WHERE dest_ips_json LIKE '%10.0.0.97%'").fetchone()["id"]
    assert new_id != cid
    page = client.get(f"/cases/{new_id}").text
    assert "<option selected>Closed" in page and "benign</textarea>" in page


def test_new_alerts_since_review(scored):
    from netseer.src.engine.acp import run_acp
    client, conn = scored
    cid = _case(client, conn)
    _review(client, cid, "Reviewed")
    assert "new alert" not in client.get(f"/cases/{cid}").text
    add_alert(conn, 301, "203.0.113.201", "10.0.0.97", sid=202, priority=2)
    run_acp(conn, 1)
    assert "1 new alert since you marked this Reviewed." in client.get(f"/cases/{cid}").text
    assert "+1 new" in client.get("/cases").text
    add_alert(conn, 302, "203.0.113.201", "10.0.0.97", sid=203, priority=2)
    run_acp(conn, 1)
    assert "2 new alerts since" in client.get(f"/cases/{cid}").text


def test_alerts_that_arrive_before_saving_count_as_new(scored):
    from netseer.src.engine.acp import run_acp
    client, conn = scored
    cid = _case(client, conn)
    assert 'name="seen" value="1"' in client.get(f"/cases/{cid}").text
    add_alert(conn, 301, "203.0.113.201", "10.0.0.97", sid=202, priority=2)
    run_acp(conn, 1)
    _review(client, cid, "Closed", seen=1)                # the user read the page before the second alert
    assert "1 new alert since you marked this Closed." in client.get(f"/cases/{cid}").text
    _review(client, cid, "Closed", seen=99)               # never above the real count
    assert conn.execute("SELECT n_alerts FROM case_reviews").fetchone()[0] == 2


def test_home_review_card_hides_closed_case(scored):
    client, conn = scored
    client.get("/cases")
    top = conn.execute("SELECT id FROM cases WHERE band = 'High' ORDER BY score DESC LIMIT 1").fetchone()["id"]
    _review(client, top, "Closed", seen=2)
    text = client.get("/").text
    assert f'href="/cases/{top}#raw-alerts"' not in text
    assert '<a class="stat" href="/cases?status=Closed"><div class="value">1</div>' in text


def test_new_with_empty_note_removes_row_and_analysis_delete_cascades(scored):
    client, conn = scored
    cid = _case(client, conn)
    _review(client, cid, "Reviewed", "n")
    _review(client, cid, "New", "n")                      # New with a note keeps the row
    assert conn.execute("SELECT COUNT(*) FROM case_reviews").fetchone()[0] == 1
    _review(client, cid, "New", "")
    assert conn.execute("SELECT COUNT(*) FROM case_reviews").fetchone()[0] == 0
    _review(client, cid, "Closed")
    conn.execute("DELETE FROM analyses WHERE id = 1")
    assert conn.execute("SELECT COUNT(*) FROM case_reviews").fetchone()[0] == 0


def test_review_note_is_escaped(scored):
    client, conn = scored
    cid = _case(client, conn)
    _review(client, cid, "Reviewed", "<script>alert(1)</script>")
    page = client.get(f"/cases/{cid}").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_init_db_adds_case_reviews_to_an_existing_database(tmp_path):
    path = tmp_path / "old.db"
    db.init_db(path)
    c = db.connect(path)
    c.execute("DROP TABLE case_reviews")
    c.close()
    db.init_db(path)
    c = db.connect(path)
    assert c.execute("SELECT COUNT(*) FROM case_reviews").fetchone()[0] == 0
    c.close()


def test_cases_csv_matches_the_filters_and_blocks_formulas(scored):
    import csv
    import io
    client, conn = scored
    client.get("/cases")
    conn.execute("UPDATE cases SET title = '=1+1' WHERE band = 'High'")

    def rows(query=""):
        r = client.get("/cases.csv" + query)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
        return list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))

    assert len(rows()) == 3
    high = rows("?band=High")
    assert len(high) == 1 and high[0]["Title"] == "'=1+1" and high[0]["Score"] == "73.0" and high[0]["Status"] == "New"
    assert "/cases.csv?band=High" in client.get("/cases?band=High").text
    client.cookies.clear()
    assert client.get("/cases.csv").status_code == 303                      # sign-in required
