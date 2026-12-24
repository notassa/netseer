"""Step 5: contextor (ACP 3–5) on synthetic alerts."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from netseer.src.database import db
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE, is_ssdp_discovery_alert, run_contextor
from netseer.src.engine.logger import direction, parse_networks

T0 = datetime(2026, 10, 21, 9, 0, tzinfo=timezone.utc)
NETS = parse_networks(["10.0.0.0/24"])


@pytest.fixture()
def conn(tmp_path):
    """Database with analysis 1 and LAN 10.0.0.0/24."""
    db.init_db(tmp_path / "t.db")
    c = db.connect(tmp_path / "t.db")
    c.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
    c.execute("INSERT INTO settings(key, value) VALUES ('lan_cidrs', ?)", (json.dumps(["10.0.0.0/24"]),))
    yield c
    c.close()


def add_alert(conn, minute: float, src: str | None, dest: str | None, sid: int = 1000, *, dest_port: int = 22, priority: int = 2,
              classtype: str = "attempted-recon", severity: str | None = None, tactic: str | None = None,
              signature: str | None = None, src_port: int = 40000, proto: str = "TCP", analysis_id: int = 1) -> None:
    """Insert one alert `minute` minutes after T0."""
    conn.execute(
        "INSERT INTO alerts(analysis_id, ts, src_ip, src_port, dest_ip, dest_port, proto, sid, signature, classtype, "
        "priority, sig_severity, mitre_tactic, direction, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}')",
        (analysis_id, (T0 + timedelta(minutes=minute)).isoformat(), src, src_port, dest, dest_port, proto, sid,
         signature or f"Signature {sid}", classtype, priority, severity, tactic, direction(src, dest, NETS)))


def cases(conn) -> list:
    return conn.execute("SELECT * FROM cases WHERE analysis_id = 1 ORDER BY id").fetchall()


def test_aggregation_gap_splits_groups(conn):
    for m in (0, 1, 2, 3):
        add_alert(conn, m, "203.0.113.9", "10.0.0.5")
    add_alert(conn, 10, "203.0.113.9", "10.0.0.5")      # 7 min of silence > 300 s → a new group
    n_groups, n_cases = run_contextor(conn, 1)
    counts = [r["count"] for r in conn.execute("SELECT count FROM alert_groups ORDER BY first_seen")]
    assert (n_groups, counts) == (2, [4, 1])
    assert n_cases == 2                             # same key twice is not a correlation rule
    assert {r["rule"] for r in cases(conn)} == {"single"}


def test_r1_same_pair_different_sids(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.5", sid=2)
    add_alert(conn, 6, "203.0.113.9", "10.0.0.6", sid=3)   # other victim: separate
    run_contextor(conn, 1)
    rows = cases(conn)
    assert sorted(r["rule"] for r in rows) == ["R1", "single"]
    r1 = next(r for r in rows if r["rule"] == "R1")
    assert r1["n_alerts"] == 2 and r1["title"] == "203.0.113.9 → 10.0.0.5: 2 different signatures"


@pytest.mark.parametrize("n_dest", [5, 6])
def test_r2_needs_five_destinations_and_uses_neutral_wording(conn, n_dest):
    for i in range(n_dest):
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, classtype="policy-violation")
    for i in range(4):
        add_alert(conn, i, "198.51.100.7", f"10.0.0.{10 + i}", sid=8, classtype="policy-violation")
    run_contextor(conn, 1)
    rows = cases(conn)
    assert sorted(r["rule"] for r in rows) == ["R2"] + ["single"] * 4
    r2 = next(r for r in rows if r["rule"] == "R2")
    assert len(json.loads(r2["dest_ips_json"])) == n_dest
    assert r2["title"] == f"Alerts across {n_dest} destination addresses"


def test_r3_many_sources_one_destination(conn):
    for i in range(6):
        add_alert(conn, i, f"198.51.100.{i + 1}", "10.0.0.5", sid=9)
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["R3"]
    assert rows[0]["title"].startswith("6 sources → 10.0.0.5")


def test_r4_tactic_progression_on_one_host(conn):
    add_alert(conn, 0, "10.0.0.23", "10.0.0.5", sid=11, tactic="TA0007", classtype="policy-violation")
    add_alert(conn, 4, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0001", classtype="attempted-user")
    add_alert(conn, 9, "10.0.0.23", "203.0.113.50", sid=13, tactic="TA0011", dest_port=443, classtype="trojan-activity")
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["R4"]
    assert rows[0]["title"] == ("Tactic progression on 10.0.0.23: Discovery → Initial Access → Command and Control")
    ev = json.loads(rows[0]["evidence_json"])
    assert [t["name"] for t in ev["tactics"]] == ["Discovery", "Initial Access", "Command and Control"]


def test_r2_r3_need_the_same_signature(conn):
    for i in range(5):                                  # 5 destinations, but 5 different signatures: not a sweep
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=20 + i)
    for i in range(5):                                  # 5 sources, but 5 different signatures: not a fan-in
        add_alert(conn, i, f"198.51.100.{i + 1}", "10.0.0.99", sid=30 + i)
    run_contextor(conn, 1)
    assert [r["rule"] for r in cases(conn)] == ["single"] * 10


def test_r4_needs_a_forward_kill_chain_step(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=13, tactic="TA0011")   # C2 first …
    add_alert(conn, 4, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0001")    # … then Initial Access: backwards
    run_contextor(conn, 1)
    assert [r["rule"] for r in cases(conn)] == ["single", "single"]


def test_outside_correlation_window_does_not_link(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 45, "203.0.113.9", "10.0.0.5", sid=2)   # 45 min later > 30 min window
    run_contextor(conn, 1)
    assert [r["rule"] for r in cases(conn)] == ["single", "single"]
    conn.execute("INSERT INTO settings(key, value) VALUES ('correlation_window_min', '60')")
    run_contextor(conn, 1)                                  # a wider window links them (and rebuilds cleanly)
    assert [r["rule"] for r in cases(conn)] == ["R1"]


def test_recon_stays_its_own_case(conn):
    for i in range(5):                                      # recon sweep …
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, tactic="TA0043")
    add_alert(conn, 6, "203.0.113.9", "10.0.0.10", sid=8, tactic="TA0001", classtype="attempted-admin")  # … then an exploit
    run_contextor(conn, 1)
    assert sorted(r["rule"] for r in cases(conn)) == ["R2", "single"]   # no R1/R4 across recon and the exploit


def test_several_rules_recorded_strongest_first(conn):
    for i in range(5):                                      # R2 sweep …
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, tactic="TA0001", classtype="attempted-user")
    add_alert(conn, 6, "203.0.113.9", "10.0.0.10", sid=8, tactic="TA0002",        # … + R1 and R4 on 10.0.0.10
              classtype="attempted-admin")
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["R4,R1,R2"]
    assert rows[0]["n_alerts"] == 6
    groups = conn.execute("SELECT COUNT(*) FROM case_groups").fetchone()[0]
    assert groups == 6
    ev = json.loads(rows[0]["evidence_json"])
    assert ev["link_version"] == 1
    assert [l["rule"] for l in ev["links"]] == ["R1", "R2", "R4"]
    r1, r2, r4 = ev["links"]
    gids = {(r["dest_ip"], r["sid"]): r["id"] for r in conn.execute("SELECT id, dest_ip, sid FROM alert_groups")}
    assert r2["scope"] == {"source": "203.0.113.9", "sid": 7, "destinations": 5, "destination_missing": False}
    assert r2["group_ids"] == [gids[(f"10.0.0.{10 + i}", 7)] for i in range(5)]
    assert r2["first_seen"] == T0.isoformat()
    assert r2["last_seen"] == (T0 + timedelta(minutes=4)).isoformat()
    assert r1["scope"] == {"source": "203.0.113.9", "destination": "10.0.0.10"}
    assert r1["group_ids"] == [gids[("10.0.0.10", 7)], gids[("10.0.0.10", 8)]]
    assert r1["first_seen"] == T0.isoformat()
    assert r1["last_seen"] == (T0 + timedelta(minutes=6)).isoformat()
    assert r4["scope"] == {"host": "10.0.0.10"}
    assert r4["group_ids"] == r1["group_ids"]


def test_r2_records_unknown_destination(conn):
    for i in range(4):
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, classtype="policy-violation")
    add_alert(conn, 4, "203.0.113.9", None, sid=7, classtype="policy-violation")
    run_contextor(conn, 1)
    row = cases(conn)[0]
    assert row["rule"] == "R2"
    (link,) = json.loads(row["evidence_json"])["links"]
    assert link["scope"]["destinations"] == 4
    assert link["scope"]["destination_missing"] is True


def test_link_provenance_survives_rebuild_and_is_scoped(conn):
    for i in range(5):
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, classtype="policy-violation")
    run_contextor(conn, 1)
    first = conn.execute("SELECT id, evidence_json FROM cases WHERE rule = 'R2'").fetchone()
    first_id, first_link = first["id"], json.loads(first["evidence_json"])["links"][0]
    members = {r["group_id"] for r in conn.execute("SELECT group_id FROM case_groups WHERE case_id = ?", (first_id,))}
    assert set(first_link["group_ids"]) == members
    assert members <= {r["id"] for r in conn.execute("SELECT id FROM alert_groups WHERE analysis_id = 1")}

    run_contextor(conn, 1)                      # a rebuild keeps the case id; links stay scoped to the analysis
    second = conn.execute("SELECT id, evidence_json FROM cases WHERE rule = 'R2'").fetchone()
    assert second["id"] == first_id
    second_link = json.loads(second["evidence_json"])["links"][0]
    assert set(second_link["group_ids"]) == {r["group_id"] for r in
                                             conn.execute("SELECT group_id FROM case_groups WHERE case_id = ?", (first_id,))}
    assert set(second_link["group_ids"]) <= {r["id"] for r in conn.execute("SELECT id FROM alert_groups WHERE analysis_id = 1")}

    # A second analysis scopes its own groups and links.
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'b', 'offline', 'done', 'x')")
    for i in range(5):
        add_alert(conn, i, "203.0.113.9", f"10.0.0.{10 + i}", sid=7, classtype="policy-violation", analysis_id=2)
    run_contextor(conn, 2)
    a2_link = json.loads(conn.execute(
        "SELECT evidence_json FROM cases WHERE analysis_id = 2 AND rule = 'R2'").fetchone()["evidence_json"])["links"][0]
    assert set(a2_link["group_ids"]) <= {r["id"] for r in conn.execute("SELECT id FROM alert_groups WHERE analysis_id = 2")}


def test_reduction_counted(conn):
    for m in range(100):
        add_alert(conn, m * 0.1, "203.0.113.9", "10.0.0.5")
    n_groups, n_cases = run_contextor(conn, 1)
    assert (n_groups, n_cases) == (1, 1)
    group = conn.execute("SELECT * FROM alert_groups").fetchone()
    assert group["count"] == 100 and len(json.loads(group["alert_ids_json"])) == 100


SSDP_SIGNATURE = "ET DOS Possible SSDP Amplification Scan in Progress"


def _add_ssdp(conn, *, proto: str = "UDP", dest_port: int = 1900, sid: int = 2019102) -> None:
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=sid, dest_port=dest_port, proto=proto,
              classtype="attempted-dos", signature=SSDP_SIGNATURE)


def test_ssdp_discovery_single_case_title(conn):
    _add_ssdp(conn)
    assert is_ssdp_discovery_alert(2019102, "udp", 1900) and not is_ssdp_discovery_alert(2019102, "tcp", 1900)
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["single"]
    assert rows[0]["title"] == SSDP_DISCOVERY_TITLE
    assert rows[0]["n_alerts"] == 1


def test_migrate_ssdp_discovery_title_is_idempotent(conn):
    _add_ssdp(conn)
    run_contextor(conn, 1)
    legacy = "ET DOS Possible SSDP Amplification Scan in Progress: 203.0.113.9 → 10.0.0.5"
    conn.execute("UPDATE cases SET title = ? WHERE analysis_id = 1", (legacy,))
    db._migrate(conn)                                          # second init/migration rewrites the title only
    row = conn.execute("SELECT title, n_alerts FROM cases WHERE analysis_id = 1").fetchone()
    assert row["title"] == SSDP_DISCOVERY_TITLE and row["n_alerts"] == 1
    db._migrate(conn)                                          # and it stays put on the next startup
    assert conn.execute("SELECT title FROM cases WHERE analysis_id = 1").fetchone()["title"] == SSDP_DISCOVERY_TITLE


@pytest.mark.parametrize("sid, proto, dest_port", [(2019101, "UDP", 1900), (2019102, "TCP", 1900),
                                                   (2019102, "UDP", 1901)])
def test_ssdp_discovery_near_miss_keeps_signature_title(conn, sid, proto, dest_port):
    _add_ssdp(conn, sid=sid, proto=proto, dest_port=dest_port)
    run_contextor(conn, 1)
    title = cases(conn)[0]["title"]
    assert title != SSDP_DISCOVERY_TITLE
    assert title.startswith(SSDP_SIGNATURE)
