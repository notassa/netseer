"""Step 5: contextor (ACP 3-5) on synthetic alerts."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from netseer.src.database import db
from netseer.src.engine.contextor import (SSDP_DISCOVERY_TITLE, checksum_left_out,
                                          is_ssdp_discovery_alert, run_contextor)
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


def add_alert(conn, minute: float, src: str | None, dest: str | None, sid: int = 1000, *, dest_port: int = 22,
              priority: int = 2, classtype: str = "attempted-recon", severity: str | None = None,
              tactic: str | None = None, signature: str | None = None, src_port: int = 40000,
              proto: str = "TCP", analysis_id: int = 1) -> None:
    """Insert one alert `minute` minutes after T0."""
    conn.execute(
        "INSERT INTO alerts(analysis_id, ts, src_ip, src_port, dest_ip, dest_port, proto, sid, signature, classtype, "
        "priority, sig_severity, mitre_tactic, direction, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}')",
        (analysis_id, (T0 + timedelta(minutes=minute)).isoformat(), src, src_port, dest, dest_port, proto, sid,
         signature or f"Signature {sid}", classtype, priority, severity, tactic, direction(src, dest, NETS)))


def cases(conn) -> list:
    return conn.execute("SELECT * FROM cases WHERE analysis_id = 1 ORDER BY id").fetchall()


def test_case_window_is_five_hours_from_the_first_alert(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 5 * 60, "203.0.113.9", "10.0.0.5", sid=2)          # exactly 5 h: joins
    add_alert(conn, 5 * 60 + 1 / 60, "203.0.113.9", "10.0.0.5", sid=3)  # 5 h + 1 s: a new case
    n_groups, n_cases = run_contextor(conn, 1)
    assert (n_groups, n_cases) == (3, 2)
    assert sorted(r["n_alerts"] for r in cases(conn)) == [1, 2]


def test_reversed_direction_is_another_case(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 1, "10.0.0.5", "203.0.113.9", sid=2)
    run_contextor(conn, 1)
    assert len(cases(conn)) == 2


def test_different_signatures_same_pair_join(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.5", sid=2)
    run_contextor(conn, 1)
    rows = cases(conn)
    assert len(rows) == 1 and rows[0]["rule"] == "pair" and rows[0]["n_alerts"] == 2


def test_checksum_alerts_form_nothing_but_stay_and_are_counted(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=2200073)
    add_alert(conn, 1, "203.0.113.9", "10.0.0.5", sid=2200079)
    add_alert(conn, 2, "203.0.113.9", "10.0.0.5", sid=1000)
    n_groups, n_cases = run_contextor(conn, 1)
    assert (n_groups, n_cases) == (1, 1)
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = 1").fetchone()[0] == 3
    assert checksum_left_out(conn, 1) == 2


def test_checksum_only_forms_nothing(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=2200073)
    n_groups, n_cases = run_contextor(conn, 1)
    assert (n_groups, n_cases) == (0, 0)


def test_multi_tactic_flags_host(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=11, tactic="TA0001,TA0002", priority=1,
              classtype="trojan-activity")
    add_alert(conn, 5, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0003", priority=2,
              classtype="attempted-user")
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["pair,multi-tactic", "pair,multi-tactic"]
    ev = [json.loads(r["evidence_json"])["multi_tactic"] for r in rows]
    assert all(len(x) == 1 for x in ev)
    flag = ev[0][0]
    assert ev[1][0] == flag
    assert flag["host"] == "10.0.0.23"
    assert flag["sids"] == [11, 12]
    assert set(flag["tactics"]) == {"TA0001", "TA0002", "TA0003"}
    assert flag["n_alerts"] == 2


def test_multi_tactic_not_flagged_with_two_tactics(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=11, tactic="TA0001", priority=1)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0002", priority=2)
    run_contextor(conn, 1)
    assert all(r["rule"] == "pair" for r in cases(conn))


def test_multi_tactic_not_flagged_with_one_sid(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=11, tactic="TA0001,TA0002", priority=1)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.23", sid=11, tactic="TA0003", priority=2)
    run_contextor(conn, 1)
    assert all(r["rule"] == "pair" for r in cases(conn))


def test_multi_tactic_not_flagged_low_priority(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=11, tactic="TA0001,TA0002", priority=3)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0003", priority=3)
    run_contextor(conn, 1)
    assert all(r["rule"] == "pair" for r in cases(conn))


def test_multi_tactic_not_flagged_over_eight_hours(conn):
    add_alert(conn, 0, "10.0.0.23", "203.0.113.50", sid=11, tactic="TA0001,TA0002", priority=1)
    add_alert(conn, 8 * 60 + 1, "203.0.113.9", "10.0.0.23", sid=12, tactic="TA0003", priority=2)
    run_contextor(conn, 1)
    assert all(r["rule"] == "pair" for r in cases(conn))


def test_case_id_kept_on_rebuild(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1)
    add_alert(conn, 5, "203.0.113.9", "10.0.0.5", sid=2)
    run_contextor(conn, 1)
    first_id = conn.execute("SELECT id FROM cases WHERE analysis_id = 1").fetchone()[0]
    run_contextor(conn, 1)
    assert conn.execute("SELECT id FROM cases WHERE analysis_id = 1").fetchone()[0] == first_id


def test_title_uses_unknown_for_one_missing_address(conn):
    add_alert(conn, 0, "203.0.113.9", None, sid=1, signature="Foo")
    run_contextor(conn, 1)
    assert cases(conn)[0]["title"] == "Foo: 203.0.113.9 → unknown"


def test_title_no_addresses_form(conn):
    add_alert(conn, 0, None, None, sid=1, signature="Foo")
    run_contextor(conn, 1)
    assert cases(conn)[0]["title"] == "Foo (no addresses)"


SSDP_SIGNATURE = "ET DOS Possible SSDP Amplification Scan in Progress"


def _add_ssdp(conn, *, proto: str = "UDP", dest_port: int = 1900, sid: int = 2019102) -> None:
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=sid, dest_port=dest_port, proto=proto,
              classtype="attempted-dos", signature=SSDP_SIGNATURE)


def test_ssdp_discovery_single_case_title(conn):
    _add_ssdp(conn)
    assert is_ssdp_discovery_alert(2019102, "udp", 1900) and not is_ssdp_discovery_alert(2019102, "tcp", 1900)
    run_contextor(conn, 1)
    rows = cases(conn)
    assert [r["rule"] for r in rows] == ["pair"]
    assert rows[0]["title"] == SSDP_DISCOVERY_TITLE
    assert rows[0]["n_alerts"] == 1


@pytest.mark.parametrize("sid, proto, dest_port", [(2019101, "UDP", 1900), (2019102, "TCP", 1900),
                                                   (2019102, "UDP", 1901)])
def test_ssdp_discovery_near_miss_keeps_signature_title(conn, sid, proto, dest_port):
    _add_ssdp(conn, sid=sid, proto=proto, dest_port=dest_port)
    run_contextor(conn, 1)
    title = cases(conn)[0]["title"]
    assert title != SSDP_DISCOVERY_TITLE
    assert title.startswith(SSDP_SIGNATURE)
