"""Step 6: scorer and roll-up; the sourced worked example must reproduce exactly."""

from __future__ import annotations

import json

import pytest

from netseer.src.engine import scorer
from netseer.src.engine.acp import needs_acp, run_acp
from netseer.tests.test_contextor import add_alert, conn  # noqa: F401 - fixture

SERVER, WORKSTATION = "10.0.0.5", "10.0.0.23"


def worked_example(conn) -> None:
    """Seed analysis 1: a flagged multi-tactic High case, a Medium case, a Note case and a checksum alert."""
    conn.execute("INSERT INTO devices(analysis_id, ip, type, attributed) VALUES (1, ?, 'server', 1)", (SERVER,))
    conn.execute("INSERT INTO devices(analysis_id, ip, type, attributed) VALUES (1, ?, 'workstation', 1)",
                 (WORKSTATION,))
    add_alert(conn, 0, "203.0.113.9", WORKSTATION, sid=11, tactic="TA0001,TA0002", priority=1,
              classtype="trojan-activity", signature="C2 beacon")
    add_alert(conn, 5, "203.0.113.9", WORKSTATION, sid=12, tactic="TA0003", priority=2,
              classtype="attempted-user", signature="Suspicious login")
    add_alert(conn, 10, "203.0.113.9", SERVER, sid=21, priority=2, classtype="attempted-recon",
              signature="Port scan")
    add_alert(conn, 20, "198.51.100.66", SERVER, sid=31, priority=4, classtype="not-suspicious",
              signature="Info alert")
    add_alert(conn, 30, "203.0.113.9", SERVER, sid=2200073)


# --- pure model --------------------------------------------------------------------------------------------------

def test_device_risk_worked_example():
    assert round(scorer.device_risk([70, 45, 21, 21, 21]), 2) == 36.44


def test_device_risk_single_high_is_about_28():
    assert round(scorer.device_risk([73]), 1) == 28.2


def test_device_risk_empty_is_zero():
    assert scorer.device_risk([]) == 0.0


@pytest.mark.parametrize("percent, expected", [
    (19.99, "Info"), (20, "Low"), (40, "Medium"), (70, "High"), (90, "High"), (90.01, "Critical"),
])
def test_risk_level_edges(percent, expected):
    assert scorer.risk_level(percent) == expected


def test_alert_score_priority_map():
    assert scorer.alert_score(1) == ("High", 73)
    assert scorer.alert_score(2) == ("Medium", 47)
    assert scorer.alert_score(3) == ("Low", 21)
    assert scorer.alert_score(4) is None
    assert scorer.alert_score(None) is None


# --- end to end through the contextor and the database -------------------------------------------------------------

def test_case_band_is_the_highest_severity(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    add_alert(conn, 1, "203.0.113.9", SERVER, sid=2, priority=3, classtype="attempted-recon")
    run_acp(conn, 1)
    inc = conn.execute("SELECT * FROM cases").fetchone()
    assert inc["band"] == "High" and inc["score"] == 73
    assert inc["likelihood"] is None and inc["impact"] is None
    f = json.loads(inc["factors_json"])
    assert f["model_version"] == "A5-2.2"
    assert f["severity"] == "High" and f["score"] == 73
    assert f["rules"] == ["pair"]
    assert f["deciding_alert"]["priority"] == 1


def test_note_case(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=4, classtype="not-suspicious")
    run_acp(conn, 1)
    inc = conn.execute("SELECT * FROM cases").fetchone()
    assert inc["band"] == "Note" and inc["score"] is None
    f = json.loads(inc["factors_json"])
    assert f["severity"] is None and f["score"] is None
    assert f["deciding_alert"]["priority"] == 4


def test_roll_up_thirty_day_lookback_excludes_older_alerts(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    add_alert(conn, -(31 * 24 * 60), "203.0.113.9", SERVER, sid=2, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    risk = conn.execute("SELECT risk FROM devices WHERE ip = ?", (SERVER,)).fetchone()[0]
    assert risk == pytest.approx(scorer.device_risk([73]) / 100)


def _server_risk(conn) -> float:
    return conn.execute("SELECT risk FROM devices WHERE ip = ?", (SERVER,)).fetchone()[0]


def test_repeats_of_one_rule_count_once_but_all_alerts_are_counted(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    for i in range(50):
        add_alert(conn, i, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    assert _server_risk(conn) == pytest.approx(scorer.device_risk([73]) / 100)
    assert scorer.device_alert_counts(conn, 1)[SERVER] == (50, 1)


def test_same_rule_uses_its_highest_score_once(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=3, classtype="attempted-admin")
    add_alert(conn, 1, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    assert _server_risk(conn) == pytest.approx(scorer.device_risk([73]) / 100)


def test_two_rules_count_as_two(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    add_alert(conn, 1, "203.0.113.9", SERVER, sid=2, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    assert _server_risk(conn) == pytest.approx(scorer.device_risk([73, 73]) / 100)
    assert scorer.device_alert_counts(conn, 1)[SERVER] == (2, 2)


def test_alert_counts_leave_out_alerts_older_than_thirty_days(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    add_alert(conn, -(31 * 24 * 60), "203.0.113.9", SERVER, sid=2, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    assert scorer.device_alert_counts(conn, 1)[SERVER] == (1, 1)


def test_risk_note_wording():
    assert scorer.risk_note((5420, 413)) == "5,420 alerts from 413 rules"
    assert scorer.risk_note((1, 1)) == "1 alert from 1 rule"
    assert scorer.risk_note((0, 0)) == "" and scorer.risk_note(None) == ""


def test_roll_up_flag_adds_one_score_of_73(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    add_alert(conn, 0, SERVER, "203.0.113.50", sid=11, tactic="TA0001,TA0002", priority=1,
              classtype="trojan-activity")
    add_alert(conn, 5, "203.0.113.9", SERVER, sid=12, tactic="TA0003", priority=2, classtype="attempted-user")
    run_acp(conn, 1)
    risk = conn.execute("SELECT risk FROM devices WHERE ip = ?", (SERVER,)).fetchone()[0]
    assert risk == pytest.approx(scorer.device_risk([73, 47, 73]) / 100)


def test_device_levels_from_stored_risk(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type, criticality, attributed) VALUES (1, ?, 'server', 9, 1)",
                 (SERVER,))
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    levels = scorer.device_levels(conn, 1)
    assert levels[SERVER] == "Low"       # 73 alone is ~28 → Low


def test_checksum_only_analysis_does_not_need_acp(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=2200073)
    assert needs_acp(conn, 1) is False


def test_old_model_version_rebuilds_once(conn):  # noqa: F811
    add_alert(conn, 0, "203.0.113.9", SERVER, sid=1, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    assert needs_acp(conn, 1) is False
    conn.execute("UPDATE cases SET factors_json = json_set(factors_json, '$.model_version', 'A5-1.2') "
                 "WHERE analysis_id = 1")
    assert needs_acp(conn, 1) is True
    run_acp(conn, 1)
    assert needs_acp(conn, 1) is False


def test_roll_up_counts_an_alert_once_and_keeps_a_whole_second_last_alert(conn):  # noqa: F811
    conn.execute("INSERT INTO devices(analysis_id, ip, type) VALUES (1, ?, 'server')", (SERVER,))
    add_alert(conn, 0, SERVER, SERVER, sid=1, priority=1)
    conn.execute("UPDATE alerts SET ts = '2026-01-01T00:00:00.000000+00:00'")
    run_acp(conn, 1)
    assert conn.execute("SELECT risk FROM devices").fetchone()[0] == pytest.approx(scorer.device_risk([73]) / 100)
