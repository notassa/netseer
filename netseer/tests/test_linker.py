"""Step 7: linker (ACP L1) findings on synthetic alerts."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from netseer.src.engine.acp import run_acp
from netseer.src.engine.contextor import run_contextor
from netseer.src.engine.linker import run_linker
from netseer.tests.test_contextor import T0, conn  # noqa: F401 - fixture and constant


def add_alert(conn, minute: float, src: str | None, dest: str | None, sid: int = 1000, *,
              priority: int = 2, category: str | None = "attempted-recon", analysis_id: int = 1) -> int:
    """Insert one alert `minute` minutes after T0 with a category; returns its id."""
    cur = conn.execute(
        "INSERT INTO alerts(analysis_id, ts, src_ip, dest_ip, sid, signature, category, priority, raw_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}')",
        (analysis_id, (T0 + timedelta(minutes=minute)).isoformat(), src, dest, sid,
         f"Signature {sid}", category, priority))
    return cur.lastrowid


def test_two_sources_one_internal_target(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "198.51.100.1", "10.0.0.5", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 1
    f = conn.execute("SELECT * FROM findings").fetchone()
    assert f["role"] == "target" and f["host"] == "10.0.0.5"
    assert f["n_peers"] == 2 and f["n_alerts"] == 2 and f["n_signatures"] == 2
    assert f["band"] == "Medium"
    assert conn.execute("SELECT COUNT(*) FROM finding_cases").fetchone()[0] == 2


def test_one_peer_or_different_categories_give_nothing(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "203.0.113.9", "10.0.0.5", sid=2, category="attempted-recon")
    add_alert(conn, 2, "198.51.100.1", "10.0.0.5", sid=3, category="attempted-admin")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 0
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_one_internal_source_two_external_destinations(conn):
    add_alert(conn, 0, "10.0.0.5", "203.0.113.9", sid=1, category="attempted-recon")
    add_alert(conn, 1, "10.0.0.5", "198.51.100.1", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 1
    f = conn.execute("SELECT * FROM findings").fetchone()
    assert f["role"] == "actor" and f["host"] == "10.0.0.5" and f["n_peers"] == 2


def test_window_exactly_five_hours(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 5 * 60, "198.51.100.1", "10.0.0.5", sid=2, category="attempted-recon")          # exactly 5 h: joins
    add_alert(conn, 5 * 60 + 1 / 60, "203.0.113.10", "10.0.0.5", sid=3, category="attempted-recon")  # 5 h + 1 s: new bucket
    add_alert(conn, 5 * 60 + 2 / 60, "198.51.100.2", "10.0.0.5", sid=4, category="attempted-recon")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 2
    assert sorted(r["n_alerts"] for r in conn.execute("SELECT n_alerts FROM findings")) == [2, 2]


@pytest.mark.parametrize("dest, extra", [
    ("10.0.0.5", {"priority": 3}), ("10.0.0.5", {"sid": 2200073}), ("10.0.0.5", {"category": None}),
    ("192.0.2.7", {})], ids=["low", "checksum", "no-category", "external-only"])
def test_excluded_alerts_give_nothing(conn, dest, extra):
    # Two peers each time, so only the filter under test can prevent the finding.
    add_alert(conn, 0, "203.0.113.9", dest, **extra)
    add_alert(conn, 1, "198.51.100.1", dest, **extra)
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 0


def test_one_case_in_two_findings(conn):
    add_alert(conn, 0, "10.0.0.5", "10.0.0.6", sid=1, category="attempted-recon")
    add_alert(conn, 1, "10.0.0.8", "10.0.0.6", sid=2, category="attempted-recon")
    add_alert(conn, 2, "10.0.0.5", "10.0.0.9", sid=3, category="attempted-recon")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 2
    case_id = conn.execute("SELECT id FROM cases WHERE src_ips_json = ? AND dest_ips_json = ?",
                           (json.dumps(["10.0.0.5"]), json.dumps(["10.0.0.6"]))).fetchone()[0]
    assert len(conn.execute("SELECT finding_id FROM finding_cases WHERE case_id = ?", (case_id,)).fetchall()) == 2


def test_band_from_own_alerts_not_linked_case(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, priority=2, category="attempted-recon")
    add_alert(conn, 1, "198.51.100.1", "10.0.0.5", sid=2, priority=2, category="attempted-recon")
    add_alert(conn, 2, "203.0.113.9", "10.0.0.5", sid=3, priority=1, category="attempted-admin")
    run_acp(conn, 1)
    assert conn.execute("SELECT band FROM findings").fetchone()[0] == "Medium"
    assert conn.execute("SELECT band FROM cases WHERE src_ips_json = ?",
                        (json.dumps(["203.0.113.9"]),)).fetchone()[0] == "High"
    add_alert(conn, 3, "203.0.113.10", "10.0.0.5", sid=4, priority=1, category="attempted-recon")
    run_acp(conn, 1)
    assert conn.execute("SELECT band FROM findings").fetchone()[0] == "High"


def test_finding_id_kept_across_rebuild_and_update(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "198.51.100.1", "10.0.0.5", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    run_linker(conn, 1)
    first_id = conn.execute("SELECT id FROM findings").fetchone()[0]
    run_contextor(conn, 1)
    run_linker(conn, 1)
    assert conn.execute("SELECT id FROM findings").fetchone()[0] == first_id
    add_alert(conn, 2, "203.0.113.10", "10.0.0.5", sid=3, category="attempted-recon")
    run_contextor(conn, 1)
    run_linker(conn, 1)
    row = conn.execute("SELECT id, n_alerts FROM findings").fetchone()
    assert row["id"] == first_id and row["n_alerts"] == 3


def test_finding_deleted_when_gone(conn):
    gone = add_alert(conn, 0, "198.51.100.1", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "203.0.113.9", "10.0.0.5", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    assert run_linker(conn, 1) == 1
    conn.execute("UPDATE alerts SET category = 'attempted-admin' WHERE id = ?", (gone,))
    assert run_linker(conn, 1) == 0
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM finding_cases").fetchone()[0] == 0


def test_linker_does_not_change_cases(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "198.51.100.1", "10.0.0.5", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    before = [tuple(r) for r in conn.execute("SELECT * FROM cases ORDER BY id")]
    run_linker(conn, 1)
    after = [tuple(r) for r in conn.execute("SELECT * FROM cases ORDER BY id")]
    assert before == after


def test_clear_results_removes_findings(conn):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    add_alert(conn, 1, "198.51.100.1", "10.0.0.5", sid=2, category="attempted-recon")
    run_contextor(conn, 1)
    run_linker(conn, 1)
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    from netseer.src.engine.ingest import _clear_results
    _clear_results(conn, 1)
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM finding_cases").fetchone()[0] == 0


def test_linker_failure_leaves_needs_acp_true(conn, monkeypatch):
    add_alert(conn, 0, "203.0.113.9", "10.0.0.5", sid=1, category="attempted-recon")
    from netseer.src.engine import acp

    def boom(c, aid):
        raise RuntimeError("boom")

    monkeypatch.setattr(acp, "run_linker", boom)
    with pytest.raises(RuntimeError):
        acp.run_acp(conn, 1)
    assert acp.needs_acp(conn, 1) is True
