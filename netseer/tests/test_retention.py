"""Data retention: sessions expire 90 days after their last run unless kept, busy or not analysed yet."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netseer.src.config import setting_defaults
from netseer.src.engine import ingest, retention
from netseer.tests.test_auth import admin_client, csrf  # noqa: F401 - fixture
from netseer.tests.test_contextor import conn  # noqa: F401 - fixture


def _ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


def _add(conn, id_, created, *, stopped=None, status="done", mode="offline", kept=None):  # noqa: F811
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at, stopped_at, kept_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (id_, f"s{id_}", mode, status, _ago(created), stopped is not None and _ago(stopped) or None, kept))


def _ids(conn):  # noqa: F811
    return [r[0] for r in conn.execute("SELECT id FROM analyses WHERE id >= 10 ORDER BY id")]


def test_default_is_90_days():
    assert setting_defaults()["retention_days"] == 90 == retention.MIN_DAYS


def test_failed_file_removal_is_reported_and_retried(conn, tmp_path, monkeypatch):  # noqa: F811
    _add(conn, 10, 91)
    files = ingest.pcap_dir(tmp_path, 10)
    files.mkdir(parents=True)
    (files / "a.pcap").write_bytes(b"x")

    def deny(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(ingest.shutil, "rmtree", deny)
    assert retention.sweep(conn, tmp_path) == 0
    assert _ids(conn) == [10] and files.exists()
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'retention_error'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_expired'").fetchone()[0] == 0

    monkeypatch.undo()
    assert retention.sweep(conn, tmp_path) == 1
    assert _ids(conn) == [] and not files.exists()
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_expired'").fetchone()[0] == 1


def test_sweep_deletes_only_expired_sessions(conn, tmp_path):  # noqa: F811
    _add(conn, 10, 91)                                    # expired
    _add(conn, 11, 89)                                    # too young
    _add(conn, 12, 200, stopped=5)                        # old, but analysed again 5 days ago
    _add(conn, 13, 200, kept="2026-01-01T00:00:00+00:00")  # exempt
    _add(conn, 14, 200, status="processing")              # busy
    _add(conn, 15, 200, status="running", mode="live")    # live session still open
    _add(conn, 16, 200, status="pending")                 # not analysed yet
    _add(conn, 17, 200, stopped=95, status="stopped", mode="live")
    files = ingest.pcap_dir(tmp_path, 10)
    files.mkdir(parents=True)
    (files / "a.pcap").write_bytes(b"x")

    assert retention.sweep(conn, tmp_path) == 2
    assert _ids(conn) == [11, 12, 13, 14, 15, 16]
    assert not files.exists()
    assert [r[0] for r in conn.execute("SELECT detail FROM audit_log WHERE action = 'analysis_expired' ORDER BY id")] == ["10: s10", "17: s17"]


def test_zero_days_never_deletes(conn, tmp_path):  # noqa: F811
    conn.execute("INSERT INTO settings(key, value) VALUES ('retention_days', '0')")
    _add(conn, 10, 5000)
    assert retention.sweep(conn, tmp_path) == 0 and _ids(conn) == [10]


def test_one_failure_does_not_stop_the_sweep(conn, tmp_path, monkeypatch):  # noqa: F811
    _add(conn, 10, 100)
    _add(conn, 11, 100)
    real = ingest.delete_analysis

    def flaky(c, d, analysis_id):
        if analysis_id == 10:
            raise ValueError("busy")
        real(c, d, analysis_id)

    monkeypatch.setattr(ingest, "delete_analysis", flaky)
    assert retention.sweep(conn, tmp_path) == 1 and _ids(conn) == [10]
    assert conn.execute("SELECT detail FROM audit_log WHERE action = 'retention_error'").fetchone()[0] == "analysis 10: busy"


def test_keep_button_exempts_and_ends_exemption(admin_client):  # noqa: F811
    from netseer.src.database import db
    conn = db.connect(admin_client.app.state.db_path)  # noqa: F811
    _add(conn, 10, 80)
    token = csrf(admin_client, "/network")
    assert "deleted after" in admin_client.get("/network").text
    assert admin_client.post("/network/analyses/10/keep", data={"csrf_token": token, "keep": "1"}).status_code == 303
    page = admin_client.get("/network").text
    assert "Kept: not deleted automatically" in page and "Stop keeping" in page
    admin_client.post("/network/analyses/10/keep", data={"csrf_token": token})
    assert conn.execute("SELECT kept_at FROM analyses WHERE id = 10").fetchone()[0] is None
    assert admin_client.post("/network/analyses/10/keep", data={"keep": "1"}).status_code == 400
    conn.close()


@pytest.mark.parametrize("value, ok", [("0", True), ("90", True), ("365", True), ("1", False), ("89", False), ("-1", False)])
def test_setting_refuses_less_than_90_days(admin_client, value, ok):  # noqa: F811
    from netseer.src.config import get_setting
    from netseer.src.database import db
    admin_client.post("/settings/config", data={"csrf_token": csrf(admin_client, "/settings"), "max_upload_mb": "2048",
                                                "live_interval_s": "30", "retention_days": value, "data_unit": "byte",
                                                "lan_cidrs": "10.0.0.0/8"})
    conn = db.connect(admin_client.app.state.db_path)  # noqa: F811
    assert int(get_setting(conn, "retention_days")) == (int(value) if ok else 90)
    conn.close()
