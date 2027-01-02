"""Offline ingest: validation, storage, merge order, and the full upload → Suricata → logger pipeline."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from netseer.src.database import db
from netseer.src.api.routers import network
from netseer.src.engine import ingest
from netseer.tests import pcapgen
from netseer.tests.test_auth import USER_PW, csrf

RULES = "/var/lib/suricata/rules/suricata.rules"
needs_suricata = pytest.mark.skipif(
    not (shutil.which("suricata") and os.access(RULES, os.R_OK)),
    reason="Suricata rules not readable (run as a member of the 'suricata' group)",
)


@pytest.fixture()
def conn(tmp_path):
    db.init_db(tmp_path / "i.db")
    return db.connect(tmp_path / "i.db")


def test_bad_magic_is_rejected_and_nothing_kept(conn, tmp_path):
    good = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    with pytest.raises(ingest.IngestError, match="not a pcap"):
        ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(good)),
                                                                  ("evil.pcap", io.BytesIO(b"MZ\x90\x00 not a capture"))], 10**9)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0
    assert not any((tmp_path / "data" / "pcaps").iterdir())


def test_size_cap(conn, tmp_path):
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    with pytest.raises(ingest.IngestError, match="limit"):
        ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(data))], len(data) - 1)


def test_valid_upload_is_stored_with_sha256_and_auto_name(conn, tmp_path):
    a = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    b = pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes()
    aid = ingest.create_offline_analysis(conn, tmp_path / "data",
                                         [("../../etc/lab a.pcap", io.BytesIO(a)), ("b.pcap", io.BytesIO(b))], 10**9)
    files = conn.execute("SELECT filename, sha256, size FROM analysis_files WHERE analysis_id = ?", (aid,)).fetchall()
    assert [f["filename"] for f in files] == ["lab_a.pcap", "b.pcap"]      # path stripped, unsafe chars replaced
    assert files[0]["sha256"] == hashlib.sha256(a).hexdigest() and files[0]["size"] == len(a)
    assert (tmp_path / "data" / "pcaps" / str(aid) / "lab_a.pcap").read_bytes() == a
    row = conn.execute("SELECT * FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert row["status"] == "queued" and row["mode"] == "offline"
    assert re.fullmatch(r"Offline — lab_a\.pcap — \d{4}-\d\d-\d\d \d\d:\d\d", row["name"])


def test_auto_name_single_file():
    assert ingest.auto_name(["x.pcap"], datetime(2026, 1, 2, 3, 4)) == "Offline — x.pcap — 2026-01-02 03:04"


def test_child_cmd_uses_pdeathsig():
    assert ingest.child_cmd(["suricata", "-V"]) == ["setpriv", "--pdeathsig", "TERM", "--", "suricata", "-V"]


@pytest.mark.skipif(not shutil.which("mergecap"), reason="mergecap not installed")
def test_merge_is_chronological_regardless_of_upload_order(tmp_path):
    later = pcapgen.demo_part_b(tmp_path / "later.pcap")
    earlier = pcapgen.demo_part_a(tmp_path / "earlier.pcap")
    merged = ingest.merge_captures([later, earlier], tmp_path / "m.pcapng")
    subprocess.run(["editcap", "-F", "pcap", str(merged), str(tmp_path / "m.pcap")], check=True)
    ts = pcapgen.read_pcap_timestamps(tmp_path / "m.pcap")
    assert ts == sorted(ts)
    assert len(ts) == len(pcapgen.read_pcap_timestamps(later)) + len(pcapgen.read_pcap_timestamps(earlier))
    assert ts[0] == pcapgen.read_pcap_timestamps(earlier)[0]


@pytest.mark.skipif(not shutil.which("mergecap"), reason="mergecap not installed")
def test_merge_of_mixed_snaplen_captures_is_classic_pcap(tmp_path):
    """Regression: a pcapng merge keeps two interfaces and Suricata's libpcap refuses it."""
    a = pcapgen.demo_part_a(tmp_path / "a.pcap")
    b = pcapgen.demo_part_b(tmp_path / "b.pcap")
    raw = bytearray(b.read_bytes())
    raw[16:20] = (262144).to_bytes(4, "little")           # snaplen as tcpdump writes it
    b.write_bytes(raw)
    merged = ingest.merge_captures([a, b], tmp_path / "m.pcap")
    assert merged.read_bytes()[:4] == bytes.fromhex("d4c3b2a1")
    assert len(pcapgen.read_pcap_timestamps(merged)) == len(pcapgen.read_pcap_timestamps(a)) + len(pcapgen.read_pcap_timestamps(b))


def test_suricata_unopenable_capture_is_a_failure(tmp_path):
    (tmp_path / "suricata.log").write_text(
        "[1 - RX#01] Error: pcap: failed to get first packet timestamp. pcap_next_ex(): -1\n"
        "[1 - RX#01] Warning: pcap: Failed to init pcap file /x/merged.pcap, skipping\n")
    with pytest.raises(ingest.IngestError, match="could not read the capture"):
        ingest._check_suricata_read(tmp_path)


def test_truncated_capture_is_a_warning(tmp_path):
    """Real log of a 568 MB capture whose last packet was cut off when it was recorded."""
    (tmp_path / "suricata.log").write_text(
        "[57857 - RX#01] 2026-10-21 04:20:07 Error: pcap: error code -1 truncated dump file; tried to read 1516 "
        "captured bytes, only got 1083 for /x/27.pcap\n"
        "[57857 - RX#01] 2026-10-21 04:20:07 Notice: pcap: read 0 files, 1067724 packets, 578989789 bytes\n")
    warning = ingest._check_suricata_read(tmp_path)
    assert warning.startswith("Note: the capture ends mid-packet") and "1067724 packets" in warning


def test_clean_log_has_no_warning(tmp_path):
    (tmp_path / "suricata.log").write_text("[1 - RX#01] Notice: pcap: read 1 file, 22 packets, 2058 bytes\n")
    assert ingest._check_suricata_read(tmp_path) is None


def test_incomplete_upload_is_rejected(client, tmp_path):
    headers = admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = client.post("/api/uploads", json={"name": "a.pcap", "size": len(data)}, headers=headers).json()["id"]
    r = client.put(f"/api/analyses/{aid}/file", content=data[:-100], headers=headers)
    assert r.status_code == 400 and "incomplete" in r.json()["detail"]
    assert db.connect(client.app.state.db_path).execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0


@pytest.mark.integration
@needs_suricata
def test_failed_analysis_can_be_rerun(client, tmp_path, monkeypatch):
    real = ingest.app_config
    monkeypatch.setattr(ingest, "app_config", lambda k: "false" if k == "suricata_bin" else real(k))
    admin(client)
    aid = upload(client, [("a.pcap", pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes())])
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT status FROM analyses").fetchone()[0] == "failed"
    monkeypatch.setattr(ingest, "app_config", real)
    r = client.post(f"/network/analyses/{aid}/rerun", data={"csrf_token": csrf(client, "/network")})
    assert r.status_code == 303
    row = conn.execute("SELECT status, n_alerts, error FROM analyses").fetchone()
    assert (row["status"], row["n_alerts"], row["error"]) == ("awaiting_attribution", 1, None)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_rerun'").fetchone()[0] == 1


def test_failure_in_an_open_transaction_is_recorded(conn, tmp_path, monkeypatch):
    """A step that fails mid-transaction must still leave the analysis 'failed' with an audit row, not 'processing'."""
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(data))], 10**9)

    def boom(c, *_):
        c.execute("BEGIN")
        c.execute("UPDATE analyses SET status = 'processing' WHERE id = ?", (aid,))
        raise RuntimeError("boom")
    monkeypatch.setattr(ingest, "_detect", boom)
    ingest.run_offline(tmp_path / "i.db", tmp_path / "data", aid)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert (row["status"], row["error"]) == ("failed", "boom")
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_failed'").fetchone()[0] == 1


def test_delete_removes_rows_and_files(conn, tmp_path):
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(data))], 10**9)
    conn.execute("UPDATE analyses SET status = 'done' WHERE id = ?", (aid,))
    ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT COUNT(*) FROM analysis_files").fetchone()[0] == 0
    assert not (tmp_path / "data" / "pcaps" / str(aid)).exists()


def test_running_analysis_cannot_be_deleted(conn, tmp_path):
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(data))], 10**9)
    with pytest.raises(ingest.IngestError, match="still running"):
        ingest.delete_analysis(conn, tmp_path / "data", aid)


def _add_alerts(conn, analysis_id, n, ts):
    for i in range(n):
        conn.execute("INSERT INTO alerts(analysis_id, ts, raw_json) VALUES (?, ?, '{}')", (analysis_id, f"{ts}{i}"))


def test_delete_analysis_batches_results_and_spares_others(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "DELETE_BATCH", 2)
    aid = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('A', 'offline', 'done', 'x')").lastrowid
    bid = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('B', 'offline', 'done', 'x')").lastrowid
    _add_alerts(conn, aid, 5, "a")
    conn.execute("INSERT INTO alert_groups(analysis_id, count, alert_ids_json) VALUES (?, 5, '[]')", (aid,))
    _add_alerts(conn, bid, 2, "b")

    ingest.delete_analysis(conn, tmp_path / "data", aid)

    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (aid,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM alert_groups WHERE analysis_id = ?", (aid,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (bid,)).fetchone()[0] == 2


def test_interrupted_delete_marks_failed_then_retry_succeeds(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "DELETE_BATCH", 2)
    aid = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('A', 'offline', 'done', 'x')").lastrowid
    _add_alerts(conn, aid, 5, "a")
    conn.execute("INSERT INTO alert_groups(analysis_id, count, alert_ids_json) VALUES (?, 5, '[]')", (aid,))

    monkeypatch.setattr(ingest.time, "sleep", lambda _seconds: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "failed"
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (aid,)).fetchone()[0] == 3

    monkeypatch.undo()
    ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT COUNT(*) FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (aid,)).fetchone()[0] == 0


def _stored(conn, tmp_path, status, mode="offline", files=1):
    """One stored offline session with `files` captures, forced to `status` (and `mode`)."""
    parts = [pcapgen.demo_part_a(tmp_path / "a.pcap"), pcapgen.demo_part_b(tmp_path / "b.pcap")][:files]
    aid = ingest.create_offline_analysis(conn, tmp_path / "data", [(p.name, io.BytesIO(p.read_bytes())) for p in parts], 10**9)
    conn.execute("UPDATE analyses SET status = ?, mode = ? WHERE id = ?", (status, mode, aid))
    return aid


def _deny_rmtree(monkeypatch):
    def deny(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(ingest.shutil, "rmtree", deny)


@pytest.mark.parametrize("status", ingest.BUSY_STATUSES)
def test_delete_refuses_while_busy(conn, tmp_path, status):
    aid = _stored(conn, tmp_path, status, mode="live" if status in ingest.OPEN_STATES else "offline")
    _add_alerts(conn, aid, 2, "a")
    with pytest.raises(ingest.IngestError, match="still running"):
        ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == status
    assert (tmp_path / "data" / "pcaps" / str(aid) / "a.pcap").exists()
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (aid,)).fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM analysis_files WHERE analysis_id = ?", (aid,)).fetchone()[0] == 1


def test_failed_removal_keeps_the_row_and_retry_succeeds(conn, tmp_path, monkeypatch):
    aid = _stored(conn, tmp_path, "done")
    _add_alerts(conn, aid, 2, "a")
    _deny_rmtree(monkeypatch)
    with pytest.raises(ingest.IngestError, match="could not be removed"):
        ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "failed"
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (aid,)).fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'delete_failed'").fetchone()[0] == 1
    assert (tmp_path / "data" / "pcaps" / str(aid)).exists()

    monkeypatch.undo()
    ingest.delete_analysis(conn, tmp_path / "data", aid)
    assert conn.execute("SELECT COUNT(*) FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == 0
    assert not (tmp_path / "data" / "pcaps" / str(aid)).exists()


def test_delete_file_failed_removal_keeps_the_row_and_retry_succeeds(conn, tmp_path, monkeypatch):
    aid = _stored(conn, tmp_path, "done", files=2)
    (tmp_path / "data" / "eves" / str(aid)).mkdir(parents=True)
    _deny_rmtree(monkeypatch)
    with pytest.raises(ingest.IngestError, match="could not be removed"):
        ingest.delete_file(conn, tmp_path / "data", aid, "a.pcap")
    assert conn.execute("SELECT COUNT(*) FROM analysis_files WHERE analysis_id = ? AND filename = 'a.pcap'",
                        (aid,)).fetchone()[0] == 1

    monkeypatch.undo()
    assert ingest.delete_file(conn, tmp_path / "data", aid, "a.pcap") is False
    assert conn.execute("SELECT COUNT(*) FROM analysis_files WHERE analysis_id = ?", (aid,)).fetchone()[0] == 1
    assert not (tmp_path / "data" / "pcaps" / str(aid) / "a.pcap").exists()


def test_delete_file_unknown_name_removes_nothing(conn, tmp_path):
    aid = _stored(conn, tmp_path, "done", files=2)
    (tmp_path / "data" / "pcaps" / "x").write_bytes(b"keep")
    with pytest.raises(ingest.IngestError, match="No such file"):
        ingest.delete_file(conn, tmp_path / "data", aid, "../x")
    assert (tmp_path / "data" / "pcaps" / "x").exists()
    assert (tmp_path / "data" / "pcaps" / str(aid) / "a.pcap").exists()


def test_a_start_waits_for_a_delete_then_sees_the_row_gone(conn, tmp_path, monkeypatch):
    import threading
    aid = _stored(conn, tmp_path, "done")
    inside, release = threading.Event(), threading.Event()
    real = shutil.rmtree

    def slow(*a, **k):
        inside.set()
        release.wait(5)
        return real(*a, **k)
    monkeypatch.setattr(ingest.shutil, "rmtree", slow)
    result: dict = {}

    def start():
        c = db.connect(tmp_path / "i.db")
        try:
            ingest.reset_analysis(c, tmp_path / "data", aid)
        except ingest.IngestError as exc:
            result["error"] = str(exc)
    deleter = threading.Thread(target=ingest.delete_analysis, args=(conn, tmp_path / "data", aid))
    starter = threading.Thread(target=start)
    deleter.start()
    assert inside.wait(5)
    starter.start()
    starter.join(0.5)
    assert starter.is_alive() and not result
    release.set()
    deleter.join(5)
    starter.join(5)
    assert result["error"] == "No such analysis."


def upload(client, files: list[tuple[str, bytes]], chunk: int | None = None, analyse: bool = True,
           analysis_id: int | None = None):
    """Upload files one at a time into one session, like network.html (announce → PUT → start); return its id.

    Only the last file starts the analysis (TestClient runs the background job inside that request).
    """
    headers = {"X-CSRF-Token": csrf(client, "/network")}
    aid = analysis_id
    for i, (name, data) in enumerate(files):
        r = client.post("/api/uploads", json={"name": name, "size": len(data), "analysis_id": aid}, headers=headers)
        assert r.status_code == 200, r.text
        aid = r.json()["id"]
        body = data if chunk is None else (data[k:k + chunk] for k in range(0, len(data), chunk))
        r = client.put(f"/api/analyses/{aid}/file", content=body, headers=headers)
        assert r.status_code == 200, r.text
        r = client.post(f"/api/analyses/{aid}/start", json={"analyse": analyse and i == len(files) - 1}, headers=headers)
        assert r.status_code == 200, r.text
    return aid


def admin(client):
    from netseer.tests.test_auth import do_setup, login
    do_setup(client)
    login(client)
    return {"X-CSRF-Token": csrf(client, "/network")}


def test_user_cannot_upload(client, tmp_path):
    from netseer.tests.test_auth import login
    admin(client)
    token = csrf(client, "/settings")
    client.post("/settings/users", data={"csrf_token": token, "username": "viewer", "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": token})
    login(client, "viewer", USER_PW)
    r = client.post("/api/uploads", json={"name": "a.pcap", "size": 10},
                    headers={"X-CSRF-Token": csrf(client, "/network")})
    assert r.status_code == 403


def test_upload_needs_csrf_header(client):
    admin(client)
    assert client.post("/api/uploads", json={"name": "a.pcap", "size": 10}).status_code == 400


def test_streamed_upload_in_chunks_keeps_sha256(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes() + b"\0" * (3 << 20)   # >1 MB body
    aid = upload(client, [("big.pcap", data)], chunk=64 * 1024)
    conn = db.connect(client.app.state.db_path)
    row = conn.execute("SELECT sha256, size FROM analysis_files WHERE analysis_id = ?", (aid,)).fetchone()
    assert (row["sha256"], row["size"]) == (hashlib.sha256(data).hexdigest(), len(data))
    assert conn.execute("SELECT status FROM analyses").fetchone()[0] == "queued"


def test_file_over_cap_is_rejected_mid_stream_and_removed(client, tmp_path, monkeypatch):
    headers = admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    r = client.post("/api/uploads", json={"name": "a.pcap", "size": 100}, headers=headers)
    aid = r.json()["id"]                                 # announced small, sends more: the stream cap still holds
    monkeypatch.setattr(network, "_max_file_bytes", lambda conn: 100)
    r = client.put(f"/api/analyses/{aid}/file", content=data, headers=headers)
    assert r.status_code == 400 and "per-file limit" in r.json()["detail"]
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0
    assert not (client.app.state.data_dir / "pcaps" / str(aid)).exists()


def _done_session(client, tmp_path):
    """Admin headers, capture bytes, and a finished session holding a.pcap with its DB connection and folder."""
    headers = admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = upload(client, [("a.pcap", data)], analyse=False)
    conn = db.connect(client.app.state.db_path)
    conn.execute("UPDATE analyses SET status = 'done' WHERE id = ?", (aid,))
    return headers, data, aid, conn, client.app.state.data_dir / "pcaps" / str(aid)


def _assert_untouched(conn, folder, data):
    assert [p.name for p in folder.iterdir()] == ["a.pcap"]
    assert (folder / "a.pcap").read_bytes() == data
    assert [r[0] for r in conn.execute("SELECT filename FROM analysis_files")] == ["a.pcap"]
    assert conn.execute("SELECT status FROM analyses").fetchone()[0] == "done"


def test_upload_that_is_not_open_keeps_existing_captures(client, tmp_path):
    headers, data, aid, conn, folder = _done_session(client, tmp_path)
    r = client.put(f"/api/analyses/{aid}/file", content=data, headers=headers)
    assert r.status_code == 400 and "not open" in r.json()["detail"]
    _assert_untouched(conn, folder, data)


def test_repeated_failed_upload_keeps_existing_captures(client, tmp_path):
    headers, data, aid, conn, folder = _done_session(client, tmp_path)
    bad = b"MZ not a capture"
    client.post("/api/uploads", json={"name": "b.pcap", "size": len(bad), "analysis_id": aid}, headers=headers)
    for _ in range(2):                                   # the first failure closes the upload; the second finds none open
        assert client.put(f"/api/analyses/{aid}/file", content=bad, headers=headers).status_code == 400
        _assert_untouched(conn, folder, data)


@pytest.mark.parametrize("step, error", [("write", OSError(28, "No space left on device")),
                                         ("finish", sqlite3.OperationalError("database or disk is full"))])
def test_storage_error_undoes_the_upload(client, tmp_path, monkeypatch, step, error):
    headers, data, aid, conn, folder = _done_session(client, tmp_path)

    def fail(*args):
        raise error
    monkeypatch.setattr(ingest.FileSink, step, fail)
    client.post("/api/uploads", json={"name": "b.pcap", "size": len(data), "analysis_id": aid}, headers=headers)
    r = client.put(f"/api/analyses/{aid}/file", content=data, headers=headers)
    assert r.status_code == 500 and "Could not store" in r.json()["detail"]
    _assert_untouched(conn, folder, data)


def test_announced_size_over_cap_is_refused(client):
    headers = admin(client)
    r = client.post("/api/uploads", json={"name": "huge.pcap", "size": (8 << 30) + 1}, headers=headers)
    assert r.status_code == 400 and "8192 MB per-file limit" in r.json()["detail"]


def test_low_disk_refuses_upload(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(100, 90, 10 << 20))
    with pytest.raises(ingest.IngestError, match="Not enough free disk"):
        ingest.begin_upload(conn, tmp_path / "data", "a.pcap", 5 << 20, 1 << 30)


def _session_with(conn, size):
    """A pending offline session that already holds one capture of `size` bytes."""
    aid = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('s', 'offline', 'pending', ?)",
                       (db.utcnow(),)).lastrowid
    conn.execute("INSERT INTO analysis_files(analysis_id, filename, sha256, size) VALUES (?, 'a.pcap', 'x', ?)", (aid, size))
    return aid


def test_session_total_is_capped_at_52_gb(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(1 << 40, 0, 1 << 40))
    aid = _session_with(conn, 51 << 30)
    with pytest.raises(ingest.IngestError, match=r"would exceed the 52 GB limit \(51\.0 GB used\)"):
        ingest.begin_upload(conn, tmp_path / "data", "b.pcap", (1 << 30) + 1, 2 << 30, aid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "pending"
    assert conn.execute("SELECT COUNT(*) FROM analysis_files").fetchone()[0] == 1
    assert ingest.begin_upload(conn, tmp_path / "data", "b.pcap", 1 << 30, 2 << 30, aid) == aid


def test_low_disk_counts_the_merged_copy(conn, tmp_path, monkeypatch):
    aid = _session_with(conn, 10 << 30)   # 1 GB more needs 1 + 11 GB, well over 2.5 x 1 GB
    free = (12 << 30) - 1
    monkeypatch.setattr(ingest.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(1 << 40, 0, free))
    with pytest.raises(ingest.IngestError, match="Not enough free disk"):
        ingest.begin_upload(conn, tmp_path / "data", "b.pcap", 1 << 30, 2 << 30, aid)
    free += 1
    assert ingest.begin_upload(conn, tmp_path / "data", "b.pcap", 1 << 30, 2 << 30, aid) == aid


def test_low_disk_refuses_rerun_and_keeps_the_results(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    admin(client)
    conn, data_dir = db.connect(client.app.state.db_path), client.app.state.data_dir
    aid = _session_with(conn, 1000)
    conn.execute("INSERT INTO analysis_files(analysis_id, filename, sha256, size) VALUES (?, 'b.pcap', 'y', 1000)", (aid,))
    conn.execute("UPDATE analyses SET status = 'done', n_alerts = 7 WHERE id = ?", (aid,))
    conn.execute("INSERT INTO devices(analysis_id, ip) VALUES (?, '192.168.1.5')", (aid,))
    ingest.pcap_dir(data_dir, aid).mkdir(parents=True)
    for name in ("a.pcap", "b.pcap"):
        (ingest.pcap_dir(data_dir, aid) / name).write_bytes(bytes(1000))
    eve = ingest.eve_dir(data_dir, aid) / "eve.json"
    eve.parent.mkdir(parents=True)
    eve.write_text("{}")

    def rerun(free):
        monkeypatch.setattr(ingest.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(1 << 40, 0, free))
        r = client.post(f"/network/analyses/{aid}/rerun", data={"csrf_token": csrf(client, "/network")})
        assert r.status_code == 303
        return (*conn.execute("SELECT status, n_alerts FROM analyses WHERE id = ?", (aid,)).fetchone(),
                conn.execute("SELECT COUNT(*) FROM devices WHERE analysis_id = ?", (aid,)).fetchone()[0], eve.exists())
    assert rerun(2100) == ("done", 7, 1, True)      # the merged copy (2000) fits, the log and database do not
    assert rerun(2300) == ("queued", 0, 0, False)


def test_start_refuses_before_the_file_arrives(client, tmp_path):
    headers = admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = client.post("/api/uploads", json={"name": "a.pcap", "size": len(data)}, headers=headers).json()["id"]
    r = client.post(f"/api/analyses/{aid}/start", headers=headers)
    assert r.status_code == 400 and "not finished" in r.json()["detail"]


def test_restart_fails_uploading_and_running_jobs(conn, tmp_path):
    aid = ingest.begin_upload(conn, tmp_path / "data", "a.pcap", 10, 1 << 30)
    ingest.mark_interrupted(conn, tmp_path / "data")
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "failed"
    assert conn.execute("SELECT action FROM audit_log").fetchone()[0] == "analysis_interrupted"


def _two_file_session(conn, data_dir, status):
    """An offline session with two stored captures and its merged copy; returns (id, capture folder)."""
    aid = conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES ('s', 'offline', ?, ?)",
                       (status, db.utcnow())).lastrowid
    folder = ingest.pcap_dir(data_dir, aid)
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("a.pcap", "b.pcap"):
        (folder / name).write_bytes(b"x")
        conn.execute("INSERT INTO analysis_files(analysis_id, filename, sha256, size) VALUES (?, ?, ?, 1)", (aid, name, name))
    (folder / "merged.pcap").write_bytes(b"xx")
    return aid, folder


def test_restart_removes_the_merged_copy_and_keeps_the_captures(conn, tmp_path):
    _, folder = _two_file_session(conn, tmp_path / "data", "running_suricata")
    ingest.mark_interrupted(conn, tmp_path / "data")
    assert sorted(p.name for p in folder.iterdir()) == ["a.pcap", "b.pcap"]


@pytest.mark.parametrize("step", ["merge_captures", "_detect"])
def test_failed_run_removes_the_merged_copy_and_keeps_the_captures(conn, tmp_path, monkeypatch, step):
    aid, folder = _two_file_session(conn, tmp_path / "data", "queued")

    def fail(*args):
        raise ingest.IngestError("boom")
    monkeypatch.setattr(ingest, "merge_captures", lambda files, out, analysis_id: out)
    monkeypatch.setattr(ingest, step, fail)
    db_path = conn.execute("PRAGMA database_list").fetchone()["file"]
    ingest.run_offline(db_path, tmp_path / "data", aid)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert (row["status"], row["error"]) == ("failed", "boom")
    assert sorted(p.name for p in folder.iterdir()) == ["a.pcap", "b.pcap"]


def test_begin_upload_session_name_is_trimmed(conn, tmp_path):
    aid = ingest.begin_upload(conn, tmp_path / "data", "a.pcap", 10, 1 << 30, session_name="  Lab   run ")
    assert conn.execute("SELECT name FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "Lab run"


def test_begin_upload_blank_session_name_falls_back_to_auto_name(conn, tmp_path):
    aid = ingest.begin_upload(conn, tmp_path / "data", "a.pcap", 10, 1 << 30, session_name="   ")
    name = conn.execute("SELECT name FROM analyses WHERE id = ?", (aid,)).fetchone()[0]
    assert name and name.strip()


def test_begin_upload_session_name_ignored_when_adding_to_session(conn, tmp_path):
    aid = ingest.begin_upload(conn, tmp_path / "data", "a.pcap", 10, 1 << 30)
    conn.execute("UPDATE analyses SET status = 'pending' WHERE id = ?", (aid,))
    before = conn.execute("SELECT name FROM analyses WHERE id = ?", (aid,)).fetchone()[0]
    ingest.begin_upload(conn, tmp_path / "data", "b.pcap", 10, 1 << 30, aid, session_name="Renamed")
    assert conn.execute("SELECT name FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == before


def test_read_position_follows_an_open_file(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x" * 10000)
    with open(path, "rb") as fh:
        fh.read(4096)
        assert ingest.read_position(os.getpid(), path) == 4096
    assert ingest.read_position(os.getpid(), path) is None


@pytest.mark.integration
@needs_suricata
def test_two_uploads_into_one_session_span_both_files_and_rename_persists(client, tmp_path):
    """Brief §10 step 3 Check, with one-file-at-a-time uploads into a session."""
    admin(client)
    a = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    b = pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes()
    seen = []
    real = ingest.set_progress
    ingest.set_progress = lambda aid, stage, pct=None, detail="": (seen.append(stage), real(aid, stage, pct, detail))
    try:
        upload(client, [("part-b.pcap", b), ("part-a.pcap", a)])
    finally:
        ingest.set_progress = real
    assert seen[0] == "queued" and "merging" in seen and "loading rules" in seen and "processing" in seen and "correlating" in seen and seen[-1] == "checking capture"
    assert not (client.app.state.data_dir / "pcaps" / "1" / "merged.pcap").exists()
    assert (client.app.state.data_dir / "pcaps" / "1" / "part-a.pcap").exists()
    token = csrf(client, "/network")
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 1
    analysis = conn.execute("SELECT * FROM analyses").fetchone()
    assert analysis["status"] == "awaiting_attribution", analysis["error"]
    assert analysis["name"].startswith("Offline — part-b.pcap — ")
    sids = {r["sid"]: r["ts"] for r in conn.execute("SELECT sid, ts FROM alerts WHERE analysis_id = ?", (analysis["id"],))}
    assert sids[2100498].startswith("2025-10-09T08:53")     # from part A
    assert sids[2024364].startswith("2025-10-09T09:53")     # from part B
    page = client.get("/alerts?tab=alerts").text + client.get("/alerts?tab=overview").text   # table + overview tab
    assert "GPL ATTACK_RESPONSE id check returned root" in page and "Detected Alert Classes" in page
    alert_id = conn.execute("SELECT id FROM alerts WHERE sid = 2100498").fetchone()[0]
    assert client.get(f"/api/alerts/{alert_id}").json()["alert"]["signature_id"] == 2100498

    r = client.post(f"/network/analyses/{analysis['id']}/rename", data={"csrf_token": token, "name": "Lab capture"})
    assert r.status_code == 303
    assert conn.execute("SELECT name FROM analyses").fetchone()[0] == "Lab capture"
    assert "Lab capture" in client.get("/network").text


def test_session_collects_files_and_waits_as_pending(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    admin(client)
    a = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = upload(client, [("cap.pcap", a)], analyse=False)
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT status FROM analyses").fetchone()[0] == "pending"
    b = pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes()
    upload(client, [("cap.pcap", b)], analyse=False, analysis_id=aid)          # same name, other file → renamed
    names = [r[0] for r in conn.execute("SELECT filename FROM analysis_files WHERE analysis_id = ? ORDER BY rowid", (aid,))]
    assert names == ["cap.pcap", "1_cap.pcap"]
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 1
    page = client.get("/network").text
    assert "Add to: " in page and ">Analyse</button>" in page


def test_failed_add_keeps_the_session(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    headers = admin(client)
    a = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = upload(client, [("a.pcap", a)], analyse=False)
    r = client.post("/api/uploads", json={"name": "evil.pcap", "size": 20, "analysis_id": aid}, headers=headers)
    r = client.put(f"/api/analyses/{aid}/file", content=b"MZ not a capture 123", headers=headers)
    assert r.status_code == 400
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT status FROM analyses").fetchone()[0] == "pending"
    assert [r[0] for r in conn.execute("SELECT filename FROM analysis_files")] == ["a.pcap"]
    assert sorted(p.name for p in (client.app.state.data_dir / "pcaps" / str(aid)).iterdir()) == ["a.pcap"]


def test_busy_session_refuses_new_files(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    headers = admin(client)
    aid = upload(client, [("a.pcap", pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes())])
    db.connect(client.app.state.db_path).execute("UPDATE analyses SET status = 'running_suricata'")
    r = client.post("/api/uploads", json={"name": "b.pcap", "size": 10, "analysis_id": aid}, headers=headers)
    assert r.status_code == 400 and "busy" in r.json()["detail"]


def test_admin_note(client):
    headers = admin(client)
    conn = db.connect(client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 'x', 'offline', 'done', 't')")
    token = headers["X-CSRF-Token"]
    assert client.post("/network/analyses/1/note", data={"csrf_token": token, "note": "Office, Monday"}).status_code == 303
    assert conn.execute("SELECT note FROM analyses").fetchone()[0] == "Office, Monday"
    assert "Office, Monday" in client.get("/network").text
    client.post("/network/analyses/1/note", data={"csrf_token": token, "note": "x" * 1001})
    assert conn.execute("SELECT note FROM analyses").fetchone()[0] == "Office, Monday"
    from netseer.tests.test_auth import login
    client.post("/settings/users", data={"csrf_token": token, "username": "viewer", "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": token})
    login(client, "viewer", USER_PW)
    assert client.post("/network/analyses/1/note", data={"csrf_token": csrf(client, "/network"), "note": "y"}).status_code == 403


def test_stop_kills_the_run_clears_results_and_keeps_the_capture(conn, tmp_path, monkeypatch):
    import threading
    import time
    fake = tmp_path / "suricata"
    fake.write_text("#!/bin/sh\nsleep 30\n")
    fake.chmod(0o755)
    real = ingest.app_config
    monkeypatch.setattr(ingest, "app_config", lambda k: str(fake) if k == "suricata_bin" else real(k))
    data = tmp_path / "data"
    aid = ingest.create_offline_analysis(conn, data, [("a.pcap", io.BytesIO(
        pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()))], 10**9)
    job = threading.Thread(target=ingest.run_offline, args=(tmp_path / "i.db", data, aid))
    job.start()
    while (ingest.get_progress(aid) or {}).get("stage") != "loading rules":
        time.sleep(0.05)
    started = time.monotonic()
    ingest.stop(conn, data, aid)
    job.join(timeout=10)
    assert not job.is_alive() and time.monotonic() - started < 5          # the 30 s "Suricata" was killed
    row = conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert row["status"] == "stopped"
    assert (ingest.pcap_dir(data, aid) / "a.pcap").exists() and not ingest.eve_dir(data, aid).exists()
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'analysis_stopped'").fetchone()[0] == 1


def test_stop_without_a_job_clears_at_once(conn, tmp_path):
    data = tmp_path / "data"
    aid = ingest.create_offline_analysis(conn, data, [("a.pcap", io.BytesIO(
        pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()))], 10**9)
    conn.execute("UPDATE analyses SET status = 'processing' WHERE id = ?", (aid,))     # left over by a restart
    ingest.stop(conn, data, aid)
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "stopped"


@pytest.mark.parametrize("inside, expected", [(True, True), (False, False)])
def test_inside_rules_switch_sets_external_net(conn, tmp_path, monkeypatch, inside, expected):
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (1, 't', 'offline', 'queued', 'x')")
    conn.execute("INSERT INTO settings(key, value) VALUES ('inside_rules', ?)", ("true" if inside else "false",))
    seen = []

    def fake_run(cmd, what, poll=None):
        seen.extend(cmd)
        raise ingest.IngestError("stop here")
    monkeypatch.setattr(ingest, "_run", fake_run)
    (tmp_path / "x.pcap").write_bytes(b"x")
    with pytest.raises(ingest.IngestError):
        ingest._detect(conn, tmp_path, 1, tmp_path / "x.pcap")
    assert ("vars.address-groups.EXTERNAL_NET=any" in seen) is expected


def test_same_capture_twice_is_refused(conn, tmp_path):
    a = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    ingest.create_offline_analysis(conn, tmp_path / "data", [("a.pcap", io.BytesIO(a))], 10**9)
    with pytest.raises(ingest.IngestError, match="already uploaded"):
        ingest.create_offline_analysis(conn, tmp_path / "data", [("copy.pcap", io.BytesIO(a))], 10**9)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 1


def test_right_magic_with_a_broken_header_is_refused(conn, tmp_path):
    fake = bytes.fromhex("d4c3b2a1") + b"\x09\x00" + bytes(40)          # pcap magic, version 9, snaplen 0
    with pytest.raises(ingest.IngestError, match="not a valid pcap"):
        ingest.create_offline_analysis(conn, tmp_path / "data", [("fake.pcap", io.BytesIO(fake))], 10**9)
    good = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    assert ingest.is_capture_header(good[:28])
    shb = bytes.fromhex("0a0d0d0a") + (28).to_bytes(4, "little") + bytes.fromhex("4d3c2b1a") + bytes(16)
    assert ingest.is_capture_header(shb) and not ingest.is_capture_header(shb[:8] + bytes(20))   # pcapng


def test_deleting_a_file_clears_results_and_the_last_file_deletes_the_session(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    admin(client)
    aid = upload(client, [("a.pcap", pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes())], analyse=False)
    upload(client, [("b.pcap", pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes())], analyse=False, analysis_id=aid)
    conn = db.connect(client.app.state.db_path)
    conn.execute("UPDATE analyses SET status = 'done', n_alerts = 3 WHERE id = ?", (aid,))
    token = csrf(client, "/network")
    client.post(f"/network/analyses/{aid}/files/delete", data={"csrf_token": token, "filename": "a.pcap"})
    row = conn.execute("SELECT status, n_alerts FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert (row["status"], row["n_alerts"]) == ("pending", 0)
    assert [r[0] for r in conn.execute("SELECT filename FROM analysis_files")] == ["b.pcap"]
    assert not (ingest.pcap_dir(client.app.state.data_dir, aid) / "a.pcap").exists()
    client.post(f"/network/analyses/{aid}/files/delete", data={"csrf_token": token, "filename": "b.pcap"})
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0
    r = client.post(f"/network/analyses/{aid}/files/delete", data={"csrf_token": token, "filename": "../x"})
    assert r.status_code == 404


def test_busy_analysis_warns_before_queuing_another(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "run_offline", lambda *a: None)
    admin(client)
    aid1 = upload(client, [("a.pcap", pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes())], analyse=False)
    aid2 = upload(client, [("b.pcap", pcapgen.demo_part_b(tmp_path / "b.pcap").read_bytes())], analyse=False)
    conn = db.connect(client.app.state.db_path)
    name1 = conn.execute("SELECT name FROM analyses WHERE id = ?", (aid1,)).fetchone()[0]

    conn.execute("UPDATE analyses SET status = 'queued' WHERE id = ?", (aid1,))
    conn.commit()
    page = client.get("/network").text
    assert 'id="busy-modal"' in page
    assert f'"id": {aid1}' in page
    assert json.dumps(name1) in page

    conn.execute("UPDATE analyses SET status = 'pending' WHERE id = ?", (aid1,))
    conn.commit()
    assert "const busy = []" in client.get("/network").text


def _seed_analysis(client, analysis_id: int, status: str):
    conn = db.connect(client.app.state.db_path)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (?, ?, 'offline', ?, 't')",
                 (analysis_id, f"analysis {analysis_id}", status))
    conn.close()


def _write_eve(client, analysis_id: int, content: bytes):
    path = ingest.eve_dir(client.app.state.data_dir, analysis_id) / "eve.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def test_admin_downloads_eve_json(client):
    admin(client)
    eve = b'{"timestamp":"2025-01-01T00:00:00.000000+0000","event_type":"alert"}\n'
    _seed_analysis(client, 1, "done")
    _write_eve(client, 1, eve)
    r = client.get("/network/analyses/1/eve.json")
    assert r.status_code == 200
    assert r.content == eve
    assert r.headers["content-type"] == "application/x-ndjson"
    disposition = r.headers["content-disposition"]
    assert "attachment" in disposition and 'filename="netseer-analysis-1-eve.json"' in disposition
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'eve_exported'").fetchone()[0] == 1


def test_eve_json_export_refused_for_non_admin(client):
    from netseer.tests.test_auth import login
    admin(client)
    token = csrf(client, "/settings")
    client.post("/settings/users", data={"csrf_token": token, "username": "viewer",
                                         "password": USER_PW, "confirm": USER_PW})
    _seed_analysis(client, 1, "done")
    _write_eve(client, 1, b'{"event_type":"alert"}\n')
    client.post("/logout", data={"csrf_token": token})
    login(client, "viewer", USER_PW)
    r = client.get("/network/analyses/1/eve.json")
    assert r.status_code == 403
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'eve_exported'").fetchone()[0] == 0


def test_eve_json_export_running_redirects_to_network(client):
    admin(client)
    _seed_analysis(client, 1, "running_suricata")
    _write_eve(client, 1, b'{"event_type":"alert"}\n')
    r = client.get("/network/analyses/1/eve.json")
    assert r.status_code == 303 and r.headers["location"] == "/network"
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'eve_exported'").fetchone()[0] == 0


def test_eve_json_export_missing_file_redirects_to_network(client):
    admin(client)
    _seed_analysis(client, 1, "done")
    r = client.get("/network/analyses/1/eve.json")
    assert r.status_code == 303 and r.headers["location"] == "/network"
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'eve_exported'").fetchone()[0] == 0


def test_eve_json_export_button_only_for_finished_analyses(client):
    admin(client)
    _seed_analysis(client, 1, "done")
    _seed_analysis(client, 2, "running_suricata")
    page = client.get("/network").text
    assert 'href="/network/analyses/1/eve.json"' in page
    assert 'href="/network/analyses/2/eve.json"' not in page


# --- one Suricata eve.json as its own new offline session (no Suricata run) ---

EVE_FIXTURE = Path(__file__).parent / "fixtures" / "eve_sample.json"


def _event_type(line: bytes) -> str | None:
    try:
        return json.loads(line).get("event_type")
    except ValueError:
        return None


def _no_suricata(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("Suricata must not run for an eve.json import")
    monkeypatch.setattr(ingest, "_run", boom)


def _alert_count(data: bytes) -> int:
    return sum(1 for line in data.splitlines() if line.strip() and _event_type(line) == "alert")


def test_eve_import_runs_end_to_end(client, monkeypatch):
    _no_suricata(monkeypatch)
    admin(client)
    data = EVE_FIXTURE.read_bytes()
    aid = upload(client, [("eve.json", data)])
    conn = db.connect(client.app.state.db_path)
    row = conn.execute("SELECT status, n_alerts FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert row["status"] in ("awaiting_attribution", "done")
    assert row["n_alerts"] == _alert_count(data)
    stored = client.app.state.data_dir / "pcaps" / str(aid) / "eve.json"
    assert stored.read_bytes() == data
    titles = [r["title"] for r in conn.execute(
        "SELECT title FROM analysis_info WHERE analysis_id = ? AND kind = 'capture'", (aid,))]
    assert any(t.startswith("Imported eve.json") for t in titles)


def test_eve_import_rerun_and_stop_keep_the_original(client, monkeypatch):
    _no_suricata(monkeypatch)
    admin(client)
    data = EVE_FIXTURE.read_bytes()
    aid = upload(client, [("eve.json", data)])
    conn = db.connect(client.app.state.db_path)
    expected = conn.execute("SELECT n_alerts FROM analyses WHERE id = ?", (aid,)).fetchone()[0]
    stored = client.app.state.data_dir / "pcaps" / str(aid) / "eve.json"
    r = client.post(f"/network/analyses/{aid}/rerun", data={"csrf_token": csrf(client, "/network")})
    assert r.status_code == 303
    assert conn.execute("SELECT n_alerts FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == expected
    assert stored.read_bytes() == data
    ingest._clear_stopped(conn, client.app.state.data_dir, aid)
    assert stored.read_bytes() == data


@pytest.mark.parametrize("payload", [b"{}\n", b"[1]\n", b"not json", b""])
def test_eve_import_bad_files_are_refused_with_nothing_kept(client, payload):
    headers = admin(client)
    r = client.post("/api/uploads", json={"name": "eve.json", "size": len(payload)}, headers=headers)
    assert r.status_code == 200, r.text
    aid = r.json()["id"]
    r = client.put(f"/api/analyses/{aid}/file", content=payload, headers=headers)
    assert r.status_code == 400
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0
    assert not (client.app.state.data_dir / "pcaps" / str(aid)).exists()


def test_eve_import_pcap_bytes_named_json_are_refused(client, tmp_path):
    headers = admin(client)
    data = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    r = client.post("/api/uploads", json={"name": "x.json", "size": len(data)}, headers=headers)
    aid = r.json()["id"]
    r = client.put(f"/api/analyses/{aid}/file", content=data, headers=headers)
    assert r.status_code == 400
    conn = db.connect(client.app.state.db_path)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 0


def test_eve_import_cannot_be_mixed_into_a_pcap_session(client, tmp_path):
    headers = admin(client)
    pcap = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    aid = upload(client, [("a.pcap", pcap)], analyse=False)
    conn = db.connect(client.app.state.db_path)
    eve = EVE_FIXTURE.read_bytes()
    r = client.post("/api/uploads", json={"name": "eve.json", "size": len(eve), "analysis_id": aid}, headers=headers)
    assert r.status_code == 400 and "own new session" in r.json()["detail"]
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "pending"
    assert [r_[0] for r_ in conn.execute("SELECT filename FROM analysis_files")] == ["a.pcap"]


def test_pcap_cannot_be_mixed_into_an_eve_import_session(client, tmp_path):
    headers = admin(client)
    eve = EVE_FIXTURE.read_bytes()
    aid = upload(client, [("eve.json", eve)], analyse=False)
    conn = db.connect(client.app.state.db_path)
    pcap = pcapgen.demo_part_a(tmp_path / "a.pcap").read_bytes()
    r = client.post("/api/uploads", json={"name": "b.pcap", "size": len(pcap), "analysis_id": aid}, headers=headers)
    assert r.status_code == 400 and "own new session" in r.json()["detail"]
    assert conn.execute("SELECT status FROM analyses WHERE id = ?", (aid,)).fetchone()[0] == "pending"
    assert [r_[0] for r_ in conn.execute("SELECT filename FROM analysis_files")] == ["eve.json"]


def test_eve_import_same_file_twice_is_refused(conn, tmp_path):
    data = EVE_FIXTURE.read_bytes()
    ingest.create_offline_analysis(conn, tmp_path / "data", [("eve.json", io.BytesIO(data))], 10**9)
    with pytest.raises(ingest.IngestError, match="already uploaded"):
        ingest.create_offline_analysis(conn, tmp_path / "data", [("copy.json", io.BytesIO(data))], 10**9)
    assert conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0] == 1


def test_eve_import_bad_record_fails_with_cannot_read(client, monkeypatch):
    _no_suricata(monkeypatch)
    admin(client)
    data = b'{"timestamp":"2025-10-09T08:53:20.010000+0000","event_type":"flow"}\n' + b"[1]\n"
    aid = upload(client, [("eve.json", data)])
    conn = db.connect(client.app.state.db_path)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert row["status"] == "failed"
    assert "cannot read" in row["error"]


def test_eve_import_bad_line_is_skipped_with_a_note(client, monkeypatch):
    _no_suricata(monkeypatch)
    admin(client)
    data = b'{"timestamp":"2025-10-09T08:53:20.010000+0000","event_type":"flow"}\n' + b"garbage\n"
    aid = upload(client, [("eve.json", data)])
    conn = db.connect(client.app.state.db_path)
    row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (aid,)).fetchone()
    assert row["status"] in ("awaiting_attribution", "done")
    assert "skipped" in row["error"]


def test_eve_import_alert_only_warns_no_flow_records(client, monkeypatch):
    _no_suricata(monkeypatch)
    admin(client)
    alert = (b'{"timestamp":"2025-10-09T08:53:20.010000+0000","event_type":"alert","src_ip":"192.168.100.60",'
             b'"dest_ip":"192.168.100.24","alert":{"signature_id":1,"signature":"x","category":"y","severity":3}}\n')
    aid = upload(client, [("eve.json", alert)])
    conn = db.connect(client.app.state.db_path)
    titles = [r["title"] for r in conn.execute(
        "SELECT title FROM analysis_info WHERE analysis_id = ? AND kind = 'capture'", (aid,))]
    assert any("no flow records" in t for t in titles)
