"""Tests for netseer.eval.sys_metrics (Table 4.13 system metrics)."""

from __future__ import annotations

import sqlite3

import pytest

from netseer.eval import sys_metrics
from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db


def test_llm_latency(tmp_path):
    db_path = tmp_path / "test.db"
    db.init_db(db_path)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.executemany(
        "INSERT INTO interpretations (case_id, intent, model, evidence_hash, created_at, latency_s) "
        "VALUES (1, 'x', 'm', 'h', '2026-01-01T00:00:00+00:00', ?)",
        [(10,), (20,), (60,), (None,)],
    )
    conn.commit()
    m = sys_metrics.llm_latency(conn)
    conn.close()
    assert m["m"]["n"] == 3
    assert m["m"]["mean"] == 30
    assert m["m"]["median"] == 20
    assert m["m"]["min"] == 10
    assert m["m"]["max"] == 60


def test_llm_latency_empty(tmp_path):
    db_path = tmp_path / "empty.db"
    db.init_db(db_path)
    conn = sqlite3.connect(db_path)
    assert sys_metrics.llm_latency(conn) == {}
    conn.close()


def test_read_cpu():
    assert sys_metrics.read_cpu("cpu  10 0 10 70 10 0 0 0 0 0\n") == (20, 100)


def test_read_mem_used_mb():
    assert sys_metrics.read_mem_used_mb("MemTotal: 2048 kB\nMemAvailable: 1024 kB\n") == 1.0


def _make_source(tmp_path, with_file=True):
    source_db = tmp_path / "source.db"
    db.init_db(source_db)
    conn = sqlite3.connect(source_db)
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.execute("INSERT INTO analyses (id, name, mode, status, created_at) "
                 "VALUES (1, 'cap', 'offline', 'done', '2026-01-01T00:00:00+00:00')")
    conn.execute("INSERT INTO analysis_files (analysis_id, filename, sha256, size) "
                 "VALUES (1, 'cap.pcap', 'x', 100)")
    conn.commit()
    conn.close()
    source_data = tmp_path / "srcdata"
    pcap = source_data / "pcaps" / "1"
    pcap.mkdir(parents=True)
    src_file = pcap / "cap.pcap"
    if with_file:
        src_file.write_bytes(b"\x00" * 100)
    return source_db, source_data, src_file


def test_prepare_workdir(tmp_path):
    source_db, source_data, src_file = _make_source(tmp_path)
    workdir = tmp_path / "work"
    target = sys_metrics.prepare_workdir(source_db, source_data, workdir, 1)
    assert target == workdir / "netseer.db"
    assert target.exists()
    link = workdir / "pcaps" / "1" / "cap.pcap"
    assert link.is_symlink()
    assert link.resolve() == src_file.resolve()


def test_prepare_workdir_refuses_source_data(tmp_path):
    source_db, source_data, _ = _make_source(tmp_path)
    with pytest.raises(ValueError):
        sys_metrics.prepare_workdir(source_db, source_data, source_data, 1)


def test_prepare_workdir_missing_file(tmp_path):
    source_db, source_data, _ = _make_source(tmp_path, with_file=False)
    with pytest.raises(ValueError):
        sys_metrics.prepare_workdir(source_db, source_data, tmp_path / "work", 1)


def test_run_timed_refuses_default_db(tmp_path):
    with pytest.raises(ValueError):
        sys_metrics.run_timed(DEFAULT_DB_PATH, tmp_path / "data", 1)


def test_main_latency(tmp_path):
    db_path = tmp_path / "test.db"
    db.init_db(db_path)
    assert sys_metrics.main(["latency", "--db", str(db_path)]) == 0
