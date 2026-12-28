"""Label check: key matching, time window, majority rule, band counts and CLI edge cases."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from netseer.eval.label_check import check, load_labels, main
from netseer.src.database import db

T0 = 1_700_000_000.0        # flow start (epoch seconds)
DUR = 10.0


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def write_labels(root: Path, flows: list[tuple]) -> Path:
    """flows: (ip_a, port_a, ip_b, port_b, label). One conn.log.labeled with the 23 columns the module reads."""
    folder = root / "labels" / "cap1"
    folder.mkdir(parents=True)
    lines = ["#separator \\x09", "#fields\tts"]
    for a, pa, b, pb, label in flows:
        v = ["-"] * 23
        v[0], v[2], v[3], v[4], v[5], v[6], v[8], v[21], v[22] = str(T0), a, str(pa), b, str(pb), "tcp", str(DUR), label, "-"
        lines.append("\t".join(v))
    (folder / "conn.log.labeled").write_text("\n".join(lines) + "\n")
    return root / "labels"


def make_db(path: Path, alerts: list[tuple], cases: list[tuple]) -> None:
    """alerts: (ts_epoch, src, sport, dst, dport). cases: (band, score, [alert indexes]); one group per case."""
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("INSERT INTO analyses (id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x')")
    ids = []
    for ts, s, sp, d, dp in alerts:
        cur = conn.execute("INSERT INTO alerts (analysis_id, ts, src_ip, src_port, dest_ip, dest_port, proto, raw_json) "
                           "VALUES (1, ?, ?, ?, ?, ?, 'TCP', '{}')", (iso(ts), s, sp, d, dp))
        ids.append(cur.lastrowid)
    for band, score, idx in cases:
        g = conn.execute("INSERT INTO alert_groups (analysis_id, signature, count, alert_ids_json) VALUES (1, 'sig', ?, ?)",
                         (len(idx), json.dumps([ids[i] for i in idx]))).lastrowid
        c = conn.execute("INSERT INTO cases (analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band, score) "
                         "VALUES (1, 't', 'r', '[]', '[]', ?, ?, ?)", (len(idx), band, score)).lastrowid
        conn.execute("INSERT INTO case_groups (case_id, group_id) VALUES (?, ?)", (c, g))
    conn.close()


def run(tmp_path: Path, flows: list[tuple], alerts: list[tuple], cases: list[tuple]) -> dict:
    make_db(tmp_path / "t.db", alerts, cases)
    conn = sqlite3.connect(tmp_path / "t.db")
    conn.row_factory = sqlite3.Row
    return check(conn, 1, load_labels(write_labels(tmp_path, flows)))


A = ("10.0.0.1", 1111, "10.0.0.2", 80)
FLOW = ("10.0.0.1", 1111, "10.0.0.2", 80, "Malicious")


def test_reversed_direction_matches(tmp_path):
    r = run(tmp_path, [FLOW], [(T0 + 1, "10.0.0.2", 80, "10.0.0.1", 1111)], [("Low", 1.0, [0])])
    assert r["matched"] == 1 and r["bands"]["Low"]["malicious"] == 1


def test_time_window_edges(tmp_path):
    alerts = [(T0 - 5, *A), (T0 - 5.5, *A), (T0 + DUR + 65, *A), (T0 + DUR + 66, *A)]
    r = run(tmp_path, [FLOW], alerts, [("Low", 1.0, [0, 1, 2, 3])])
    assert r["matched"] == 2


def test_mixed_and_none(tmp_path):
    flows = [FLOW, ("10.0.0.1", 1111, "10.0.0.2", 80, "Benign")]
    other = ("10.9.9.9", 5, "10.0.0.2", 80)
    r = run(tmp_path, flows, [(T0 + 1, *A), (T0 + 1, *other)], [("Note", 0.1, [0]), ("Note", 0.1, [1])])
    assert r["matched"] == 1 and r["bands"]["Note"]["other"] == 2     # mixed and none are both 'other'
    assert r["pure"] == 2


def test_majority_rule(tmp_path):
    flows = [FLOW, ("10.0.0.3", 1, "10.0.0.2", 80, "Benign")]
    mal, ben = (T0 + 1, *A), (T0 + 1, "10.0.0.3", 1, "10.0.0.2", 80)
    cases = [("High", 9, [0, 1, 2]), ("Medium", 5, [3, 4, 5]), ("Low", 1, [6, 7])]
    alerts = [mal, mal, ben, ben, ben, mal, mal, ben]
    r = run(tmp_path, flows, alerts, cases)
    assert r["bands"]["High"] == {"malicious": 1, "benign": 0, "other": 0}      # 2 of 3
    assert r["bands"]["Medium"] == {"malicious": 0, "benign": 1, "other": 0}    # 2 of 3 benign
    assert r["bands"]["Low"] == {"malicious": 0, "benign": 0, "other": 1}       # exact 50/50
    assert r["pure"] == 0


def test_medium_up_counts_and_order(tmp_path):
    alerts = [(T0 + 1, *A)] * 4
    cases = [("Low", 1.0, [0]), ("Critical", 9.0, [1]), ("Medium", 5.0, [2]), ("Medium", 6.0, [3])]
    r = run(tmp_path, [FLOW], alerts, cases)
    assert [(x["band"], x["score"]) for x in r["rows"]] == [("Critical", 9.0), ("Medium", 6.0), ("Medium", 5.0), ("Low", 1.0)]
    assert (r["medium_up_malicious"], r["medium_up_total"], r["malicious_total"]) == (3, 3, 4)
    assert r["single_alert"] == 4 and r["pure"] == 4


def test_missing_label_directory(tmp_path, capsys):
    with pytest.raises(FileNotFoundError):
        load_labels(tmp_path)
    make_db(tmp_path / "t.db", [], [])
    assert main(["1", "--db", str(tmp_path / "t.db"), "--labels", str(tmp_path)]) == 1
    assert "conn.log.labeled" in capsys.readouterr().err


def test_unknown_analysis(tmp_path, capsys):
    make_db(tmp_path / "t.db", [], [])
    labels = write_labels(tmp_path, [FLOW])
    assert main(["7", "--db", str(tmp_path / "t.db"), "--labels", str(labels)]) == 1
    assert "unknown analysis" in capsys.readouterr().err


def test_zero_denominators_do_not_crash(tmp_path, capsys):
    make_db(tmp_path / "t.db", [(T0 + 1, *A)], [("Low", 1.0, [0])])
    labels = write_labels(tmp_path, [FLOW])
    assert main(["1", "--db", str(tmp_path / "t.db"), "--labels", str(labels), "--detail"]) == 0
    out = capsys.readouterr().out
    assert out.count("unavailable") == 2        # no High/Critical and no Medium+ cases; one malicious Low case
