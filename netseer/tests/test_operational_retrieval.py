"""Regression for the report-first K1 candidate: offline operational retrieval from one EVE snapshot."""

from __future__ import annotations

import hashlib
import json

from netseer.eval import rag_bundles
from netseer.src.database import db
from netseer.src.engine import operational

CUTOFF = "2025-10-09T10:00:00+00:00"
ANCHOR_TS = "2025-10-09T09:53:20.080000+0000"
HTTP_OK_TS = "2025-10-09T09:53:20.500000+0000"
POST_CUTOFF_TS = "2025-10-09T10:05:00.000000+0000"
FLOW_START = "2025-10-09T09:53:19.000000+0000"
FLOW_END = "2025-10-09T09:53:21.000000+0000"

SRC = "192.168.1.10"
DEST = "93.184.216.34"


def _db(tmp_path, name="t.db"):
    db.init_db(tmp_path / name)
    return db.connect(tmp_path / name)


def _analysis(conn, aid=1, mode="offline"):
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (?, ?, ?, 'done', 'x')",
                 (aid, f"a{aid}", mode))


def _case(conn, cid=1, aid=1, last_seen=CUTOFF):
    conn.execute(
        "INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
        "n_alerts, likelihood, impact, band, score, factors_json, evidence_json) "
        "VALUES (?, ?, 't', 'single', '[]', '[]', ?, ?, 1, 5.0, 5.0, 'Medium', 5.0, '{}', '{}')",
        (cid, aid, ANCHOR_TS, last_seen))


def _alert(conn, alert_id, raw_json, analysis_id=1):
    ev = json.loads(raw_json)
    conn.execute(
        "INSERT INTO alerts(id, analysis_id, ts, flow_id, src_ip, src_port, dest_ip, dest_port, proto, sid, "
        "signature, classtype, priority, direction, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (alert_id, analysis_id, ev["timestamp"], ev.get("flow_id"), ev.get("src_ip"), ev.get("src_port"),
         ev.get("dest_ip"), ev.get("dest_port"), ev.get("proto"), 2001219, "sig", "attempted-recon", 2,
         "ext->int", raw_json))


def _group(conn, gid, rep_alert_id, alert_ids, aid=1, *, count=10):
    conn.execute(
        "INSERT INTO alert_groups(id, analysis_id, src_ip, dest_ip, sid, signature, classtype, proto, dest_port, "
        "first_seen, last_seen, count, max_priority, rep_alert_id, alert_ids_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (gid, aid, SRC, DEST, 2001219, "sig", "attempted-recon", "TCP", 80, ANCHOR_TS, ANCHOR_TS, count, 2,
         rep_alert_id, json.dumps(alert_ids)))
    conn.execute("INSERT INTO case_groups(case_id, group_id) VALUES (?, ?)", (1, gid))


def _alert_raw(flow_id, proto, src, sport, dest, dport, ts, tx_id=None, **extra):
    ev = {"timestamp": ts, "flow_id": flow_id, "event_type": "alert",
          "src_ip": src, "src_port": sport, "dest_ip": dest, "dest_port": dport, "proto": proto}
    if tx_id is not None:
        ev["tx_id"] = tx_id
    ev.update(extra)
    return json.dumps(ev)


def _http_line(flow_id=1001, *, src=SRC, sport=49152, dest=DEST, dport=80, tx_id=5, status=200, ts=HTTP_OK_TS,
               **http_extra):
    return json.dumps({"timestamp": ts, "flow_id": flow_id, "event_type": "http", "src_ip": src,
                       "src_port": sport, "dest_ip": dest, "dest_port": dport, "proto": "TCP", "tx_id": tx_id,
                       "http": {"status": status, **http_extra}})


def test_same_flow_and_transaction_before_cutoff_accepted(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    flow = json.dumps({"timestamp": FLOW_END, "flow_id": 1001, "event_type": "flow", "src_ip": SRC,
                       "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": "TCP",
                       "flow": {"start": FLOW_START, "end": FLOW_END,
                                "pkts_toserver": 3, "pkts_toclient": 5}})
    eve = tmp_path / "eve.json"
    eve.write_text(_http_line() + "\n" + flow + "\n" + anchor + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert [i["type"] for i in r["items"]] == ["http", "flow"]
    assert r["items"][0]["data"] == {"status": 200, "tx_id": 5} and r["items"][0]["line"] == 1
    assert r["items"][1]["data"]["packets_from_alert_source"] == 3
    assert r["items"][1]["data"]["packets_from_alert_destination"] == 5
    assert r["items"][1]["data"]["direction"] == "ordered"
    assert r["items"][1]["line"] == 2 and r["items"][1]["timestamp"] == "2025-10-09T09:53:21+00:00"
    assert r["items"][0]["contributing"] == [{"alert_id": 1, "group_id": 1, "line": 3}]
    assert r["anchors"][0]["verified"] is True and r["anchors"][0]["line"] == 3
    assert r["snapshot"]["sha256"] == hashlib.sha256(eve.read_bytes()).hexdigest()
    assert "path" not in r["snapshot"]
    assert r["gaps"] == []


def test_wrong_tuple_wrong_tx_and_post_cutoff_excluded(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    ok = _http_line()
    diff_tuple = _http_line(dport=443)
    wrong_tx = _http_line(tx_id=6)
    post_cutoff = _http_line(ts=POST_CUTOFF_TS)
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join([ok, diff_tuple, wrong_tx, post_cutoff, anchor]) + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert [i["data"] for i in r["items"]] == [{"status": 200, "tx_id": 5}]
    assert r["items"][0]["line"] == 1


def test_flow_end_past_cutoff_and_naive_timestamp_excluded(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    past = json.dumps({"timestamp": "2025-10-09T10:00:01+0000", "flow_id": 1001, "event_type": "flow",
                       "src_ip": SRC, "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": "TCP",
                       "flow": {"start": FLOW_START, "end": "2025-10-09T10:00:01+0000",
                                "pkts_toserver": 3, "pkts_toclient": 5}})
    naive = json.dumps({"timestamp": "2025-10-09T09:53:21", "flow_id": 1001, "event_type": "flow",
                        "src_ip": SRC, "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": "TCP",
                        "flow": {"start": "2025-10-09T09:53:19", "end": "2025-10-09T09:53:21",
                                 "pkts_toserver": 3, "pkts_toclient": 5}})
    eve = tmp_path / "eve.json"
    eve.write_text(past + "\n" + naive + "\n" + anchor + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert r["items"] == []
    assert any("no matching flow/dns/http observation" in g for g in r["gaps"])


def test_dedup_before_per_anchor_cap(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    lines = [_http_line(status=200) for _ in range(5)] + [_http_line(status=201)]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines + [anchor]) + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert [i["data"]["status"] for i in r["items"]] == [200, 201]
    assert r["capped"] is False


def test_malformed_records_skipped(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    bad = [
        "this is not json",
        "[1, 2, 3]",
        json.dumps({"timestamp": HTTP_OK_TS, "flow_id": 1001, "event_type": "http", "src_ip": SRC,
                    "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": 6, "tx_id": 5,
                    "http": {"status": 200}}),
        json.dumps({"timestamp": HTTP_OK_TS, "flow_id": 1001, "event_type": "http", "src_ip": 12345,
                    "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": "TCP", "tx_id": 5,
                    "http": {"status": 200}}),
        json.dumps({"timestamp": HTTP_OK_TS, "flow_id": 1001, "event_type": "http", "src_ip": SRC,
                    "src_port": 49152, "dest_ip": DEST, "dest_port": 80, "proto": "TCP", "tx_id": 5,
                    "http": [1, 2]}),
    ]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(bad + [_http_line(), anchor]) + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert len(r["items"]) == 1
    assert r["items"][0]["type"] == "http" and r["items"][0]["data"] == {"status": 200, "tx_id": 5}
    assert r["items"][0]["line"] == 6


def test_dedup_and_payload_not_present(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    rec1 = _http_line(status=200, hostname="evil.example", url="/x",
                      http_request_header="GET /x HTTP/1.1", response_body="SECRET")
    rec2 = _http_line(status=200)
    rec3 = _http_line(status=404)
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join([rec1, rec2, rec3, anchor]) + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert [i["data"]["status"] for i in r["items"]] == [200, 404]
    blob = json.dumps(r["items"])
    assert "SECRET" not in blob and "evil.example" not in blob and "/x" not in blob


def test_unverified_and_duplicate_anchor_fail_closed(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    raw1 = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    raw2 = _alert_raw(2002, "UDP", SRC, 40000, "8.8.8.8", 53, ANCHOR_TS, tx_id=7)
    _alert(conn, 1, raw1)
    _alert(conn, 2, raw2)
    _group(conn, 1, 1, [1], count=10)
    _group(conn, 2, 2, [2], count=5)
    eve = tmp_path / "eve.json"
    eve.write_text(_http_line() + "\n" + raw1 + "\n" + raw1 + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert r["items"] == []
    joined = " ".join(r["gaps"])
    assert "appears 2 times" in joined and "appears 0 times" in joined and "nothing is guessed" in joined


def test_cross_analysis_anchor_fail_closed(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn, 1)
    _analysis(conn, 2)
    _case(conn)
    raw = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 9, raw, analysis_id=2)      # the representative alert lives in analysis 2
    _group(conn, 1, 9, [9])
    eve = tmp_path / "eve.json"
    eve.write_text(raw + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert r["items"] == []
    assert any("missing or not in this analysis" in g for g in r["gaps"])


def test_live_case_fail_closed(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn, 1, mode="live")
    _case(conn)
    raw = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, raw)
    _group(conn, 1, 1, [1])
    eve = tmp_path / "eve.json"
    eve.write_text(raw + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert r["items"] == [] and r["mode"] == "live"
    assert any("live" in g for g in r["gaps"])


def test_global_cap_indicated(tmp_path):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    http_anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    dns_anchor = _alert_raw(2002, "UDP", SRC, 40000, "8.8.8.8", 53, ANCHOR_TS, tx_id=7)
    _alert(conn, 1, http_anchor)
    _alert(conn, 2, dns_anchor)
    _group(conn, 1, 1, [1], count=10)
    _group(conn, 2, 2, [2], count=5)
    lines = [_http_line(status=s) for s in (200, 201, 202)]
    for rcode in ("NOERROR", "NXDOMAIN", "SERVFAIL"):
        lines.append(json.dumps({"timestamp": HTTP_OK_TS, "flow_id": 2002, "event_type": "dns", "src_ip": SRC,
                                 "src_port": 40000, "dest_ip": "8.8.8.8", "dest_port": 53, "proto": "UDP",
                                 "tx_id": 7, "dns": {"rcode": rcode}}))
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines + [http_anchor, dns_anchor]) + "\n", encoding="utf-8")
    r = operational.operational_observations(conn, 1, eve)
    conn.close()
    assert len(r["items"]) == 5 and r["capped"] is True
    assert [i["id"] for i in r["items"]] == [f"O{n}" for n in range(1, 6)]
    assert any("Global observation cap (5) exceeded" in g for g in r["gaps"])


def _patch_rag(monkeypatch, with_rule):
    from netseer.ai import rag

    def fake_bundle(sids, classtypes=(), techniques=(), text="", method="both", kb_path=None):
        items = [{"kind": "rule", "key": "2001219", "title": "ET SCAN Potential SSH Scan", "text": "A rule.",
                  "url": None, "method": "exact", "rank": 1, "bm25": None, "source": "kb_rules"}] if with_rule else []
        return {"method": method, "kb_version": "2025-10-09T00:00:00+00:00", "items": items, "missing_sids": []}

    monkeypatch.setattr(rag, "retrieve_bundle", fake_bundle)
    monkeypatch.setattr(rag, "kb_ready", lambda kb_path=None: True)


def test_candidate_export_o_ids_and_knowledge_version_gap(tmp_path, monkeypatch):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    eve = tmp_path / "eve.json"
    eve.write_text(_http_line() + "\n" + anchor + "\n", encoding="utf-8")
    db_path = tmp_path / "t.db"
    conn.close()
    _patch_rag(monkeypatch, with_rule=True)
    out = tmp_path / "bundles"
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", "1", "--out", str(out), "--db", str(db_path),
                           "--eve", str(eve)])
    assert rc == 0
    for method in rag_bundles.METHODS:
        ev = json.loads((out / f"case1-{method}-candidate.evidence.json").read_text())
        assert "operational" in ev
        assert [i["id"] for i in ev["operational"]["items"]] == ["O1"]
        assert ev["operational"]["snapshot"]["sha256"] == hashlib.sha256(eve.read_bytes()).hexdigest()
        assert ev["operational"]["anchors"][0]["line"] == 2
        assert ev["retrieval"]["score_scope"] == "knowledge-only"
        rule = next(i for i in ev["knowledge"] if i["kind"] == "rule")
        assert rule["branch"] == "knowledge" and rule["role"] == "reference" and rule["version"] == "unconfirmed"
        assert any("SID without revision" in u for u in ev["unknowns"])
        prompt = (out / f"case1-{method}-candidate.prompt.txt").read_text()
        assert "operational" in prompt and "does not establish" in prompt
        assert "such as E1, K2 or O1" in prompt
        assert "snapshot_sha256" not in prompt and "match_reason" not in prompt and "contributing" not in prompt


def test_candidate_cli_refuses_live_cross_analysis_and_missing(tmp_path):
    # live
    conn = _db(tmp_path, "live.db")
    _analysis(conn, 1, mode="live")
    _case(conn)
    _alert(conn, 1, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5))
    _group(conn, 1, 1, [1])
    eve = tmp_path / "eve.json"
    eve.write_text("x\n")
    conn.close()
    out = tmp_path / "live"
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", "1", "--out", str(out),
                           "--db", str(tmp_path / "live.db"), "--eve", str(eve)])
    assert rc == 2 and not (out / "case1-both-candidate.evidence.json").exists()

    # cross-analysis representative alert
    conn = _db(tmp_path, "x.db")
    _analysis(conn, 1)
    _analysis(conn, 2)
    _case(conn)
    _alert(conn, 9, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5), analysis_id=2)
    _group(conn, 1, 9, [9])
    conn.close()
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", "1", "--out", str(tmp_path / "x"),
                           "--db", str(tmp_path / "x.db"), "--eve", str(eve)])
    assert rc == 2 and not (tmp_path / "x" / "case1-both-candidate.evidence.json").exists()

    # missing EVE file
    conn = _db(tmp_path, "m.db")
    _analysis(conn)
    _case(conn)
    _alert(conn, 1, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5))
    _group(conn, 1, 1, [1])
    conn.close()
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", "1", "--out", str(tmp_path / "m"),
                           "--db", str(tmp_path / "m.db"), "--eve", str(tmp_path / "nope.json")])
    assert rc == 2 and not (tmp_path / "m" / "case1-both-candidate.evidence.json").exists()


def test_legacy_export_has_no_operational(tmp_path, monkeypatch):
    conn = _db(tmp_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    db_path = tmp_path / "t.db"
    conn.close()
    _patch_rag(monkeypatch, with_rule=False)
    out = tmp_path / "bundles"
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", "1", "--out", str(out), "--db", str(db_path)])
    assert rc == 0
    for method in rag_bundles.METHODS:
        ev = json.loads((out / f"case1-{method}.evidence.json").read_text())
        assert "operational" not in ev
        assert not (out / f"case1-{method}-candidate.prompt.txt").exists()
