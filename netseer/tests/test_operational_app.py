"""K2: related network records in the evidence package of OFFLINE cases (prompt, verifier, AI page)."""

from __future__ import annotations

import json
import os

import pytest

from netseer.ai import explain, prompt_maker, verifier
from netseer.ai.schemas import ExplainOutput
from netseer.src.database import db
from netseer.src.engine import operational
from netseer.src.engine.ingest import eve_dir
from netseer.tests.test_operational_retrieval import (
    ANCHOR_TS,
    CUTOFF,
    DEST,
    HTTP_OK_TS,
    POST_CUTOFF_TS,
    SRC,
    _alert,
    _alert_raw,
    _analysis,
    _case,
    _db,
    _group,
    _http_line,
    _patch_rag,
)
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture


class StubBackend:
    model = "stub"

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def chat(self, system, user, schema, stop=None):
        self.calls += 1
        return self.replies.pop(0)


def _clean_output(evidence: dict) -> dict:
    """A reply that only restates the evidence, with valid refs."""
    band = evidence["band"]
    group = next(f for f in evidence["facts"] if f["kind"] == "group")
    return {
        "summary": f"NetSeer rates this case {band} risk.",
        "what_happened": f"Alerts were raised [{group['id']}].",
        "why_it_matters": "A device may be targeted; there is no sign the attempt worked.",
        "risk_explanation": f"The band is {band}, as NetSeer scored it.",
        "uncertainty": "Whether any attempt succeeded is unknown.",
        "recommended_actions": [{"action": "Check the device's login log.", "reason": "To see if it worked.",
                                 "refs": [group["id"]]}],
        "claims": [{"text": f"The band is {band}.", "refs": ["E2"]}],
    }


def _offline(tmp_path, name="t.db"):
    """An offline case 1 (analysis 1) with one HTTP anchor, plus its EVE data dir (no eve.json yet)."""
    conn = _db(tmp_path, name)
    _analysis(conn)
    _case(conn)
    _alert(conn, 1, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5))
    _group(conn, 1, 1, [1])
    data_dir = tmp_path / "data"
    eve = eve_dir(data_dir, 1) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    return conn, data_dir, eve


def test_record_fact_cutoff_and_unchanged_ids(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    eve.write_text("\n".join([_http_line(), _http_line(status=201, ts=POST_CUTOFF_TS), anchor]) + "\n",
                   encoding="utf-8")

    base = prompt_maker.build_evidence(conn, 1)
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    base_ids = [f["id"] for f in base["facts"]]
    rec_ids = [f["id"] for f in ev["facts"]]
    assert rec_ids[:len(base_ids)] == base_ids                       # existing E# ids unchanged
    records = [f for f in ev["facts"] if f["kind"] == "record"]
    assert len(records) == 1
    assert "HTTP status 200" in records[0]["text"]
    assert "HTTP status 201" not in records[0]["text"]               # post-cutoff excluded
    conn.close()


def test_generate_stores_reuses_and_detects_change(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    eve.write_text(_http_line() + "\n" + anchor + "\n", encoding="utf-8")

    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    stub = StubBackend([json.dumps(_clean_output(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    first = explain.generate(conn, 1, "explain_simple", stub, data_dir=data_dir)

    def boom(*a, **k):
        raise AssertionError("operational_observations was called")
    monkeypatch.setattr(operational, "operational_observations", boom)
    assert explain.status(conn, 1, "explain_simple", data_dir=data_dir) == \
        {"state": "done", "interpretation": first}

    ev2 = explain.evidence_for(conn, 1, "what_to_do", data_dir=data_dir, read=True)
    stub2 = StubBackend([json.dumps(_clean_output(ev2))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub2)
    second = explain.generate(conn, 1, "what_to_do", stub2, data_dir=data_dir)
    assert second != first                                           # another intent reused the records

    os.utime(eve, None)                                              # stamp changes
    assert explain.status(conn, 1, "explain_simple", data_dir=data_dir) == {"state": "none"}
    conn.close()


def test_status_before_generation_is_unread(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    eve.write_text(_http_line() + "\n" + anchor + "\n", encoding="utf-8")

    def boom(*a, **k):
        raise AssertionError("operational_observations was called")
    monkeypatch.setattr(operational, "operational_observations", boom)
    assert explain.status(conn, 1, "explain_simple", data_dir=data_dir) == {"state": "none"}
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir)   # read=False
    assert any("looked up when the explanation is generated" in u for u in ev["unknowns"])
    _, user = prompt_maker.messages(ev, "explain_simple")
    assert "looked up when the explanation is generated" in user
    conn.close()


def test_missing_eve_still_generates_with_unknown(tmp_path, monkeypatch):
    conn, data_dir, _ = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    assert ev["operational"]["state"] == "missing"
    assert any("not available" in u for u in ev["unknowns"])
    stub = StubBackend([json.dumps(_clean_output(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    first = explain.generate(conn, 1, "explain_simple", stub, data_dir=data_dir)
    assert explain.status(conn, 1, "explain_simple", data_dir=data_dir) == \
        {"state": "done", "interpretation": first}
    conn.close()


def test_live_case_evidence_has_no_operational(tmp_path, monkeypatch):
    conn = _db(tmp_path, "live.db")
    _analysis(conn, 1, mode="live")
    _case(conn)
    _alert(conn, 1, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5))
    _group(conn, 1, 1, [1])
    _patch_rag(monkeypatch, with_rule=False)
    base = prompt_maker.build_evidence(conn, 1)
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=tmp_path / "data", read=True)
    assert ev == base and "operational" not in ev
    conn.close()


def test_same_flow_id_two_analyses_isolated(tmp_path, monkeypatch):
    conn = _db(tmp_path, "t.db")
    _analysis(conn, 1)
    _analysis(conn, 2)
    _case(conn, 1, 1)
    _alert(conn, 1, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5), analysis_id=1)
    _group(conn, 1, 1, [1], aid=1)
    _case(conn, 2, 2)
    _alert(conn, 2, _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5), analysis_id=2)
    _group(conn, 2, 2, [2], aid=2)
    conn.execute("DELETE FROM case_groups WHERE case_id = 1 AND group_id = 2")   # helper hardcodes case 1
    conn.execute("INSERT INTO case_groups(case_id, group_id) VALUES (2, 2)")
    _patch_rag(monkeypatch, with_rule=False)

    data_dir = tmp_path / "data"
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    eve1 = eve_dir(data_dir, 1) / "eve.json"
    eve2 = eve_dir(data_dir, 2) / "eve.json"
    eve1.parent.mkdir(parents=True, exist_ok=True)
    eve2.parent.mkdir(parents=True, exist_ok=True)
    eve1.write_text(_http_line(status=200) + "\n" + anchor + "\n", encoding="utf-8")
    eve2.write_text(_http_line(status=404) + "\n" + anchor + "\n", encoding="utf-8")

    ev1 = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    ev2 = explain.evidence_for(conn, 2, "explain_simple", data_dir=data_dir, read=True)
    r1 = [f["text"] for f in ev1["facts"] if f["kind"] == "record"]
    r2 = [f["text"] for f in ev2["facts"] if f["kind"] == "record"]
    assert any("HTTP status 200" in t for t in r1) and not any("404" in t for t in r1)
    assert any("HTTP status 404" in t for t in r2) and not any("200" in t for t in r2)
    conn.close()


def test_stamp_change_during_read_raises_and_stores_nothing(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    eve.write_text(_http_line() + "\n" + anchor + "\n", encoding="utf-8")

    real = operational.operational_observations

    def tamper(conn_, case_id, eve_path):
        with open(eve_path, "a", encoding="utf-8") as fh:
            fh.write("\n")
        return real(conn_, case_id, eve_path)
    monkeypatch.setattr(operational, "operational_observations", tamper)

    with pytest.raises(explain.LLMError):
        explain.generate(conn, 1, "explain_simple", StubBackend([json.dumps({})]), data_dir=data_dir)
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == 0
    conn.close()


def test_prompt_budget_drops_records(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    lines = [_http_line(status=s) for s in (200, 201, 202)]
    eve.write_text("\n".join(lines + [anchor]) + "\n", encoding="utf-8")

    base_score = prompt_maker.build_evidence(conn, 1)["retrieval"]["score"]
    monkeypatch.setattr(prompt_maker, "PROMPT_CHARS", 1)             # tiny: every record dropped
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    assert [f for f in ev["facts"] if f["kind"] == "record"] == []
    assert ev["retrieval"]["score"] == base_score
    assert any("3 related network records left out to keep the prompt within its size limit" in u
               for u in ev["unknowns"])
    assert ev["operational"]["lines"] == {}                          # none of the dropped are listed
    conn.close()


def _g01_evidence():
    return {
        "facts": [
            {"id": "E1", "kind": "host", "text": "Source 10.0.0.1 is an internal device of type workstation."},
            {"id": "E2", "kind": "host", "text": "Source 10.0.0.2 is an internal device of type printer."},
            {"id": "E3", "kind": "band", "text": "NetSeer's band for this case is Medium."},
        ],
        "knowledge": [],
        "unknowns": [],
        "band": "Medium",
        "scope": "case",
        "success_signal": False,
    }


def _reply(claim_text, claim_refs):
    return ExplainOutput.model_validate({
        "summary": "A case was found.",
        "what_happened": "Alerts were raised.",
        "why_it_matters": "A device may be targeted.",
        "risk_explanation": "The band is medium.",
        "uncertainty": "Whether any attempt succeeded is unknown.",
        "recommended_actions": [{"action": "Check the device.", "reason": "To check.", "refs": ["E1"]}],
        "claims": [{"text": claim_text, "refs": list(claim_refs)}],
    })


def test_verifier_g01_swapped_refs_flag():
    out = _reply("Device 10.0.0.2 is affected.", ["E1"])
    flags = verifier.verify(out, _g01_evidence())["flags"]
    assert any(f["check"] == "citation" and f["detail"] ==
               "names 10.0.0.2, but the cited evidence is about 10.0.0.1" for f in flags)


def test_verifier_g01_right_refs_no_flag():
    out = _reply("Device 10.0.0.2 is affected.", ["E2"])
    assert verifier.verify(out, _g01_evidence())["flags"] == []


def test_verifier_g01_fact_without_ips_no_flag():
    out = _reply("Device 10.0.0.2 is affected.", ["E3"])
    assert verifier.verify(out, _g01_evidence())["flags"] == []


def test_verifier_g01_line_number_still_flagged_as_count():
    evidence = _g01_evidence()
    evidence["operational"] = {"lines": {"E9": 42}}
    out = _reply("There were 42 events.", ["E1"])
    flags = verifier.verify(out, evidence)["flags"]
    assert any(f["check"] == "entity" and f["detail"] == "count 42 is not in the evidence" for f in flags)


def test_reverse_flow_names_alert_source(tmp_path, monkeypatch):
    conn, data_dir, eve = _offline(tmp_path)
    _patch_rag(monkeypatch, with_rule=False)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    flow = json.dumps({"timestamp": "2025-10-09T09:53:21.000000+0000", "flow_id": 1001,
                       "event_type": "flow", "src_ip": DEST, "src_port": 80,
                       "dest_ip": SRC, "dest_port": 49152, "proto": "TCP",
                       "flow": {"start": "2025-10-09T09:53:19.000000+0000",
                                "end": "2025-10-09T09:53:21.000000+0000",
                                "pkts_toserver": 3, "pkts_toclient": 5}})
    eve.write_text(flow + "\n" + anchor + "\n", encoding="utf-8")
    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    rec = next(f for f in ev["facts"] if f["kind"] == "record")
    assert f"alert source {SRC} port 49152" in rec["text"]
    assert f"alert destination {DEST} port 80" in rec["text"]
    assert "5 packets from the alert source and 3 from the alert destination" in rec["text"]
    conn.close()


def test_ai_page_shows_eve_line(admin_client, monkeypatch):
    client = admin_client
    conn = db.connect(client.app.state.db_path)
    _analysis(conn)
    _case(conn)
    anchor = _alert_raw(1001, "TCP", SRC, 49152, DEST, 80, ANCHOR_TS, tx_id=5)
    _alert(conn, 1, anchor)
    _group(conn, 1, 1, [1])
    _patch_rag(monkeypatch, with_rule=False)
    data_dir = client.app.state.data_dir
    eve = eve_dir(data_dir, 1) / "eve.json"
    eve.parent.mkdir(parents=True, exist_ok=True)
    eve.write_text(_http_line() + "\n" + anchor + "\n", encoding="utf-8")

    ev = explain.evidence_for(conn, 1, "explain_simple", data_dir=data_dir, read=True)
    stub = StubBackend([json.dumps(_clean_output(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "explain_simple", stub, data_dir=data_dir)

    page = client.get(f"/ai?interpretation={sid}")
    assert page.status_code == 200
    assert "(eve.json line 1)" in page.text
    conn.close()
