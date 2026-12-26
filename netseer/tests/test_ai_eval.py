"""Evaluation-only keyword score and mutation test (CONCEPTS A8 faithfulness)."""

from __future__ import annotations

import json

import pytest

from netseer.ai import prompt_maker
from netseer.ai.schemas import ExplainOutput
from netseer.eval import ai_eval
from netseer.tests.test_ai import case, clean_output  # noqa: F401 - fixture
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture


EV = {
    "band": "High",
    "facts": [
        {"id": "E1", "kind": "overview",
         "text": 'Case "t2: 7": 5 alerts in 2 alert groups from 2026-01-01T00:00:00+00:00 to '
                 "2026-01-01T01:00:00+00:00 UTC."},
        {"id": "E2", "kind": "group",
         "text": 'Alert group: SID 2046045 "ET DOS Possible Scan" (attempted-dos), 10.0.0.1 -> 10.0.0.2 '
                 "port 80/TCP, 5 alerts from 2026-01-01T00:00:00+00:00 to 2026-01-01T01:00:00+00:00 UTC."},
    ],
}

BASE = {
    "summary": "NetSeer rates this case High risk.",
    "what_happened": "5 alerts were raised.",
    "why_it_matters": "10.0.0.1 sent traffic to 10.0.0.2 on port 80.",
    "risk_explanation": "The rule is SID 2046045.",
    "uncertainty": "Whether it worked is unknown.",
    "recommended_actions": [{"action": "Check the log.", "reason": "To confirm.", "refs": ["E2"]}],
    "claims": [{"text": "Traffic was seen.", "refs": ["E2"]}],
}


def test_keyword_score_and_port_boundaries():
    out = ExplainOutput.model_validate(BASE)
    kws = ai_eval.keywords(EV)
    assert list(kws) == ["band", "alerts", "source", "destination", "port", "rule"]
    assert ai_eval.keyword_score(out, EV) == (1.0, [])
    missing_band = ExplainOutput.model_validate({**BASE, "summary": "NetSeer rates this case."})
    score, names = ai_eval.keyword_score(missing_band, EV)
    assert score == pytest.approx(5 / 6) and names == ["band"]
    assert kws["alerts"].search("five alerts")
    assert not kws["alerts"].search("2,5 alerts") and not kws["alerts"].search("15 alerts")
    port = kws["port"]
    assert not port.search("8080")
    assert not port.search("10.0.0.80")
    assert not port.search("80.1.2.3")
    assert port.search("port 80.")


def test_nonexistent_citation_detected_by_verifier(case):  # noqa: F811
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    out = ExplainOutput.model_validate(clean_output(ev))
    mutant = next(m for m in ai_eval.mutants(out, ev) if m["type"] == "non-existent citation")
    assert ai_eval.detected(out, mutant["output"], ev) == ["verifier"]


def test_overclaim_controls_is_missed(case):  # noqa: F811
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    out = ExplainOutput.model_validate(clean_output(ev))
    mutant = next(m for m in ai_eval.mutants(out, ev)
                  if m["type"] == "overclaim" and "controls the device" in m["change"])
    assert ai_eval.detected(out, mutant["output"], ev) == []


def test_mutants_leave_original_unchanged(case):  # noqa: F811
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    out = ExplainOutput.model_validate(clean_output(ev))
    before = out.model_dump()
    ai_eval.mutants(out, ev)
    assert out.model_dump() == before


def test_main_prints_every_type(case, capsys):  # noqa: F811
    client, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    conn.execute(
        "INSERT INTO interpretations(case_id, intent, model, evidence_hash, output_json, verification_json, "
        "created_at) VALUES (?, 'explain_simple', 'm', 'h', ?, ?, 'x')",
        (inc["id"], json.dumps({"output": clean_output(ev), "evidence": ev}),
         json.dumps({"passed": True, "flags": []})))
    rc = ai_eval.main(["--db", str(client.app.state.db_path)])
    out = capsys.readouterr().out
    assert rc == 0
    for t in ai_eval._TYPES:
        assert t in out
