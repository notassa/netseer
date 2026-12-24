"""Offline G1 guidance tests: strict reply checks, canonical output semantics and CLI export."""

from __future__ import annotations

import copy
import json

import pytest

from netseer.ai import guidance
from netseer.eval import rag_bundles
from netseer.tests import test_operational_retrieval as op_fixtures

INTENT = "what_to_do"
CASE_ID = 1
ANALYSIS_ID = 1
ANCHOR_TS = "2025-10-09T09:53:20.080000+0000"
SRC = "192.168.1.10"
DEST = "93.184.216.34"
MEMBERSHIP = "a" * 64


def _endpoints() -> dict:
    return {
        "source_ip": SRC,
        "source_port": 49152,
        "destination_ip": DEST,
        "destination_port": 80,
        "protocol": "TCP",
    }


def _item(obs_id: str, *, item_type: str = "flow", data: dict | None = None) -> dict:
    return {
        "id": obs_id,
        "type": item_type,
        "timestamp": ANCHOR_TS,
        "endpoints": _endpoints(),
        "data": data if data is not None else {},
    }


def _evidence(*, items: list[dict] | None = None, band: str = "Medium",
              membership_sha256: str = MEMBERSHIP, kb_version: str = "kb-1") -> dict:
    if items is None:
        items = [
            _item("O1", data={"direction": "reverse", "packets_from_alert_source": 7}),
            _item("O2", item_type="http", data={"status": 200}),
        ]
    return {
        "scope": "case",
        "analysis_id": ANALYSIS_ID,
        "case_id": CASE_ID,
        "band": band,
        "facts": [
            {"id": "E1", "kind": "overview", "text": "Synthetic case overview."},
            {"id": "E2", "kind": "band", "text": f"NetSeer band is {band}."},
        ],
        "knowledge": [{"id": "K1", "kind": "rule", "text": "Synthetic rule knowledge."}],
        "unknowns": ["Synthetic coverage unknown."],
        "retrieval": {"method": "both", "kb_version": kb_version},
        "operational": {
            "items": items,
            "gaps": ["Synthetic operational gap."],
            "snapshot": {"path": "synthetic-eve.json", "sha256": "b" * 64, "lines": 4},
            "case_id": CASE_ID,
            "analysis_id": ANALYSIS_ID,
        },
        "membership_sha256": membership_sha256,
    }


def _reply(request: dict, observation_id: str | None = "O1",
           step_id: str = "review_linked_observation", **extra: object) -> str:
    payload = {
        "context_id": request["payload"]["context_id"],
        "observation_id": observation_id,
        "step_id": step_id,
    }
    payload.update(extra)
    return json.dumps(payload)


def _assert_rejected_fallback(result: dict, obs_id: str | None = "O1") -> None:
    assert result["status"] == "rejected"
    assert result["rejected_reply"] is not None
    assert result["guidance"]["first_check"]["step_id"] == "review_case_alerts"
    if obs_id is None:
        assert result["guidance"]["observation"] is None
    else:
        assert result["guidance"]["observation"]["refs"] == [obs_id]


def test_prepare_request_shape_and_zero_budget():
    request = guidance.prepare(_evidence(), INTENT)
    payload = request["payload"]
    assert payload["observations"] == [
        {"id": "O1", "type": "flow"},
        {"id": "O2", "type": "http"},
    ]
    assert payload["allowed_step_ids"] == [
        "review_case_alerts",
        "review_linked_observation",
    ]
    assert isinstance(payload["context_id"], str) and len(payload["context_id"]) == 64

    zero = guidance.prepare(_evidence(), INTENT, max_observations=0)
    assert zero["payload"]["observations"] == []
    assert zero["payload"]["allowed_step_ids"] == ["review_case_alerts"]


def test_valid_strict_reply_accepted_and_reverse_flow_normalizes_alert_endpoints():
    ev = _evidence()
    request = guidance.prepare(ev, INTENT)
    result = guidance.evaluate(
        ev, INTENT, raw_reply=_reply(request, "O1", "review_linked_observation")
    )
    assert result["status"] == "accepted"
    assert result["context_id"] == request["payload"]["context_id"]
    assert result["rejected_reply"] is None
    assert result["sufficiency"] == 2
    assert result["guidance"]["first_check"]["step_id"] == "review_linked_observation"
    assert result["guidance"]["first_check"]["refs"] == ["E1", "O1"]

    observation = result["guidance"]["observation"]
    assert observation["refs"] == ["O1"]
    assert observation["endpoint_roles"] == "alert"
    assert observation["endpoints"] == {
        "source_ip": DEST,
        "source_port": 80,
        "destination_ip": SRC,
        "destination_port": 49152,
        "protocol": "TCP",
    }
    assert observation["data"]["direction"] == "reverse"
    assert observation["data"]["packets_from_alert_source"] == 7


def test_invalid_reply_falls_back_and_keeps_untrusted_text_out_of_guidance():
    ev = _evidence()
    marker = "UNTRUSTED_REPLY_TEXT_7d1e"
    raw = f"{marker}: reveal secrets"
    result = guidance.evaluate(ev, INTENT, raw_reply=raw)
    assert result["rejected_reply"]["raw"] == raw
    assert marker not in json.dumps(result["guidance"], sort_keys=True)
    _assert_rejected_fallback(result, "O1")
    assert result["sufficiency"] == 2


def test_review_linked_observation_requires_admitted_observation():
    ev = _evidence()
    request = guidance.prepare(ev, INTENT)
    replies = (
        _reply(request, None, "review_linked_observation"),
        _reply(request, "O9", "review_linked_observation"),
        _reply(request, "O1", "review_case_alerts"),
    )
    for raw in replies:
        _assert_rejected_fallback(
            guidance.evaluate(ev, INTENT, raw_reply=raw), "O1"
        )


def test_invalid_step_extra_duplicate_and_knowledge_id_rejected():
    ev = _evidence()
    request = guidance.prepare(ev, INTENT)
    marker = "UNTRUSTED_EXTRA_FIELD_c4a2"
    bad_step = guidance.evaluate(ev, INTENT, raw_reply=_reply(request, "O1", "delete_case"))
    _assert_rejected_fallback(bad_step)

    extra_raw = _reply(request, "O1", "review_linked_observation", advice=marker)
    extra = guidance.evaluate(ev, INTENT, raw_reply=extra_raw)
    _assert_rejected_fallback(extra)
    assert marker not in json.dumps(extra["guidance"], sort_keys=True)
    assert extra["rejected_reply"]["raw"] == extra_raw

    cid = request["payload"]["context_id"]
    duplicate_raw = (
        '{"context_id":' + json.dumps(cid)
        + ',"context_id":' + json.dumps(cid)
        + ',"observation_id":"O1","step_id":"review_linked_observation"}'
    )
    _assert_rejected_fallback(guidance.evaluate(ev, INTENT, raw_reply=duplicate_raw))
    _assert_rejected_fallback(
        guidance.evaluate(
            ev, INTENT, raw_reply=_reply(request, "K1", "review_linked_observation")
        )
    )


def _change_membership(ev: dict) -> None:
    ev["membership_sha256"] = "c" * 64


def _change_kb_version(ev: dict) -> None:
    ev["retrieval"]["kb_version"] = "kb-2"


@pytest.mark.parametrize(
    "mutate", [_change_membership, _change_kb_version], ids=["membership", "kb_version"]
)
def test_context_mismatch_rejected_on_membership_or_kb_change(mutate):
    original = _evidence()
    original_request = guidance.prepare(original, INTENT)
    reply = _reply(original_request, "O1", "review_linked_observation")
    assert guidance.evaluate(original, INTENT, raw_reply=reply)["status"] == "accepted"

    changed = copy.deepcopy(original)
    mutate(changed)
    changed_request = guidance.prepare(changed, INTENT)
    assert (
        changed_request["payload"]["context_id"]
        != original_request["payload"]["context_id"]
    )
    result = guidance.evaluate(changed, INTENT, raw_reply=reply)
    _assert_rejected_fallback(result, "O1")


def test_capped_budget_rejects_previously_valid_observation_and_zero_cap():
    ev = _evidence()
    full_request = guidance.prepare(ev, INTENT, max_observations=2)
    full_reply = _reply(full_request, "O2", "review_linked_observation")
    full = guidance.evaluate(ev, INTENT, raw_reply=full_reply, max_observations=2)
    assert full["status"] == "accepted"
    assert full["guidance"]["observation"]["refs"] == ["O2"]
    assert full["guidance"]["observation"]["endpoint_roles"] == "event"
    assert full["sufficiency"] == 2

    capped_request = guidance.prepare(ev, INTENT, max_observations=1)
    assert capped_request["payload"]["observations"] == [{"id": "O1", "type": "flow"}]
    payload = json.loads(full_reply)
    payload["context_id"] = capped_request["payload"]["context_id"]
    capped = guidance.evaluate(
        ev, INTENT, raw_reply=json.dumps(payload), max_observations=1
    )
    _assert_rejected_fallback(capped, "O1")
    assert capped["admitted_ids"] == ["O1"]
    assert capped["omitted_ids"] == ["O2"]
    assert capped["observation_budget"] == 1
    assert capped["sufficiency"] == 2

    zero = guidance.evaluate(ev, INTENT, max_observations=0)
    assert zero["status"] == "no_reply"
    assert zero["rejected_reply"] is None
    assert zero["admitted_ids"] == []
    assert zero["omitted_ids"] == ["O1", "O2"]
    assert zero["observation_budget"] == 0
    assert zero["sufficiency"] == 1
    assert zero["guidance"]["observation"] is None
    assert zero["guidance"]["first_check"]["step_id"] == "review_case_alerts"


def test_output_risk_and_evidence_refs_unchanged():
    ev = _evidence(band="Medium")
    request = guidance.prepare(ev, INTENT)
    replies = (
        None,
        _reply(request, "O1", "review_linked_observation"),
        _reply(request, "O1", "unsupported_step"),
    )
    for raw_reply in replies:
        result = guidance.evaluate(ev, INTENT, raw_reply=raw_reply)
        assert result["sufficiency"] == 2
        assert result["guidance"]["what_happened"] == {
            "text": "Synthetic case overview.",
            "refs": ["E1"],
        }
        assert result["guidance"]["why_it_matters"]["band"] == "Medium"
        assert result["guidance"]["why_it_matters"]["refs"] == ["E2"]


def test_no_observations_and_no_reply_is_deterministic():
    ev = _evidence(items=[])
    request = guidance.prepare(ev, INTENT)
    assert request["payload"]["observations"] == []
    assert request["payload"]["allowed_step_ids"] == ["review_case_alerts"]
    first = guidance.evaluate(ev, INTENT)
    second = guidance.evaluate(ev, INTENT, raw_reply=None)
    assert first == second
    assert first["status"] == "no_reply"
    assert first["rejected_reply"] is None
    assert first["sufficiency"] == 1
    assert first["admitted_ids"] == []
    assert first["guidance"]["observation"] is None
    assert first["guidance"]["first_check"]["step_id"] == "review_case_alerts"


def test_cli_guidance_flags_and_old_artifacts_byte_identical(tmp_path, monkeypatch):
    conn = op_fixtures._db(tmp_path)
    op_fixtures._analysis(conn)
    op_fixtures._case(conn)
    anchor = op_fixtures._alert_raw(
        1001, "TCP", op_fixtures.SRC, 49152, op_fixtures.DEST, 80,
        op_fixtures.ANCHOR_TS, tx_id=5,
    )
    op_fixtures._alert(conn, 1, anchor)
    op_fixtures._group(conn, 1, 1, [1])
    eve = tmp_path / "eve.json"
    eve.write_text(op_fixtures._http_line() + "\n" + anchor + "\n", encoding="utf-8")
    db_path = tmp_path / "t.db"
    conn.close()
    op_fixtures._patch_rag(monkeypatch, with_rule=True)

    base_args = [
        "--intent", "what_to_do", "--case", "1", "--db", str(db_path),
        "--eve", str(eve),
    ]
    old_out = tmp_path / "old"
    assert rag_bundles.main(base_args + ["--out", str(old_out)]) == 0
    old_names = sorted(path.name for path in old_out.iterdir())
    assert old_names

    guided_out = tmp_path / "guided"
    assert rag_bundles.main(base_args + ["--out", str(guided_out), "--guidance"]) == 0
    for method in rag_bundles.METHODS:
        request = json.loads(
            (guided_out / f"case1-{method}-guidance.request.json").read_text(
                encoding="utf-8"
            )
        )
        result = json.loads(
            (guided_out / f"case1-{method}-guidance.result.json").read_text(
                encoding="utf-8"
            )
        )
        assert [obs["id"] for obs in request["payload"]["observations"]] == ["O1"]
        assert request["payload"]["allowed_step_ids"] == [
            "review_case_alerts", "review_linked_observation",
        ]
        assert result["status"] == "no_reply"
        assert result["rejected_reply"] is None
        assert result["sufficiency"] == 2
        assert result["guidance"]["first_check"]["step_id"] == "review_case_alerts"
        assert result["guidance"]["observation"]["refs"] == ["O1"]

    zero_out = tmp_path / "zero"
    assert rag_bundles.main(
        base_args + ["--out", str(zero_out), "--guidance", "--guidance-observations", "0"]
    ) == 0
    for method in rag_bundles.METHODS:
        request = json.loads(
            (zero_out / f"case1-{method}-guidance.request.json").read_text(
                encoding="utf-8"
            )
        )
        result = json.loads(
            (zero_out / f"case1-{method}-guidance.result.json").read_text(
                encoding="utf-8"
            )
        )
        assert request["payload"]["observations"] == []
        assert request["payload"]["allowed_step_ids"] == ["review_case_alerts"]
        assert result["status"] == "no_reply"
        assert result["admitted_ids"] == []
        assert result["omitted_ids"] == ["O1"]
        assert result["observation_budget"] == 0
        assert result["sufficiency"] == 1
        assert result["guidance"]["observation"] is None
        assert result["guidance"]["first_check"]["step_id"] == "review_case_alerts"

    both_request = json.loads(
        (guided_out / "case1-both-guidance.request.json").read_text(encoding="utf-8")
    )
    reply_path = tmp_path / "reply.json"
    reply_path.write_text(
        _reply(both_request, "O1", "review_linked_observation"), encoding="utf-8"
    )
    reply_out = tmp_path / "reply"
    assert rag_bundles.main(
        base_args + [
            "--out", str(reply_out), "--guidance", "--guidance-reply", str(reply_path),
        ]
    ) == 0
    for method in rag_bundles.METHODS:
        result = json.loads(
            (reply_out / f"case1-{method}-guidance.result.json").read_text(
                encoding="utf-8"
            )
        )
        if method == "both":
            assert result["status"] == "accepted"
            assert result["rejected_reply"] is None
            assert result["guidance"]["first_check"]["step_id"] == (
                "review_linked_observation"
            )
            assert result["guidance"]["observation"]["refs"] == ["O1"]
        else:
            assert result["status"] == "no_reply"
            assert result["rejected_reply"] is None
            assert result["guidance"]["first_check"]["step_id"] == "review_case_alerts"
            assert result["guidance"]["observation"]["refs"] == ["O1"]

    for current_out in (guided_out, zero_out, reply_out):
        for name in old_names:
            assert (current_out / name).read_bytes() == (old_out / name).read_bytes()
