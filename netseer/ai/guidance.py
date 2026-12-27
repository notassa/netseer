"""Build and check guidance replies for one offline K1 evidence bundle."""

from __future__ import annotations

import hashlib
import json

from pydantic import BaseModel, ConfigDict, ValidationError

_POLICY_VERSION = "1"
_CASE_STEP = "review_case_alerts"
_LINKED_STEP = "review_linked_observation"
EVIDENCE_LIMIT = "The capture observations alone cannot establish intent or outcome."
ALERTS_REVIEW = "Review the recorded alerts for this analysis."
_SYSTEM = (
    "Select a read-only review step for this NetSeer case. Copy context_id exactly. "
    "Choose review_case_alerts with observation_id null to review the case's linked alerts. "
    "Choose review_linked_observation with a listed observation_id to review one linked observation. "
    "Return only the fields in the JSON schema."
)


class _Reply(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    context_id: str
    observation_id: str | None
    step_id: str


def prepare(evidence: dict, intent: str, max_observations: int = 5) -> dict:
    """Return a selection request whose digest binds the reply to the full case evidence."""
    if not 0 <= max_observations <= 5:
        raise ValueError("The observation budget must be between 0 and 5.")
    observations = [{"id": item["id"], "type": item["type"]}
                    for item in evidence["operational"]["items"][:max_observations]]
    steps = [_CASE_STEP, _LINKED_STEP] if observations else [_CASE_STEP]
    payload = {"observations": observations, "allowed_step_ids": steps}
    schema = _Reply.model_json_schema()
    binding = {"version": _POLICY_VERSION, "evidence": evidence, "intent": intent,
               "system": _SYSTEM, "schema": schema, "payload": payload, "item_budget": max_observations}
    canonical = json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload["context_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {"system": _SYSTEM, "reply_schema": schema, "payload": payload}


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Repeated JSON field.")
    return fields


def _check_reply(raw: str, payload: dict, admitted: dict[str, dict]) -> tuple[_Reply | None, str | None]:
    try:
        reply = _Reply.model_validate(json.loads(raw, object_pairs_hook=_unique_fields))
    except (ValidationError, ValueError, RecursionError):
        return None, "The reply has invalid JSON or fields."
    if reply.context_id != payload["context_id"]:
        return None, "The reply belongs to a different evidence request."
    if reply.step_id not in payload["allowed_step_ids"]:
        return None, "The selected review step is unavailable."
    if reply.step_id == _LINKED_STEP and reply.observation_id not in admitted:
        return None, "The linked check requires an admitted observation ID."
    if reply.step_id == _CASE_STEP and reply.observation_id is not None:
        return None, "The case-alert check requires a null observation ID."
    return reply, None


def case_alert_check() -> dict:
    """The fixed no-reply first check: review the case's linked alerts (refs are set by the caller)."""
    return {
        "step_id": _CASE_STEP,
        "instruction": "Open the selected case in NetSeer and review its linked alerts.",
        "expected_finding": "Check whether the listed hosts and alert times match expected activity.",
    }


def _observation(item: dict) -> dict:
    endpoints = dict(item["endpoints"])
    if item["type"] == "flow" and item["data"]["direction"] == "reverse":
        endpoints.update(source_ip=endpoints["destination_ip"], destination_ip=endpoints["source_ip"],
                         source_port=endpoints["destination_port"], destination_port=endpoints["source_port"])
    return {"type": item["type"], "timestamp": item["timestamp"], "endpoints": endpoints,
            "endpoint_roles": "alert" if item["type"] == "flow" else "event",
            "data": item["data"], "refs": [item["id"]]}


def evaluate(evidence: dict, intent: str, raw_reply: str | None = None, max_observations: int = 5) -> dict:
    """Check a canned reply and render cited guidance or a deterministic case-alert review."""
    payload = prepare(evidence, intent, max_observations)["payload"]
    items = evidence["operational"]["items"]
    admitted = {item["id"]: item for item in items[:max_observations]}
    reply, rejection = _check_reply(raw_reply, payload, admitted) if raw_reply is not None else (None, None)
    overview = next(fact for fact in evidence["facts"] if fact["kind"] == "overview")
    band = next(fact for fact in evidence["facts"] if fact["kind"] == "band")
    selected = reply.observation_id if reply else next(iter(admitted), None)
    step_id = reply.step_id if reply else _CASE_STEP
    if step_id == _LINKED_STEP:
        first_check = {
            "step_id": step_id,
            "instruction": "Open the case's linked alerts in NetSeer and compare them with the cited observation.",
            "expected_finding": "Look for a linked alert with the same endpoint pair in the case time range.",
            "refs": [overview["id"], selected],
        }
    else:
        first_check = {**case_alert_check(), "refs": [overview["id"]]}
    status = "rejected" if rejection else "accepted" if reply else "no_reply"
    label = "Needs review" if rejection else "Evidence checks passed" if reply and selected else "Limited evidence"
    return {
        "context_id": payload["context_id"],
        "status": status,
        "rejected_reply": {"reason": rejection, "raw": raw_reply} if rejection else None,
        "scope": {"case_id": evidence["case_id"], "analysis_id": evidence["analysis_id"], "intent": intent},
        "membership_sha256": evidence["membership_sha256"],
        "admitted_ids": list(admitted),
        "omitted_ids": [item["id"] for item in items[max_observations:]],
        "observation_budget": max_observations,
        "sufficiency": 2 if admitted else 1,
        "sufficiency_limit": "Level 3 requires independent confirmation that references apply to the case.",
        "guidance": {
            "label": label,
            "what_happened": {"text": overview["text"], "refs": [overview["id"]]},
            "why_it_matters": {
                "text": "Use the case band to prioritize a review of the observed activity.",
                "band": evidence["band"],
                "refs": [band["id"]],
            },
            "observation": _observation(admitted[selected]) if selected else None,
            "first_check": first_check,
            "when_to_ask_for_help": "If you cannot explain the activity, check the device: who uses it, what is running, and its recent logins and logs.",
            "unknowns": [EVIDENCE_LIMIT, *evidence["unknowns"], *evidence["operational"]["gaps"]],
        },
    }
