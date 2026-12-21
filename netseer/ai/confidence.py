"""Retrieved-evidence confidence (CONCEPTS A6): a 0-3 score for how well the retrieved knowledge covers an intent.

Each Prompt Maker intent names the knowledge kinds it needs. The score rates the retrieved context, not the
explanation: 0 nothing retrieved · 1 retrieved but none of the required kinds · 2 some (or all but a missing SID) ·
3 all required kinds present and every looked-up SID found.
"""

from __future__ import annotations

REQUIRED: dict[str, tuple[str, ...]] = {
    "explain_simple": ("classtype",),
    "what_to_do": ("playbook", "mitigation"),
    "is_serious": ("classtype", "technique"),
    "technical": ("rule", "technique"),
    "summarise_analysis": ("classtype",),
}
LABEL = {"classtype": "plain description of the alert type", "technique": "MITRE ATT&CK technique",
         "mitigation": "recommended mitigation", "playbook": "response playbook", "rule": "Suricata rule details"}


def score(items: list[dict], intent: str, missing_sids: list[int]) -> dict:
    """{score, reasons, gaps} for one bundle: 0-3 coverage plus plain-language gaps for the unknowns list."""
    required = REQUIRED[intent]
    kinds = {it["kind"] for it in items}
    present = [k for k in required if k in kinds]
    missing = [k for k in required if k not in kinds]
    reasons: list[str] = []
    gaps: list[str] = []
    if not items:
        value = 0
        reasons.append("No knowledge was retrieved.")
    elif not present:
        value = 1
        reasons.append("Knowledge was retrieved, but none of the required kinds were found.")
    elif missing:
        value = 2
        reasons.append(f"Found: {', '.join(present)}.")
    else:
        value = 2 if missing_sids else 3
        reasons.append(f"Found: {', '.join(present)}.")
        if missing_sids:
            reasons.append("Some rules are not in the knowledge base.")
    for kind in missing:
        gaps.append(f"No {LABEL[kind]} was found in the knowledge base for this case.")
    for sid in missing_sids:
        gaps.append(f"Rule {sid} is not in the knowledge base.")
    return {"score": value, "reasons": reasons, "gaps": gaps}
