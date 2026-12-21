"""Step: retrieved-evidence confidence (CONCEPTS A6): 0-3 scores and evidence-gap lines."""

from __future__ import annotations

from netseer.ai import confidence


def item(kind: str) -> dict:
    return {"kind": kind, "key": kind, "title": kind, "text": kind, "url": None,
            "method": "exact", "rank": 1, "bm25": None, "source": "x"}


def test_score_zero_when_nothing_retrieved():
    out = confidence.score([], "is_serious", [])
    assert out["score"] == 0
    assert any("No knowledge was retrieved" in r for r in out["reasons"])
    assert "No plain description of the alert type was found in the knowledge base for this case." in out["gaps"]
    assert "No MITRE ATT&CK technique was found in the knowledge base for this case." in out["gaps"]


def test_score_one_when_required_kinds_absent():
    out = confidence.score([item("playbook")], "is_serious", [])
    assert out["score"] == 1
    assert "No plain description of the alert type was found in the knowledge base for this case." in out["gaps"]
    assert "No MITRE ATT&CK technique was found in the knowledge base for this case." in out["gaps"]


def test_score_two_when_some_required_kinds_present():
    out = confidence.score([item("classtype")], "is_serious", [])
    assert out["score"] == 2
    assert "No MITRE ATT&CK technique was found in the knowledge base for this case." in out["gaps"]
    assert not any("alert type" in g for g in out["gaps"])


def test_score_two_when_all_present_but_a_sid_is_missing():
    out = confidence.score([item("classtype"), item("technique")], "is_serious", [2001219])
    assert out["score"] == 2
    assert "Rule 2001219 is not in the knowledge base." in out["gaps"]


def test_score_three_when_all_present_and_no_missing_sids():
    out = confidence.score([item("classtype"), item("technique")], "is_serious", [])
    assert out["score"] == 3
    assert out["gaps"] == []
