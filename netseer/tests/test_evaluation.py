"""Evaluation page: admin-only, read-only view of the scoring_cases compare results file."""

from __future__ import annotations

import json

from netseer.tests.test_auth import USER_PW, csrf, do_setup, login


def eval_path(client):
    return client.app.state.db_path.with_name("evaluation.json")


def write(client, text):
    eval_path(client).write_text(text)


def variant(n=30, usable=30, mean=0.61, median=0.60, at_target=7, flagged=0, latency=69.1):
    return {"n": n, "usable": usable, "mean": mean, "median": median, "at_target": at_target,
            "by_band": {"High": 0.61, "Medium": 0.57, "Low": 0.55}, "missing": {"alerts": 26},
            "flagged": flagged, "median_latency_s": latency}


def model(name, different_evidence=0):
    return {"model": name, "variants": {"R0": variant(), "R3": variant()},
            "r3_vs_r0": {"better": 19, "worse": 5, "same": 6}, "different_evidence": different_evidence}


def result(*models):
    return {"created_at": "2026-12-28T10:00:00+00:00", "intent": "what_to_do", "target": 0.8, "n_cases": 30,
            "models": list(models)}


def test_no_file_shows_empty_state(client):
    do_setup(client)
    login(client)
    page = client.get("/evaluation")
    assert page.status_code == 200
    assert "No evaluation yet" in page.text


def test_valid_file_shows_scores(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("llama3.2:3b"), model("qwen2.5:3b"))))
    page = client.get("/evaluation")
    assert page.status_code == 200
    text = page.text
    assert "llama3.2:3b" in text and "qwen2.5:3b" in text
    assert "0.61" in text
    assert "7 of 30" in text
    assert "83%" in text


def test_model_name_is_escaped(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("<b>bold</b>"))))
    page = client.get("/evaluation")
    assert page.status_code == 200
    assert "&lt;b&gt;bold&lt;/b&gt;" in page.text
    assert "<b>bold</b>" not in page.text


def test_broken_json_shows_error(client):
    do_setup(client)
    login(client)
    write(client, "{not json")
    page = client.get("/evaluation")
    assert page.status_code == 200
    assert "The evaluation file could not be read. Run the compare command again." in page.text


def test_non_object_json_shows_error(client):
    do_setup(client)
    login(client)
    write(client, json.dumps([1, 2, 3]))
    page = client.get("/evaluation")
    assert page.status_code == 200
    assert "The evaluation file could not be read. Run the compare command again." in page.text


def test_viewer_gets_403_and_no_nav(client):
    do_setup(client)
    login(client)
    token = csrf(client, "/settings")
    client.post("/settings/users", data={"csrf_token": token, "username": "viewer",
                                         "password": USER_PW, "confirm": USER_PW})
    client.post("/logout", data={"csrf_token": token})
    login(client, "viewer", USER_PW)
    assert client.get("/evaluation").status_code == 403
    assert 'href="/evaluation"' not in client.get("/settings").text


def test_different_evidence_shows_note(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("llama3.2:3b", different_evidence=3))))
    page = client.get("/evaluation")
    assert page.status_code == 200
    assert "llama3.2:3b: 3 replies used different case evidence from the first model, so compare with care." in page.text
