"""Evaluation page: admin-only, read-only view of the scoring_cases compare results file."""

from __future__ import annotations

import json

from netseer.ai import explain, prompt_maker
from netseer.ai.schemas import ExplainOutput
from netseer.eval.ai_eval import keyword_score
from netseer.tests.test_ai import StubBackend, case, clean_output  # noqa: F401 - fixture
from netseer.tests.test_auth import USER_PW, admin_client, csrf, do_setup, login  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture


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
    page = client.get("/evaluation?tab=compare")
    assert page.status_code == 200
    assert "No evaluation yet" in page.text


def test_completeness_note_is_visible_and_guide_collapsed(client):
    do_setup(client)
    login(client)
    note = "Keyword coverage (completeness proxy) is an automatic text check: the share of required case facts an explanation mentions. It does not measure factual accuracy."
    empty = client.get("/evaluation?tab=compare").text
    write(client, json.dumps(result(model("llama3.2:3b"))))
    full = client.get("/evaluation?tab=compare").text
    for text in (empty, full):
        assert text.count(note) == 1
        assert text.index(note) < text.index("How to read this")
    start = full.index('<details class="card section"')
    assert "open" not in full[start:full.index(">", start)].split()
    assert "project target" in full[start:full.index("</details>", start)]


def test_valid_file_shows_scores(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("llama3.2:3b"), model("qwen2.5:3b"))))
    page = client.get("/evaluation?tab=compare")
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
    page = client.get("/evaluation?tab=compare")
    assert page.status_code == 200
    assert "&lt;b&gt;bold&lt;/b&gt;" in page.text
    assert "<b>bold</b>" not in page.text


def test_broken_json_shows_error(client):
    do_setup(client)
    login(client)
    write(client, "{not json")
    page = client.get("/evaluation?tab=compare")
    assert page.status_code == 200
    assert "The evaluation file could not be read. Run the compare command again." in page.text


def test_non_object_json_shows_error(client):
    do_setup(client)
    login(client)
    write(client, json.dumps([1, 2, 3]))
    page = client.get("/evaluation?tab=compare")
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
    assert client.get("/evaluation?tab=compare").status_code == 403
    assert 'href="/evaluation"' not in client.get("/settings").text


def test_different_evidence_shows_note(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("llama3.2:3b", different_evidence=3))))
    page = client.get("/evaluation?tab=compare")
    assert page.status_code == 200
    assert "llama3.2:3b: 3 replies used different case evidence from the first model, so compare with care." in page.text


def save(case):
    """Save one explanation for the case through explain.generate with a stub model; returns (id, evidence)."""
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    stub = StubBackend([json.dumps(clean_output(ev))])
    return explain.generate(conn, inc["id"], "explain_simple", stub), ev


def clean_score(ev):
    return keyword_score(ExplainOutput.model_validate(clean_output(ev)), ev)


def add_row(conn, case_id, intent, output_json, verification_json='{"passed": true, "flags": []}'):
    conn.execute("INSERT INTO interpretations(case_id, intent, model, evidence_hash, created_at, output_json, "
                 "verification_json) VALUES (?, ?, 'stub', 'h', '2026-12-01T00:00:00', ?, ?)",
                 (case_id, intent, output_json, verification_json))


def test_saved_explanation_is_scored_without_results_file(case):
    client, conn, _ = case
    iid, ev = save(case)
    score, missing = clean_score(ev)
    page = client.get("/evaluation?tab=saved")
    assert page.status_code == 200
    assert not eval_path(client).exists()
    assert f"{score:.2f}" in page.text
    assert ("Meets target" if score >= 0.8 else "Below target") in page.text
    assert all(name in page.text for name in missing)
    assert f'href="/ai?interpretation={iid}"' in page.text
    assert f"<td>#{iid}</td>" in page.text
    cid = conn.execute("SELECT case_id FROM interpretations WHERE id = ?", (iid,)).fetchone()["case_id"]
    assert page.text.index("Time (UTC)") < page.text.index("Case ID") < page.text.index(">Case</th>")
    assert f"<td>{cid}</td>" in page.text


def test_unusable_reply_scores_zero_and_lowers_mean(case):
    client, conn, inc = case
    _, ev = save(case)
    score, _ = clean_score(ev)
    add_row(conn, inc["id"], "what_to_do", json.dumps({"output": {"raw": "garbage"}, "evidence": ev}))
    page = client.get("/evaluation?tab=saved")
    assert "Unusable reply" in page.text
    assert f"{score / 2:.2f}" in page.text


def test_broken_saved_row_is_not_scored_and_mean_unchanged(case):
    client, conn, inc = case
    _, ev = save(case)
    score, _ = clean_score(ev)
    add_row(conn, inc["id"], "what_to_do", "{broken", "{}")
    page = client.get("/evaluation?tab=saved")
    assert page.status_code == 200
    assert "Not scored" in page.text
    assert page.text.count("<td>Passed</td>") == 1      # the broken row is not reported as passed
    models = page.text.split("Explanations scored", 1)[1].split("</table>", 1)[0]
    assert "<td>1</td>" in models and f"<span>{score:.2f}</span>" in models
    assert f"{score:.2f}" in page.text


def test_analysis_summary_row_is_not_listed(case):
    client, conn, _ = case
    conn.execute("INSERT INTO interpretations(analysis_id, case_id, intent, model, evidence_hash, created_at, "
                 "output_json, verification_json) VALUES (1, NULL, 'summarise_analysis', 'stub', 'h', 'x', '{}', '{}')")
    page = client.get("/evaluation?tab=saved")
    assert page.status_code == 200
    assert "No saved case explanations yet." in page.text


def test_saved_case_title_is_escaped(case):
    client, conn, inc = case
    save(case)
    conn.execute("UPDATE cases SET title = '<script>alert(1)</script>' WHERE id = ?", (inc["id"],))
    page = client.get("/evaluation?tab=saved")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert "<script>alert(1)</script>" not in page.text


def test_explanation_text_is_not_shown(case):
    client, _, _ = case
    save(case)
    assert "A device may be targeted" not in client.get("/evaluation?tab=saved").text


def second_analysis_row(conn, ev):
    """A second analysis with one case and one saved explanation that scores 0 (unusable reply)."""
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'second-run', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts) "
                 "VALUES (999, 2, 'other case', 'single', '[]', '[]', 1)")
    add_row(conn, 999, "what_to_do", json.dumps({"output": {"raw": "garbage"}, "evidence": ev}))


def test_other_analysis_is_not_listed_and_does_not_change_the_mean(case):
    client, conn, _ = case
    _, ev = save(case)
    score, _ = clean_score(ev)
    second_analysis_row(conn, ev)
    page = client.get("/evaluation?tab=saved").text
    assert "other case" not in page and "Unusable reply" not in page
    models = page.split("Explanations scored", 1)[1].split("</table>", 1)[0]
    assert "<td>1</td>" in models and f"<span>{score:.2f}</span>" in models


def test_selecting_the_other_analysis_lists_only_its_own(case):
    client, conn, _ = case
    _, ev = save(case)
    second_analysis_row(conn, ev)
    client.cookies.set("netseer_analysis", "2")
    page = client.get("/evaluation?tab=saved").text
    assert "other case" in page and "Unusable reply" in page
    assert "Meets target" not in page and "Below target" not in page      # the first analysis's row is absent


def test_no_analysis_selected_shows_choose_message(case):
    client, _, _ = case
    save(case)
    client.cookies.delete("netseer_analysis")
    page = client.get("/evaluation?tab=saved").text
    assert "Choose an analysis in the header first." in page
    assert "No saved case explanations yet." not in page and ">Time (UTC)<" not in page


def test_picker_keeps_tab_and_drops_other_query_parameters(case):
    client, _, inc = case
    assert 'name="next" value="/evaluation?tab=saved"' in client.get("/evaluation?tab=saved").text
    assert 'name="next" value="/ai"' in client.get(f"/ai?case={inc['id']}").text


def test_no_saved_explanations_shows_empty_state(case):
    client, _, _ = case
    page = client.get("/evaluation?tab=saved")
    assert "No saved case explanations yet." in page.text


NOTE = "Keyword coverage (completeness proxy) is an automatic text check: the share of required case facts an explanation mentions. It does not measure factual accuracy."


def test_compare_tab_has_no_saved_explanations(case):
    client, _, _ = case
    save(case)
    write(client, json.dumps(result(model("llama3.2:3b"))))
    page = client.get("/evaluation?tab=compare").text
    assert "Results by model" in page and ">Time (UTC)<" not in page and "Explanations scored" not in page


def test_saved_tab_does_not_show_comparison(case):
    client, _, _ = case
    save(case)
    write(client, json.dumps(result(model("llama3.2:3b"))))
    page = client.get("/evaluation?tab=saved").text
    assert ">Time (UTC)<" in page and "Results by model" not in page and "Mean keyword coverage by severity band" not in page


def test_unknown_tab_falls_back_to_saved(client):
    do_setup(client)
    login(client)
    write(client, json.dumps(result(model("llama3.2:3b"))))
    page = client.get("/evaluation?tab=nonsense").text
    assert 'aria-current="page">Saved explanations' in page and "Results by model" not in page


def test_headline_shows_both_means_and_counts(client):
    do_setup(client)
    login(client)
    m = model("llama3.2:3b")
    m["variants"] = {"R0": variant(mean=0.41), "R3": variant(mean=0.73)}
    write(client, json.dumps(result(m)))
    text = client.get("/evaluation?tab=compare").text
    assert "0.41 without retrieval → 0.73 with retrieval" in text
    assert "19 better, 6 same, 5 worse of 30 cases" in text


def test_note_appears_once_on_both_tabs(client):
    do_setup(client)
    login(client)
    for url in ("/evaluation?tab=compare", "/evaluation?tab=saved"):
        assert client.get(url).text.count(NOTE) == 1


def test_saved_explanations_is_the_default_tab(client):
    do_setup(client)
    login(client)
    page = client.get("/evaluation").text
    assert 'href="/evaluation" aria-current="page">Saved explanations' in page
    assert "Results by model" not in page
