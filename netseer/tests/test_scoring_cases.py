"""Scoring cases: sampling, R0/R3 evidence, generation and the blinded rating form."""

from __future__ import annotations

import json

from netseer.ai import explain, prompt_maker
from netseer.ai.schemas import ExplainOutput
from netseer.eval import ai_eval, scoring_cases
from netseer.src.config import DEFAULT_DB_PATH
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture
from netseer.tests.test_ai import StubBackend, case, clean_output  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture


def _sample_args(db_path, out, per_band=10, seed=20261226):
    return ["sample", "--db", str(db_path), "--analysis", "1",
            "--per-band", str(per_band), "--seed", str(seed), "--out", str(out)]


def test_strip_ids():
    assert scoring_cases.strip_ids("See [E1, K2] for details.") == "See for details."
    assert scoring_cases.strip_ids("Refs (E1; K2) here.") == "Refs here."
    assert scoring_cases.strip_ids("Fact E3 and K12 matter.") == "Fact and matter."
    assert scoring_cases.strip_ids("No ids here.") == "No ids here."


def test_sample_deterministic_and_never_note(case, tmp_path):
    client, conn, _ = case
    out1 = tmp_path / "s1.json"
    out2 = tmp_path / "s2.json"
    assert scoring_cases.main(_sample_args(client.app.state.db_path, out1)) == 0
    assert scoring_cases.main(_sample_args(client.app.state.db_path, out2)) == 0
    s1, s2 = json.loads(out1.read_text()), json.loads(out2.read_text())
    assert s1["cases"] == s2["cases"]
    analysis_case_ids = {r["id"] for r in conn.execute("SELECT id FROM cases WHERE analysis_id = 1")}
    note_ids = {r["id"] for r in conn.execute("SELECT id FROM cases WHERE band = 'Note'")}
    for c in s1["cases"]:
        assert c["case_id"] in analysis_case_ids
        assert c["case_id"] not in note_ids
        assert c["band"] in scoring_cases.BANDS


def test_sample_refuses_existing_out(case, tmp_path):
    client, conn, _ = case
    out = tmp_path / "s.json"
    assert scoring_cases.main(_sample_args(client.app.state.db_path, out)) == 0
    before = out.read_text()
    assert scoring_cases.main(_sample_args(client.app.state.db_path, out)) == 1
    assert out.read_text() == before


def test_without_retrieval(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"], intent=scoring_cases.INTENT)
    r0 = scoring_cases.without_retrieval(conn, inc["id"])
    assert r0["facts"] == ev["facts"]
    assert r0["knowledge"] == []
    assert not any(u.startswith("Evidence gap:") for u in r0["unknowns"])
    assert r0["retrieval"] == {"method": "none", "kb_version": None, "score": 0,
                               "reasons": ["Retrieval was switched off."]}


def _run_generate(client, conn, inc, tmp_path, monkeypatch, model="llama3.2:3b", out_name="runs.json"):
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"analysis": 1, "seed": 20261226, "per_band": 10,
                                       "created_at": "x", "population": {},
                                       "cases": [{"case_id": inc["id"], "band": inc["band"]}]}))
    out = tmp_path / out_name
    r0_ev = scoring_cases.without_retrieval(conn, inc["id"])
    r3_ev = prompt_maker.build_evidence(conn, inc["id"], intent=scoring_cases.INTENT)
    r3_ev["operational"] = {"state": "read"}
    stub = StubBackend([json.dumps(clean_output(r0_ev)), json.dumps(clean_output(r3_ev))])
    seen = []

    def make_backend(name):
        seen.append(name)
        stub.model = name
        return stub

    monkeypatch.setattr(scoring_cases, "OllamaBackend", make_backend)
    monkeypatch.setattr(explain, "evidence_for",
                        lambda conn, cid, intent, data_dir=None, read=False: r3_ev)
    args = ["generate", "--db", str(client.app.state.db_path), "--data", str(tmp_path),
            "--sample", str(sample_path), "--out", str(out), "--model", model]
    assert scoring_cases.main(args) == 0
    return out, stub, seen


def test_generate_saves_both_variants_and_resumes(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, stub, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    runs = json.loads(runs_path.read_text())
    assert {r["variant"] for r in runs} == {"R0", "R3"}
    assert all(r["usable"] for r in runs)
    assert stub.calls == 2
    # a rerun skips the recorded pairs: no new model call
    assert scoring_cases.main(["generate", "--db", str(client.app.state.db_path), "--data", str(tmp_path),
                               "--sample", str(tmp_path / "sample.json"), "--out", str(runs_path)]) == 0
    assert stub.calls == 2


def test_generate_refuses_default_db(tmp_path):
    args = ["generate", "--db", str(DEFAULT_DB_PATH), "--data", str(tmp_path),
            "--sample", str(tmp_path / "sample.json"), "--out", str(tmp_path / "runs.json")]
    assert scoring_cases.main(args) == 1


def test_form_blinds_and_maps_variants(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    form_path = tmp_path / "form.md"
    key_path = tmp_path / "key.json"
    rc = scoring_cases.main(["form", "--db", str(client.app.state.db_path), "--runs", str(runs_path),
                             "--seed", "20261226", "--out", str(form_path), "--key", str(key_path)])
    assert rc == 0
    text = form_path.read_text()
    for word in ("R0", "R3", "RAG", "E1", "K1"):
        assert word not in text
    assert "# Rating sheets" in text and "## Case 1" in text
    assert "### Explanation A" in text and "### Explanation B" in text
    key = json.loads(key_path.read_text())
    assert key["seed"] == 20261226 and len(key["cases"]) == 1
    c = key["cases"][0]
    assert {c["A"]["variant"], c["B"]["variant"]} == {"R0", "R3"}


def test_form_missing_variant_returns_1(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    runs = json.loads(runs_path.read_text())
    runs_path.write_text(json.dumps(runs[:1]))          # drop the second variant
    rc = scoring_cases.main(["form", "--db", str(client.app.state.db_path), "--runs", str(runs_path),
                             "--seed", "20261226", "--out", str(tmp_path / "form.md"),
                             "--key", str(tmp_path / "key.json")])
    assert rc == 1


def test_explanation_raw_fallback():
    assert scoring_cases._explanation({"raw": "garbage"}) == "No usable explanation was produced."


def test_generate_passes_model_and_refuses_second_model(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, stub, seen = _run_generate(client, conn, inc, tmp_path, monkeypatch, model="model-a")
    assert seen == ["model-a"]
    runs = json.loads(runs_path.read_text())
    assert all(r["model"] == "model-a" for r in runs)
    before = runs_path.read_text()
    rc = scoring_cases.main(["generate", "--db", str(client.app.state.db_path), "--data", str(tmp_path),
                             "--sample", str(tmp_path / "sample.json"), "--out", str(runs_path),
                             "--model", "model-b"])
    assert rc == 1
    assert runs_path.read_text() == before


def test_generate_provider_without_key_returns_1(case, tmp_path, monkeypatch):
    client, conn, inc = case
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"analysis": 1, "seed": 20261226, "per_band": 10,
                                       "created_at": "x", "population": {},
                                       "cases": [{"case_id": inc["id"], "band": inc["band"]}]}))
    out = tmp_path / "runs.json"
    rc = scoring_cases.main(["generate", "--db", str(client.app.state.db_path), "--data", str(tmp_path),
                             "--sample", str(sample_path), "--out", str(out),
                             "--provider", "openai"])
    assert rc == 1
    assert not out.exists()


def test_compare_one_file(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_path), "--out", str(out)]) == 0
    result = json.loads(out.read_text())
    assert result["n_cases"] == 1
    assert result["target"] == scoring_cases.TARGET
    assert result["intent"] == scoring_cases.INTENT
    assert set(result["models"][0]["variants"]) == {"R0", "R3"}
    r0_ev = scoring_cases.without_retrieval(conn, inc["id"])
    expected, _ = ai_eval.keyword_score(ExplainOutput.model_validate(clean_output(r0_ev)), r0_ev)
    r0 = result["models"][0]["variants"]["R0"]
    assert r0["mean"] == expected
    assert r0["at_target"] == (r0["mean"] >= scoring_cases.TARGET)


def test_compare_raw_output_scores_zero(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    runs = json.loads(runs_path.read_text())
    r0 = next(r for r in runs if r["variant"] == "R0")
    data = json.loads(conn.execute("SELECT output_json FROM interpretations WHERE id = ?",
                                   (r0["interpretation_id"],)).fetchone()["output_json"])
    data["output"] = {"raw": "garbage"}
    conn.execute("UPDATE interpretations SET output_json = ? WHERE id = ?",
                 (json.dumps(data), r0["interpretation_id"]))
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_path), "--out", str(out)]) == 0
    r0v = json.loads(out.read_text())["models"][0]["variants"]["R0"]
    assert r0v["usable"] == 0
    assert r0v["mean"] == 0.0
    assert r0v["median"] == 0.0
    assert r0v["at_target"] == 0


def test_compare_missing_variant_returns_1(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    runs = json.loads(runs_path.read_text())
    runs_path.write_text(json.dumps(runs[:1]))          # drop the second variant
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_path), "--out", str(out)]) == 1
    assert not out.exists()


def test_compare_empty_runs_returns_1(case, tmp_path):
    client, _, _ = case
    runs_path = tmp_path / "runs.json"
    runs_path.write_text("[]")
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_path), "--out", str(out)]) == 1
    assert not out.exists()


def test_compare_same_model_twice_returns_1(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_path), "--runs", str(runs_path),
                               "--out", str(out)]) == 1
    assert not out.exists()


def test_compare_two_models_in_order(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_a, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch,
                                 model="model-a", out_name="runs-a.json")
    runs_b, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch,
                                 model="model-b", out_name="runs-b.json")
    out = tmp_path / "results.json"
    assert scoring_cases.main(["compare", "--db", str(client.app.state.db_path),
                               "--runs", str(runs_a), "--runs", str(runs_b),
                               "--out", str(out)]) == 0
    result = json.loads(out.read_text())
    assert [m["model"] for m in result["models"]] == ["model-a", "model-b"]
    assert result["n_cases"] == 1
