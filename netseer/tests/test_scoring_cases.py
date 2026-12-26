"""Scoring cases: sampling, R0/R3 evidence, generation and the blinded rating form."""

from __future__ import annotations

import json

from netseer.ai import explain, prompt_maker
from netseer.eval import scoring_cases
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


def _run_generate(client, conn, inc, tmp_path, monkeypatch):
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"analysis": 1, "seed": 20261226, "per_band": 10,
                                       "created_at": "x", "population": {},
                                       "cases": [{"case_id": inc["id"], "band": inc["band"]}]}))
    out = tmp_path / "runs.json"
    r0_ev = scoring_cases.without_retrieval(conn, inc["id"])
    r3_ev = prompt_maker.build_evidence(conn, inc["id"], intent=scoring_cases.INTENT)
    r3_ev["operational"] = {"state": "read"}
    stub = StubBackend([json.dumps(clean_output(r0_ev)), json.dumps(clean_output(r3_ev))])
    monkeypatch.setattr(scoring_cases, "OllamaBackend", lambda model: stub)
    monkeypatch.setattr(explain, "evidence_for",
                        lambda conn, cid, intent, data_dir=None, read=False: r3_ev)
    args = ["generate", "--db", str(client.app.state.db_path), "--data", str(tmp_path),
            "--sample", str(sample_path), "--out", str(out)]
    assert scoring_cases.main(args) == 0
    return out, stub


def test_generate_saves_both_variants_and_resumes(case, tmp_path, monkeypatch):
    client, conn, inc = case
    runs_path, stub = _run_generate(client, conn, inc, tmp_path, monkeypatch)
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
    runs_path, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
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
    runs_path, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    runs = json.loads(runs_path.read_text())
    runs_path.write_text(json.dumps(runs[:1]))          # drop the second variant
    rc = scoring_cases.main(["form", "--db", str(client.app.state.db_path), "--runs", str(runs_path),
                             "--seed", "20261226", "--out", str(tmp_path / "form.md"),
                             "--key", str(tmp_path / "key.json")])
    assert rc == 1


def test_explanation_raw_fallback():
    assert scoring_cases._explanation({"raw": "garbage"}) == "No usable explanation was produced."
