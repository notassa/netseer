"""Assessor sheets: blinded numbering shared with `form`, candidate pool, citations, and refusal to overwrite."""

from __future__ import annotations

import csv
import functools
import json

import pytest

from netseer.ai import rag
from netseer.eval import assessment, scoring_cases
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture
from netseer.tests.test_ai import StubBackend, case, clean_output  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture
from netseer.tests.test_rag import kb  # noqa: F401 - fixture
from netseer.tests.test_scoring_cases import _run_generate

SEED = "20261226"
K1 = {"id": "K1", "kind": "technique", "key": "T1595", "title": "Active Scanning", "text": "Adversaries scan victims.",
      "url": None, "method": "exact", "rank": 1, "bm25": None, "source": "kb"}


def _rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


@pytest.fixture
def setup(case, kb, tmp_path, monkeypatch):  # noqa: F811
    client, conn, inc = case
    kb_path, _ = kb
    monkeypatch.setattr(rag, "KB_PATH", kb_path)
    monkeypatch.setattr(rag, "retrieve_bundle", functools.partial(rag.retrieve_bundle, kb_path=kb_path))
    monkeypatch.setattr(rag, "kb_ready", lambda path=kb_path: True)
    runs_path, _, _ = _run_generate(client, conn, inc, tmp_path, monkeypatch)
    return client, conn, runs_path, tmp_path


def _args(client, runs_path, tmp_path, out="sheets", key="key.json"):
    return ["--db", str(client.app.state.db_path), "--runs", str(runs_path), "--seed", SEED,
            "--out", str(tmp_path / out), "--key", str(tmp_path / key)]


def _r3_row(conn, runs_path):
    run = next(r for r in json.loads(runs_path.read_text()) if r["variant"] == "R3")
    return run["interpretation_id"]


def _edit_r3(client, conn, runs_path, edit):
    iid = _r3_row(conn, runs_path)
    data = json.loads(conn.execute("SELECT output_json FROM interpretations WHERE id = ?", (iid,)).fetchone()[0])
    edit(data)
    conn.execute("UPDATE interpretations SET output_json = ? WHERE id = ?", (json.dumps(data), iid))
    conn.commit()


def test_writes_all_files_and_matches_form_numbering(setup):
    client, _, runs_path, tmp_path = setup
    assert assessment.main(_args(client, runs_path, tmp_path)) == 0
    out = tmp_path / "sheets"
    assert {p.name for p in out.iterdir()} == {"retrieval.csv", "explanations.csv", "statements.csv",
                                               "citations.csv", "evidence.csv", "guide.md"}
    assert (out / "guide.md").read_text() == assessment.GUIDE
    assert scoring_cases.main(["form", "--db", str(client.app.state.db_path), "--runs", str(runs_path),
                               "--seed", SEED, "--out", str(tmp_path / "form.md"),
                               "--key", str(tmp_path / "formkey.json")]) == 0
    mine = json.loads((tmp_path / "key.json").read_text())
    theirs = json.loads((tmp_path / "formkey.json").read_text())
    for a, b in zip(mine["cases"], theirs["cases"]):
        assert (a["number"], a["case_id"], a["A"]["variant"], a["B"]["variant"]) == \
               (b["number"], b["case_id"], b["A"]["variant"], b["B"]["variant"])
    assert mine["model"] == "llama3.2:3b" and mine["kb_version"]


def test_citation_text_and_missing_id(setup):
    client, conn, runs_path, tmp_path = setup

    def edit(data):
        data["evidence"]["knowledge"] = [K1]
        data["output"]["claims"] = [{"text": "Scanning E1.", "refs": ["K1", "E1", "E999"]}]

    _edit_r3(client, conn, runs_path, edit)
    assert assessment.main(_args(client, runs_path, tmp_path)) == 0
    cites = {r["ref"]: r["cited_text"] for r in _rows(tmp_path / "sheets" / "citations.csv") if r["part"] == "claim 1"}
    assert cites["K1"] == "Active Scanning: Adversaries scan victims."
    assert cites["E999"] == assessment.NO_ITEM
    assert cites["E1"] not in ("", assessment.NO_ITEM)


def test_retrieval_lists_unretrieved_candidates_without_hint(setup):
    client, conn, runs_path, tmp_path = setup
    _edit_r3(client, conn, runs_path, lambda d: d["evidence"].update(knowledge=[K1]))
    assert assessment.main(_args(client, runs_path, tmp_path)) == 0
    rows = _rows(tmp_path / "sheets" / "retrieval.csv")
    assert rows and list(rows[0]) == ["case", "question", "facts", "item", "kind", "key", "title", "text", "relevant"]
    assert all(r["relevant"] == "" for r in rows)
    keys = {(r["kind"], r["key"]) for r in rows}
    assert ("technique", "T1595") in keys
    assert any(r["kind"] == "playbook" for r in rows)            # candidates beyond the retrieved one
    assert rows[0]["facts"] and all(r["facts"] == "" for r in rows[1:])
    key = json.loads((tmp_path / "key.json").read_text())
    item = next(i for i in key["cases"][0]["retrieved"] if i["id"] == "K1")
    row = next(r for r in rows if r["item"] == item["item"])
    assert (row["kind"], row["key"]) == ("technique", "T1595") and item["method"] == "exact"


def test_unusable_reply_has_no_statements(setup):
    client, conn, runs_path, tmp_path = setup
    _edit_r3(client, conn, runs_path, lambda d: d.update(output={"raw": "not json"}))
    assert assessment.main(_args(client, runs_path, tmp_path)) == 0
    out = tmp_path / "sheets"
    explanations = _rows(out / "explanations.csv")
    assert len(explanations) == 2
    key = json.loads((tmp_path / "key.json").read_text())["cases"][0]
    bad = next(x for x in (key["A"], key["B"]) if x["variant"] == "R3")
    assert bad["usable"] is False
    letter = "A" if key["A"]["variant"] == "R3" else "B"
    assert not [r for r in _rows(out / "statements.csv") if r["explanation"] == letter]


def test_refuses_existing_out_key_and_key_inside_out(setup):
    client, _, runs_path, tmp_path = setup
    (tmp_path / "sheets").mkdir()
    assert assessment.main(_args(client, runs_path, tmp_path)) == 1
    assert list((tmp_path / "sheets").iterdir()) == [] and not (tmp_path / "key.json").exists()
    (tmp_path / "key.json").write_text("{}")
    assert assessment.main(_args(client, runs_path, tmp_path, out="other")) == 1
    assert not (tmp_path / "other").exists() and (tmp_path / "key.json").read_text() == "{}"
    assert assessment.main(_args(client, runs_path, tmp_path, out="fresh", key="fresh/key.json")) == 1
    assert not (tmp_path / "fresh").exists()


def test_missing_interpretation_writes_nothing(setup):
    client, _, runs_path, tmp_path = setup
    runs = json.loads(runs_path.read_text())
    runs[0]["interpretation_id"] = 99999
    runs_path.write_text(json.dumps(runs))
    assert assessment.main(_args(client, runs_path, tmp_path)) == 1
    assert not (tmp_path / "sheets").exists() and not (tmp_path / "key.json").exists()


def test_model_comes_from_the_database_and_two_models_are_refused(setup):
    client, conn, runs_path, tmp_path = setup
    runs = [{k: v for k, v in r.items() if k != "model"} for r in json.loads(runs_path.read_text())]
    runs_path.write_text(json.dumps(runs))                       # as in runs files made before the field existed
    assert assessment.main(_args(client, runs_path, tmp_path)) == 0
    assert json.loads((tmp_path / "key.json").read_text())["model"] == "llama3.2:3b"
    conn.execute("UPDATE interpretations SET model = 'other' WHERE id = ?", (_r3_row(conn, runs_path),))
    conn.commit()
    assert assessment.main(_args(client, runs_path, tmp_path, out="two", key="two.json")) == 1
    assert not (tmp_path / "two").exists() and not (tmp_path / "two.json").exists()


def test_formula_text_is_quoted(tmp_path):
    path = tmp_path / "x.csv"
    assessment._write_csv(path, ["a"], [["=1+1"]])
    assert _rows(path)[0]["a"] == "'=1+1"
