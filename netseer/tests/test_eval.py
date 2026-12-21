"""Eval helpers: ACP metrics, risk-model evaluation and UNSW-NB15 ground-truth matching on the A5.6 example."""

from __future__ import annotations

import functools
import json
from datetime import timedelta
from pathlib import Path

import pytest

from netseer.ai import rag
from netseer.eval import rag_bundles
from netseer.eval.acp_metrics import metrics
from netseer.eval.risk_eval import ablation, recompute, sensitivity, spearman
from netseer.eval.unsw_validate import validate
from netseer.src.engine.acp import run_acp
from netseer.src.engine.constants import BANDS
from netseer.tests.test_auth import admin_client  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture
from netseer.tests.test_contextor import T0, conn  # noqa: F401 - fixture
from netseer.tests.test_rag import kb  # noqa: F401 - fixture
from netseer.tests.test_scorer import WORKSTATION, worked_example


def test_metrics(conn):  # noqa: F811
    worked_example(conn)
    run_acp(conn, 1)
    m = metrics(conn, 1)
    assert (m["alerts"], m["groups"], m["cases"]) == (72, 6, 2) and "health" not in m
    assert m["bands"]["High"] == 1 and m["bands"]["Medium"] == 1


def test_unsw_matching(conn):  # noqa: F811
    worked_example(conn)
    run_acp(conn, 1)
    epoch = lambda minutes: int((T0 + timedelta(minutes=minutes)).timestamp())  # noqa: E731
    gt = [{"start": epoch(10), "end": epoch(12), "category": "Backdoor", "pair": frozenset((WORKSTATION, "198.51.100.66"))},
          {"start": epoch(10), "end": epoch(12), "category": "Fuzzers", "pair": frozenset(("1.2.3.4", "10.0.0.9"))},
          {"start": epoch(900), "end": epoch(901), "category": "DoS", "pair": frozenset((WORKSTATION, "198.51.100.66"))}]
    r = validate(conn, 1, gt, tolerance=60)
    assert (r["in_range"], r["covered"]) == (2, 1)
    assert r["categories"] == {"Backdoor": (1, 1), "Fuzzers": (0, 1)}
    assert r["bands"]["High"] == [1, 0] and r["bands"]["Medium"] == [0, 1]
    assert r["suppressed"] == 0     # the covered Backdoor attack is matched by the High case


def test_spearman():
    assert spearman([1, 2, 3, 4], [1, 2, 3, 4]) == pytest.approx(1.0)
    assert spearman([1, 2, 3, 4], [4, 3, 2, 1]) == pytest.approx(-1.0)
    assert spearman([1, 1, 2], [1, 2, 2]) == pytest.approx(0.5)     # average ranks for ties


def test_recompute_matches_stored_band(conn):  # noqa: F811
    worked_example(conn)
    run_acp(conn, 1)
    for row in conn.execute("SELECT * FROM cases WHERE analysis_id = 1"):
        assert recompute(json.loads(row["factors_json"])) == row["band"]


def test_sensitivity_and_ablation(conn):  # noqa: F811
    worked_example(conn)
    run_acp(conn, 1)
    rows = conn.execute("SELECT * FROM cases WHERE analysis_id = 1").fetchall()
    s = sensitivity(rows)
    assert set(s) == {"L1", "L2", "L3", "L4", "L5", "I2", "I3"}
    a = ablation(rows)
    assert set(a) == {"L1", "L2", "L3", "L4", "L5", "I2", "I3", "baseline"}
    stored = {b: 0 for b in BANDS}
    for row in rows:
        stored[row["band"]] += 1
    assert a["baseline"] == stored


def test_rag_bundles_export_prompts_and_evidence(scored, kb, tmp_path, monkeypatch):  # noqa: F811
    client, conn = scored
    run_acp(conn, 1)
    inc = conn.execute("SELECT * FROM cases WHERE analysis_id = 1 ORDER BY score DESC").fetchone()
    kb_path, _ = kb
    monkeypatch.setattr(rag, "retrieve_bundle", functools.partial(rag.retrieve_bundle, kb_path=kb_path))
    out = tmp_path / "bundles"
    rc = rag_bundles.main(["--intent", "what_to_do", "--case", str(inc["id"]),
                           "--out", str(out), "--db", str(client.app.state.db_path)])
    assert rc == 0
    for method in ("exact", "bm25", "both"):
        prompt = out / f"case{inc['id']}-{method}.prompt.txt"
        evidence = out / f"case{inc['id']}-{method}.evidence.json"
        assert prompt.exists() and evidence.exists()
        assert "Evidence package" in prompt.read_text()
    source = Path(rag_bundles.__file__).read_text()
    assert "netseer.ai.llm_caller" not in source
