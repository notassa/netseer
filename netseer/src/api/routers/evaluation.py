"""Evaluation page: saved case explanations scored live, plus the results file written by `python -m netseer.eval.scoring_cases compare`."""

from __future__ import annotations

import json
import sqlite3
import statistics

from fastapi import APIRouter, Depends, Request

from netseer.ai.prompt_maker import INTENTS
from netseer.eval import ai_eval
from netseer.eval.scoring_cases import TARGET
from netseer.src.api.deps import get_db, layout_context, render, require_admin
from netseer.src.api.routers.ai import recheck_ssdp
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE

router = APIRouter(dependencies=[Depends(require_admin)])


def saved_rows(conn: sqlite3.Connection, analysis_id: int) -> list[dict]:
    """One row per saved case explanation of one analysis, newest first; a row that cannot be scored gets score None."""
    rows = []
    for p in conn.execute(
            "SELECT p.id, p.case_id, p.intent, p.model, p.created_at, p.latency_s, p.output_json, "
            "p.verification_json, c.title, c.band "
            "FROM interpretations p JOIN cases c ON c.id = p.case_id "
            "WHERE c.analysis_id = ? ORDER BY p.id DESC", (analysis_id,)):
        row = {"id": p["id"], "case_id": p["case_id"], "title": p["title"], "band": p["band"],
               "question": INTENTS.get(p["intent"], (p["intent"],))[0],
               "model": p["model"], "created_at": p["created_at"], "latency_s": p["latency_s"],
               "score": None, "missing": [], "usable": False, "flags": 0}
        try:
            stored = json.loads(p["output_json"])
            verification = json.loads(p["verification_json"])
            if p["title"] == SSDP_DISCOVERY_TITLE:
                recheck_ssdp(stored, verification)
            flags = len(verification["flags"])
            score, missing, usable = ai_eval.score_saved(stored)
        except (ValueError, TypeError, KeyError, AttributeError):
            pass
        else:
            row.update(score=score, missing=missing, usable=usable, flags=flags)
        rows.append(row)
    return rows


def saved_models(rows: list[dict]) -> list[dict]:
    """Per model, in order of first appearance: scored count, mean score, count at target, median time."""
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["model"], []).append(r)
    out = []
    for model, rs in groups.items():
        scores = [r["score"] for r in rs if r["score"] is not None]
        times = [r["latency_s"] for r in rs if r["latency_s"] is not None]
        out.append({"model": model, "n": len(scores),
                    "mean": statistics.mean(scores) if scores else None,
                    "at_target": sum(1 for s in scores if s >= TARGET),
                    "median_latency_s": statistics.median(times) if times else None})
    return out


@router.get("/evaluation")
def evaluation_page(request: Request, tab: str = "", conn: sqlite3.Connection = Depends(get_db)):
    """?tab=compare shows the compare results from evaluation.json beside the database (none or bad is not an error); any other value scores the saved explanations of the analysis selected in the header (none selected: empty)."""
    ctx = {**layout_context(request, conn, "evaluation"), "tab": "compare" if tab == "compare" else "saved",
           "result": None, "error": False, "saved": [], "saved_models": [], "target": TARGET}
    if ctx["tab"] == "saved":
        ctx["saved"] = saved_rows(conn, ctx["selected"]["id"]) if ctx["selected"] else []
        ctx["saved_models"] = saved_models(ctx["saved"])
        return render(request, "evaluation.html", ctx)
    try:
        data = json.loads(request.app.state.db_path.with_name("evaluation.json").read_text())
    except FileNotFoundError:
        data = None
    except (OSError, ValueError):
        data = None
        ctx["error"] = True
    if data is not None and not (isinstance(data, dict) and isinstance(data.get("models"), list)):
        data = None
        ctx["error"] = True
    ctx["result"] = data
    return render(request, "evaluation.html", ctx)
