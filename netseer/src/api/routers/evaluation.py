"""Evaluation page: read-only view of the results file written by `python -m netseer.eval.scoring_cases compare`."""

from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Depends, Request

from netseer.src.api.deps import get_db, layout_context, render, require_admin

router = APIRouter(dependencies=[Depends(require_admin)])


@router.get("/evaluation")
def evaluation_page(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Read the compare results from evaluation.json beside the database; no file or bad file is not an error."""
    result = None
    error = False
    try:
        data = json.loads(request.app.state.db_path.with_name("evaluation.json").read_text())
    except FileNotFoundError:
        data = None
    except (OSError, ValueError):
        data = None
        error = True
    if data is not None and not (isinstance(data, dict) and isinstance(data.get("models"), list)):
        data = None
        error = True
    return render(request, "evaluation.html", {
        **layout_context(request, conn, "evaluation"), "result": data, "error": error})
