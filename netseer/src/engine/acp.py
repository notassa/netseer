"""ACP 3–6 entry points: rebuild cases (contextor + scorer) or only re-score them."""

from __future__ import annotations

import sqlite3
import time

from netseer.src.engine.contextor import run_contextor
from netseer.src.engine.linker import run_linker
from netseer.src.engine.rules import CHECKSUM_SIDS
from netseer.src.engine.scorer import MODEL_VERSION, roll_up, score_cases


def rescore(conn: sqlite3.Connection, analysis_id: int) -> None:
    """Re-score cases and device risk from the stored cases."""
    score_cases(conn, analysis_id)
    roll_up(conn, analysis_id)


def run_acp(conn: sqlite3.Connection, analysis_id: int) -> dict:
    """Aggregate, correlate, enrich and score one analysis; returns counts and timing for the logs."""
    started = time.monotonic()
    n_groups, n_cases = run_contextor(conn, analysis_id)
    n_findings = run_linker(conn, analysis_id)  # scoring stamps the model version last, so a failed link step is retried
    rescore(conn, analysis_id)
    return {"groups": n_groups, "cases": n_cases, "findings": n_findings, "seconds": time.monotonic() - started}


def needs_acp(conn: sqlite3.Connection, analysis_id: int) -> bool:
    """True for an analysis analysed before C2, or one scored under an older model version.

    Checksum-only analyses produce no groups by design, so they never count as "not yet analysed".
    """
    stale = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM alerts WHERE analysis_id = ? "
        "AND (sid IS NULL OR sid < ? OR sid > ?)) AND NOT "
        "EXISTS(SELECT 1 FROM alert_groups WHERE analysis_id = ?)",
        (analysis_id, CHECKSUM_SIDS.start, CHECKSUM_SIDS.stop - 1, analysis_id)).fetchone()
    if stale[0]:
        return True
    old_model = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM cases WHERE analysis_id = ? AND "
        "json_extract(factors_json, '$.model_version') IS NOT ?)", (analysis_id, MODEL_VERSION)).fetchone()
    return bool(old_model[0])


def ensure_acp(conn: sqlite3.Connection, analysis: sqlite3.Row | None) -> None:
    """Run ACP 3–6 once for a finished analysis with missing or outdated cases (pages call this before reading cases)."""
    if analysis is not None and analysis["status"] in ("done", "awaiting_attribution", "stopped") and needs_acp(conn, analysis["id"]):
        run_acp(conn, analysis["id"])
