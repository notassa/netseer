"""AI page (CONCEPTS A7–A8, brief §9): sectioned explanation, Prompt Maker buttons, verifier badge, ref chips."""

from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from markupsafe import Markup, escape

from netseer.ai import explain, guidance, prompt_maker
from netseer.ai.prompt_maker import INTENTS
from netseer.ai.schemas import ExplainOutput
from netseer.ai.verifier import SENTENCE, verify
from netseer.src.api.client import who
from netseer.src.api.deps import get_db, layout_context, redirect, render, require_admin, require_user, verify_csrf
from netseer.src.database.db import audit
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE

router = APIRouter(dependencies=[Depends(require_user)])

CASE_CHOICES = 50
HISTORY = 100                # saved explanations listed per analysis
SECTIONS = (("summary", "Summary"), ("what_happened", "What happened"), ("why_it_matters", "Why it matters"),
            ("risk_explanation", "Risk"), ("uncertainty", "What we don't know"))
CHECK_NAMES = {"schema": "Schema", "citation": "Missing or wrong reference", "entity": "Not in the evidence",
               "overclaim": "Overclaim", "band": "Band mismatch"}


def marked(text: str, flags: list[dict]) -> Markup:
    """The text with flagged sentences wrapped in <mark class="flagged"> (escaped)."""
    by_text = {f["text"]: f for f in flags if f["text"]}
    parts = []
    for sentence in SENTENCE.split(text or ""):
        f = by_text.get(sentence) or by_text.get(text)
        parts.append(Markup('<mark class="flagged" title="{}">{}</mark>').format(
            f"{CHECK_NAMES[f['check']]}: {f['detail']}", sentence) if f else escape(sentence))
    return Markup(" ").join(parts)


def _case(conn: sqlite3.Connection, case_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such case.")
    return row


def _analysis(conn: sqlite3.Connection, analysis_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such analysis.")
    return row


def _intent(intent: str) -> str:
    if intent not in INTENTS:
        raise HTTPException(status_code=400, detail="Unknown question.")
    return intent


def _case_intent(intent: str) -> str:
    """A case-question intent: rejects the whole-analysis summary so a case ID is never read as an analysis ID."""
    intent = _intent(intent)
    if intent == "summarise_analysis":
        raise HTTPException(status_code=400, detail="Use the Overall Summary for this question.")
    return intent


def _recheck_ssdp(stored: dict, verification: dict) -> None:
    """Merge the SSDP-only verifier guard's flags into a stored case verification, in place."""
    if "ssdp_discovery_only" in stored["evidence"] or "raw" in stored["output"]:
        return
    out = ExplainOutput.model_validate(stored["output"])
    extra = verify(out, dict(stored["evidence"], ssdp_discovery_only=True))["flags"]
    seen = {(f["check"], f["text"]) for f in verification["flags"]}
    for f in extra:
        if (f["check"], f["text"]) not in seen:
            seen.add((f["check"], f["text"]))
            verification["flags"].append(f)
    verification["passed"] = not verification["flags"]


@router.get("/ai")
def ai_page(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Explanation of one case, or the selected analysis's Overall Summary, for one Prompt Maker intent."""
    conn.execute("BEGIN")        # one snapshot for the page's reads during a live rebuild
    ctx = layout_context(request, conn, "ai")
    selected = ctx["selected"]
    params = request.query_params
    intent = _intent(params.get("intent", "explain_simple"))
    saved = None
    if params.get("interpretation", "").isdigit():
        saved = conn.execute("SELECT * FROM interpretations WHERE id = ?", (int(params["interpretation"]),)).fetchone()
        if saved is None:
            raise HTTPException(status_code=404, detail="No such saved explanation.")
        intent = _intent(saved["intent"])

    inc = None
    summary_analysis = None
    analysis_id = selected["id"] if selected else None
    if intent == "summarise_analysis":
        subject_id = None
        if saved is not None:
            subject_id = saved["analysis_id"]
        elif params.get("case", "").isdigit():          # old summary links carried the anchor case id
            row = conn.execute("SELECT analysis_id FROM cases WHERE id = ?", (int(params["case"]),)).fetchone()
            subject_id = row["analysis_id"] if row is not None else None
        else:
            subject_id = selected["id"] if selected else None
        if subject_id is not None:
            a = conn.execute("SELECT id, name FROM analyses WHERE id = ?", (subject_id,)).fetchone()
            if a is not None and (saved is not None or conn.execute(
                    "SELECT 1 FROM cases WHERE analysis_id = ? LIMIT 1", (subject_id,)).fetchone()):
                summary_analysis = a
                analysis_id = subject_id
    else:
        case_id = str(saved["case_id"]) if saved is not None else params.get("case", "")
        if case_id.isdigit():
            inc = _case(conn, int(case_id))
        elif selected is not None:
            inc = conn.execute("SELECT * FROM cases WHERE analysis_id = ? ORDER BY score DESC, first_seen, id LIMIT 1",
                               (selected["id"],)).fetchone()
        if inc is not None:
            analysis_id = inc["analysis_id"]

    choices = conn.execute("SELECT id, title, band, score FROM cases WHERE analysis_id = ? ORDER BY score DESC, first_seen, id "
                           "LIMIT ?", (analysis_id if analysis_id is not None else -1, CASE_CHOICES)).fetchall()
    summary_available = selected is not None and conn.execute(
        "SELECT 1 FROM cases WHERE analysis_id = ? LIMIT 1", (selected["id"],)).fetchone() is not None

    result = None
    state = {"state": "none"}
    prompt_text = ""
    subject_id = summary_analysis["id"] if summary_analysis is not None else (inc["id"] if inc is not None else None)
    if subject_id is not None:
        state = explain.status(conn, subject_id, intent, data_dir=request.app.state.data_dir)
        system, user = prompt_maker.messages(
            explain.evidence_for(conn, subject_id, intent, data_dir=request.app.state.data_dir), intent)
        prompt_text = f"SYSTEM:\n{system}\n\nUSER:\n{user}"
        row = saved or (conn.execute("SELECT * FROM interpretations WHERE id = ?", (state["interpretation"],)).fetchone()
                        if state["state"] == "done" else None)
        if row is not None:
            stored = json.loads(row["output_json"])
            verification = json.loads(row["verification_json"])
            if inc is not None and inc["title"] == SSDP_DISCOVERY_TITLE and intent != "summarise_analysis":
                _recheck_ssdp(stored, verification)
            facts = {f["id"]: f["text"] for f in stored["evidence"]["facts"]}
            facts |= {k["id"]: f"{k['title']}: {k['text']}" for k in stored["evidence"]["knowledge"]}
            result = {"row": row, "out": stored["output"], "evidence": stored["evidence"], "facts": facts,
                      "verification": verification, "flags": verification["flags"],
                      "outdated": state.get("interpretation") != row["id"]}

    summary_cases_rows = prompt_maker.summary_cases(conn, summary_analysis["id"]) if summary_analysis is not None else []
    summary_case = summary_cases_rows[0] if summary_cases_rows else None

    sampled_cases = []
    if summary_analysis is not None and result and not result["outdated"]:
        sampled_cases = summary_cases_rows

    history = conn.execute(
        "SELECT p.id, p.intent, p.model, p.created_at, p.latency_s, p.verification_json, "
        "p.analysis_id AS summary_analysis_id, i.id AS case_id, i.title, i.band "
        "FROM interpretations p LEFT JOIN cases i ON i.id = p.case_id "
        "WHERE (p.case_id IN (SELECT id FROM cases WHERE analysis_id = ?) OR p.analysis_id = ?) "
        "ORDER BY p.id DESC LIMIT ?",
        (analysis_id if analysis_id is not None else -1, analysis_id if analysis_id is not None else -1,
         HISTORY)).fetchall()
    history = [dict(h) | {"flags": len(json.loads(h["verification_json"])["flags"])} for h in history]
    summary_history = [h for h in history if h["intent"] == "summarise_analysis"]
    case_history = [h for h in history if h["intent"] != "summarise_analysis"]
    ssdp_rows = [h for h in history if h["title"] == SSDP_DISCOVERY_TITLE and h["intent"] != "summarise_analysis"]
    if ssdp_rows:
        ids = [h["id"] for h in ssdp_rows]
        stored_by_id = {r["id"]: json.loads(r["output_json"]) for r in conn.execute(
            f"SELECT id, output_json FROM interpretations WHERE id IN ({','.join('?' * len(ids))})", ids)}
        for h in ssdp_rows:
            stored = stored_by_id.get(h["id"])
            if stored is not None:
                verification = json.loads(h["verification_json"])
                _recheck_ssdp(stored, verification)
                h["flags"] = len(verification["flags"])
    return render(request, "ai.html", {
        **ctx, "inc": inc, "intent": intent, "intents": INTENTS, "choices": choices, "state": state,
        "result": result, "history": history, "summary_history": summary_history, "case_history": case_history,
        "sections": SECTIONS, "marked": marked, "check_names": CHECK_NAMES,
        "prompt_text": prompt_text, "summary_analysis": summary_analysis, "summary_available": summary_available,
        "sampled_cases": sampled_cases, "history_is_selected": selected is not None and selected["id"] == analysis_id,
        "summary_case": summary_case, "first_check": guidance.case_alert_check(),
        "evidence_limit": guidance.EVIDENCE_LIMIT, "alerts_review": guidance.ALERTS_REVIEW,
    })


@router.post("/api/cases/{case_id}/explain", dependencies=[Depends(verify_csrf)])
def start_explain(request: Request, case_id: int, intent: str = Form(...), conn: sqlite3.Connection = Depends(get_db)):
    """Start (or reuse) an explanation in the background; poll the GET for its state."""
    _case(conn, case_id)
    intent = _case_intent(intent)
    if explain.status(conn, case_id, intent, data_dir=request.app.state.data_dir)["state"] != "done":
        explain.start(request.app.state.db_path, case_id, intent, data_dir=request.app.state.data_dir)
    return explain.status(conn, case_id, intent, data_dir=request.app.state.data_dir)


@router.post("/api/cases/{case_id}/explain/stop", dependencies=[Depends(verify_csrf)])
def stop_explain(case_id: int, intent: str = Form(...), conn: sqlite3.Connection = Depends(get_db)):
    """Stop a running explanation (the model stops generating; nothing is saved)."""
    _case(conn, case_id)
    return {"stopped": explain.stop_job(case_id, _case_intent(intent))}


@router.get("/api/cases/{case_id}/explain")
def explain_state(request: Request, case_id: int, intent: str, conn: sqlite3.Connection = Depends(get_db)):
    """State of an explanation: done (with its id), running, failed (with the error) or none."""
    _case(conn, case_id)
    return explain.status(conn, case_id, _case_intent(intent), data_dir=request.app.state.data_dir)


@router.get("/api/analyses/{analysis_id}/explain")
def analysis_explain_state(request: Request, analysis_id: int, intent: str = "summarise_analysis",
                           conn: sqlite3.Connection = Depends(get_db)):
    """State of the selected analysis's Overall Summary."""
    _analysis(conn, analysis_id)
    if intent != "summarise_analysis":
        raise HTTPException(status_code=400, detail="Unknown question.")
    return explain.status(conn, analysis_id, intent, data_dir=request.app.state.data_dir)


@router.post("/api/analyses/{analysis_id}/explain", dependencies=[Depends(verify_csrf)])
def start_analysis_explain(request: Request, analysis_id: int, intent: str = Form("summarise_analysis"),
                           conn: sqlite3.Connection = Depends(get_db)):
    """Start (or reuse) the analysis's Overall Summary in the background."""
    _analysis(conn, analysis_id)
    if intent != "summarise_analysis":
        raise HTTPException(status_code=400, detail="Unknown question.")
    if conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = ?", (analysis_id,)).fetchone()[0] == 0:
        raise HTTPException(status_code=400, detail="This analysis has no cases to summarise.")
    if explain.status(conn, analysis_id, intent, data_dir=request.app.state.data_dir)["state"] != "done":
        explain.start(request.app.state.db_path, analysis_id, intent, data_dir=request.app.state.data_dir)
    return explain.status(conn, analysis_id, intent, data_dir=request.app.state.data_dir)


@router.post("/api/analyses/{analysis_id}/explain/stop", dependencies=[Depends(verify_csrf)])
def stop_analysis_explain(analysis_id: int, intent: str = Form("summarise_analysis"),
                          conn: sqlite3.Connection = Depends(get_db)):
    """Stop a running Overall Summary (nothing is saved)."""
    _analysis(conn, analysis_id)
    if intent != "summarise_analysis":
        raise HTTPException(status_code=400, detail="Unknown question.")
    return {"stopped": explain.stop_job(analysis_id, intent)}


@router.post("/ai/summary", dependencies=[Depends(verify_csrf)])
def start_summary(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Start (or reuse) the selected analysis's whole-analysis summary; redirect to it for the existing polling."""
    selected = layout_context(request, conn, "ai")["selected"]
    if selected is None:
        return redirect("/ai", "error", "Choose an analysis first.")
    if conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = ?", (selected["id"],)).fetchone()[0] == 0:
        return redirect("/ai", "error", "This analysis has no cases to summarise.")
    intent = "summarise_analysis"
    if explain.status(conn, selected["id"], intent, data_dir=request.app.state.data_dir)["state"] != "done":
        explain.start(request.app.state.db_path, selected["id"], intent, data_dir=request.app.state.data_dir)
    return redirect(f"/ai?intent={intent}")


@router.post("/ai/history/clear", dependencies=[Depends(verify_csrf)])
def clear_history(request: Request, admin=Depends(require_admin), conn: sqlite3.Connection = Depends(get_db)):
    """Delete every saved explanation of the selected analysis (administrator only)."""
    selected = layout_context(request, conn, "ai")["selected"]
    if selected is None:
        return redirect("/ai", "error", "Choose an analysis first.")
    n = conn.execute("DELETE FROM interpretations WHERE case_id IN "
                     "(SELECT id FROM cases WHERE analysis_id = ?) OR analysis_id = ?",
                     (selected["id"], selected["id"])).rowcount
    audit(conn, admin["id"], "explanations_cleared", f"analysis {selected['id']}: {n} explanations", *who(request))
    return redirect("/ai", "ok", f"{n} saved explanation{'s' if n != 1 else ''} cleared.")
