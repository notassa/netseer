"""AI page (CONCEPTS A7–A8, brief §9): sectioned explanation, Prompt Maker buttons, verifier badge, ref chips."""

from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from markupsafe import Markup, escape

from netseer.ai import explain, prompt_maker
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


def _intent(intent: str) -> str:
    if intent not in INTENTS:
        raise HTTPException(status_code=400, detail="Unknown question.")
    return intent


def _summary_anchor(conn: sqlite3.Connection, analysis_id: int | None) -> sqlite3.Row | None:
    """The case that anchors a whole-analysis summary: the best-scoring non-Note case, else the best case (Note fallback)."""
    if analysis_id is None:
        return None
    row = conn.execute("SELECT * FROM cases WHERE analysis_id = ? AND band != 'Note' "
                       "ORDER BY score DESC, first_seen, id LIMIT 1", (analysis_id,)).fetchone()
    if row is None:
        row = conn.execute("SELECT * FROM cases WHERE analysis_id = ? "
                           "ORDER BY score DESC, first_seen, id LIMIT 1", (analysis_id,)).fetchone()
    return row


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
    """Explanation of one case (default: the selected analysis's top case) for one Prompt Maker intent."""
    ctx = layout_context(request, conn, "ai")
    summary_case = _summary_anchor(conn, ctx["selected"]["id"]) if ctx["selected"] else None
    params = request.query_params
    intent = _intent(params.get("intent", "explain_simple"))
    case_id = params.get("case", "")
    saved = None
    if params.get("interpretation", "").isdigit():
        saved = conn.execute("SELECT * FROM interpretations WHERE id = ?", (int(params["interpretation"]),)).fetchone()
        if saved is None:
            raise HTTPException(status_code=404, detail="No such saved explanation.")
        case_id, intent = str(saved["case_id"]), _intent(saved["intent"])
    if case_id.isdigit():
        inc = _case(conn, int(case_id))
    else:
        inc = conn.execute("SELECT * FROM cases WHERE analysis_id = ? ORDER BY score DESC, first_seen, id LIMIT 1",
                           (ctx["selected"]["id"] if ctx["selected"] else -1,)).fetchone()
    choices = conn.execute("SELECT id, title, band, score FROM cases WHERE analysis_id = ? ORDER BY score DESC, first_seen, id "
                           "LIMIT ?", (inc["analysis_id"] if inc else -1, CASE_CHOICES)).fetchall()
    result = None
    state = {"state": "none"}
    prompt_text = ""
    if inc is not None:
        state = explain.status(conn, inc["id"], intent)
        system, user = prompt_maker.messages(explain.evidence_for(conn, inc["id"], intent), intent)
        prompt_text = f"SYSTEM:\n{system}\n\nUSER:\n{user}"
        row = saved or (conn.execute("SELECT * FROM interpretations WHERE id = ?", (state["interpretation"],)).fetchone()
                        if state["state"] == "done" else None)
        if row is not None:
            stored = json.loads(row["output_json"])
            verification = json.loads(row["verification_json"])
            if inc["title"] == SSDP_DISCOVERY_TITLE and intent != "summarise_analysis":
                _recheck_ssdp(stored, verification)
            facts = {f["id"]: f["text"] for f in stored["evidence"]["facts"]}
            facts |= {k["id"]: f"{k['title']}: {k['text']}" for k in stored["evidence"]["knowledge"]}
            result = {"row": row, "out": stored["output"], "evidence": stored["evidence"], "facts": facts,
                      "verification": verification, "flags": verification["flags"],
                      "outdated": state.get("interpretation") != row["id"]}
    history = conn.execute(
        "SELECT p.id, p.intent, p.model, p.created_at, p.latency_s, p.verification_json, i.id AS case_id, i.title, "
        "i.band FROM interpretations p JOIN cases i ON i.id = p.case_id WHERE i.analysis_id = ? "
        "ORDER BY p.id DESC LIMIT ?", (inc["analysis_id"] if inc else -1, HISTORY)).fetchall()
    history = [dict(h) | {"flags": len(json.loads(h["verification_json"])["flags"])} for h in history]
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
        "result": result, "history": history, "sections": SECTIONS, "marked": marked, "check_names": CHECK_NAMES,
        "prompt_text": prompt_text, "summary_case": summary_case,
        "summary_subject": conn.execute("SELECT name FROM analyses WHERE id = ?", (inc["analysis_id"],)).fetchone()["name"]
        if inc is not None and intent == "summarise_analysis" else None,
    })


@router.post("/api/cases/{case_id}/explain", dependencies=[Depends(verify_csrf)])
def start_explain(request: Request, case_id: int, intent: str = Form(...), conn: sqlite3.Connection = Depends(get_db)):
    """Start (or reuse) an explanation in the background; poll the GET for its state."""
    _case(conn, case_id)
    _intent(intent)
    if explain.status(conn, case_id, intent)["state"] != "done":
        explain.start(request.app.state.db_path, case_id, intent)
    return explain.status(conn, case_id, intent)


@router.post("/api/cases/{case_id}/explain/stop", dependencies=[Depends(verify_csrf)])
def stop_explain(case_id: int, intent: str = Form(...), conn: sqlite3.Connection = Depends(get_db)):
    """Stop a running explanation (the model stops generating; nothing is saved)."""
    _case(conn, case_id)
    return {"stopped": explain.stop_job(case_id, _intent(intent))}


@router.post("/ai/summary", dependencies=[Depends(verify_csrf)])
def start_summary(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Start (or reuse) the selected analysis's whole-analysis summary; redirect to it for the existing polling."""
    selected = layout_context(request, conn, "ai")["selected"]
    anchor = _summary_anchor(conn, selected["id"]) if selected else None
    if anchor is None:
        return (redirect("/ai", "error", "Choose an analysis first.") if selected is None
                else redirect("/ai", "error", "This analysis has no cases to summarise."))
    intent = "summarise_analysis"
    if explain.status(conn, anchor["id"], intent)["state"] != "done":
        explain.start(request.app.state.db_path, anchor["id"], intent)
    return redirect(f"/ai?case={anchor['id']}&intent={intent}")


@router.post("/ai/history/clear", dependencies=[Depends(verify_csrf)])
def clear_history(request: Request, admin=Depends(require_admin), conn: sqlite3.Connection = Depends(get_db)):
    """Delete every saved explanation of the selected analysis (administrator only)."""
    selected = layout_context(request, conn, "ai")["selected"]
    if selected is None:
        return redirect("/ai", "error", "Choose an analysis first.")
    n = conn.execute("DELETE FROM interpretations WHERE case_id IN "
                     "(SELECT id FROM cases WHERE analysis_id = ?)", (selected["id"],)).rowcount
    audit(conn, admin["id"], "explanations_cleared", f"analysis {selected['id']}: {n} explanations", *who(request))
    return redirect("/ai", "ok", f"{n} saved explanation{'s' if n != 1 else ''} cleared.")


@router.get("/api/cases/{case_id}/explain")
def explain_state(case_id: int, intent: str, conn: sqlite3.Connection = Depends(get_db)):
    """State of an explanation: done (with its id), running, failed (with the error) or none."""
    _case(conn, case_id)
    return explain.status(conn, case_id, _intent(intent))
