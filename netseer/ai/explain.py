"""Generate, verify and cache explanations (brief §7).

An explanation is cached per (case, intent, evidence, prompt, model, verifier version) in `interpretations`;
a changed evidence package (re-scored, new device type, rebuilt KB), model, prompt or verifier gets a new one.
Jobs run in the background, one model call at a time.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from netseer.ai import prompt_maker
from netseer.ai.llm_caller import PROVIDERS, CloudBackend, LLMBackend, LLMError, OllamaBackend, Stopped, backend_for
from netseer.ai.schemas import ExplainOutput
from netseer.ai.verifier import parse, verify
from netseer.src.database import db
from netseer.src.engine import operational
from netseer.src.engine.ingest import eve_dir

_llm_lock = threading.Lock()                 # CPU-only Ollama: one generation at a time
_jobs_lock = threading.Lock()
JOBS: dict[tuple[int, str], dict] = {}        # (case, intent) → {"state": "running"|"failed", "error", "started"}
EXPECTED_S = 90.0                            # assumed length of a run before any explanation has been timed


def _subject(subject_id: int) -> str:
    """The audit label for a job's subject."""
    return f"case {subject_id}"


def evidence_for(conn: sqlite3.Connection, subject_id: int, intent: str,
                 data_dir: Path | None = None, read: bool = False) -> dict:
    """The evidence package of one case."""
    if intent not in prompt_maker.INTENTS:
        raise ValueError(f"Unknown intent {intent!r}.")
    return prompt_maker.build_evidence(conn, subject_id, intent=intent,
                                       operational=_records(conn, subject_id, data_dir, read))


def _records(conn: sqlite3.Connection, case_id: int, data_dir: Path | None, read: bool) -> dict | None:
    """Related network records for a case intent: None for live, otherwise a state dict (see prompt_maker)."""
    row = conn.execute(
        "SELECT c.analysis_id, a.mode FROM cases c JOIN analyses a ON a.id = c.analysis_id "
        "WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    if row["mode"] != "offline":
        return None
    analysis_id = row["analysis_id"]
    if data_dir is None:
        return {"state": "missing"}
    eve_path = eve_dir(data_dir, analysis_id) / "eve.json"
    try:
        stamp = operational.records_stamp(conn, case_id, eve_path)
    except OSError:
        return {"state": "missing"}
    hit = conn.execute(
        "SELECT output_json FROM interpretations WHERE case_id = ? "
        "AND json_extract(output_json, '$.evidence.operational.stamp') = ? ORDER BY id DESC LIMIT 1",
        (case_id, stamp)).fetchone()
    if hit is not None:
        stored = json.loads(hit["output_json"])
        return {k: v for k, v in stored["evidence"]["operational"].items() if k != "lines"}
    if not read:
        return {"state": "unread"}
    try:
        result = operational.operational_observations(conn, case_id, eve_path)
    except OSError:
        return {"state": "missing"}
    if operational.records_stamp(conn, case_id, eve_path) != stamp:
        raise LLMError("The analysis changed while its network records were read. Ask again.")
    return {"state": "read", "stamp": stamp, "snapshot": result["snapshot"], "items": result["items"],
            "anchors": result["anchors"], "gaps": result["gaps"], "capped": result["capped"]}


def cached(conn: sqlite3.Connection, evidence: dict, intent: str, model: str) -> sqlite3.Row | None:
    """The stored interpretation for this exact evidence, prompt, model and verifier version, if any."""
    key = prompt_maker.cache_key(evidence, intent, model)
    return conn.execute(
        "SELECT * FROM interpretations WHERE case_id = ? AND intent = ? AND evidence_hash = ? ORDER BY id DESC",
        (evidence["case_id"], intent, key)).fetchone()


def generate(conn: sqlite3.Connection, subject_id: int, intent: str, backend: LLMBackend | None = None,
             stop: threading.Event | None = None, data_dir: Path | None = None,
             evidence: dict | None = None, force: bool = False) -> int:
    """Explain, verify and store (or reuse) one interpretation; returns its id. `force` skips the cache lookup and
    stores a new row (the old one stays). Raises LLMError when the model fails
    and Stopped once `stop` is set (also while waiting for the model). Pass `evidence` to use a pre-built package
    instead of building one with evidence_for()."""
    if evidence is None:
        evidence = evidence_for(conn, subject_id, intent, data_dir=data_dir, read=True)
    backend = backend or backend_for(conn)
    hit = None if force else cached(conn, evidence, intent, backend.model)
    if hit is not None:
        return hit["id"]
    system, user = prompt_maker.messages(evidence, intent)
    # strict cloud schemas may reject the limits; Ollama and json_object clouds (schema is prompt text only) get them
    limited = isinstance(backend, OllamaBackend) or (
        isinstance(backend, CloudBackend) and PROVIDERS[backend.provider]["format"] == "json_object")
    schema = prompt_maker.output_schema(evidence, limited=limited)
    with _llm_lock:
        started = time.monotonic()
        raw = _chat(backend, system, user, schema, stop)
        out, error = parse(raw, ExplainOutput)
        retried = out is None
        if retried:                          # check 1: one retry, told what was wrong
            raw = _chat(backend, system, f"{user}\n\nYour previous reply was rejected: {error}. "
                                         "Reply again with JSON that matches the schema exactly.", schema, stop)
            out, error = parse(raw, ExplainOutput)
        latency = time.monotonic() - started
    if out is None:
        verification = {"passed": False, "flags": [{"check": "schema", "text": "", "detail": error}]}
        output = {"raw": raw[:4000]}
    else:
        verification = verify(out, evidence)
        output = out.model_dump()
    verification["schema_retry"] = retried
    cur = conn.execute(
        "INSERT INTO interpretations(case_id, analysis_id, intent, model, evidence_hash, output_json, "
        "verification_json, created_at, latency_s) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)",
        (evidence["case_id"], intent, backend.model, prompt_maker.cache_key(evidence, intent, backend.model),
         json.dumps({"output": output, "evidence": evidence}), json.dumps(verification), db.utcnow(), latency))
    return cur.lastrowid


def _chat(backend: LLMBackend, system: str, user: str, schema: dict, stop: threading.Event | None) -> str:
    if stop is not None and stop.is_set():
        raise Stopped("Stopped.")
    raw = backend.chat(system, user, schema, stop=stop)
    if stop is not None and stop.is_set():           # a backend that cannot stop mid-reply: drop the answer
        raise Stopped("Stopped.")
    return raw


def stop_job(subject_id: int, intent: str) -> bool:
    """Stop a running explanation; True if one was running."""
    with _jobs_lock:
        job = JOBS.get((subject_id, intent))
    if job is None or job["state"] != "running":
        return False
    job["stop"].set()
    return True


def start(db_path: Path, subject_id: int, intent: str, data_dir: Path | None = None, force: bool = False) -> None:
    """Generate in a background thread unless the same job is already running. `force` regenerates even when a
    saved answer matches."""
    key = (subject_id, intent)
    with _jobs_lock:
        if JOBS.get(key, {}).get("state") == "running":
            return
        JOBS[key] = job_state = {"state": "running", "started": time.monotonic(), "stop": threading.Event()}

    def job() -> None:
        conn = db.connect(db_path)
        try:
            generate(conn, subject_id, intent, stop=job_state["stop"], data_dir=data_dir, force=force)
            with _jobs_lock:
                JOBS.pop(key, None)
        except Stopped:
            try:
                db.audit(conn, None, "explanation_stopped", f"{_subject(subject_id)} ({intent})")
            finally:
                with _jobs_lock:
                    JOBS.pop(key, None)
        except Exception as exc:  # noqa: BLE001 - shown on the AI page and in the process log
            with _jobs_lock:
                JOBS[key] = {"state": "failed", "error": str(exc)[:300]}
            db.audit(conn, None, "explanation_failed", f"{_subject(subject_id)} ({intent}): {exc}"[:1000])
        finally:
            conn.close()
    threading.Thread(target=job, daemon=True).start()


def status(conn: sqlite3.Connection, subject_id: int, intent: str, data_dir: Path | None = None) -> dict:
    """{"state": "done", "interpretation": id[, "error"]} | {"state": "running", "percent"[, "interpretation"]} |
    {"state": "failed", "error"} | {"state": "none"}. "interpretation" is the saved answer matching the current
    evidence; a running job wins over it, and "error" reports a failed run beside it. A running job's percent is an
    estimate from the last 10 timed runs, held at 95 until done."""
    with _jobs_lock:                         # copied before the lookup: a job finishing in between is not missed
        job = dict(JOBS.get((subject_id, intent), {"state": "none"}))
    started = job.pop("started", None)
    job.pop("stop", None)
    try:
        model = backend_for(conn).model
    except LLMError:                         # cloud selected without a key: nothing can match, show the job state
        model = None
    hit = cached(conn, evidence_for(conn, subject_id, intent, data_dir=data_dir), intent, model) if model else None
    if job["state"] == "running":
        if started is not None:
            expected = conn.execute("SELECT AVG(latency_s) FROM (SELECT latency_s FROM interpretations WHERE latency_s "
                                    "IS NOT NULL ORDER BY id DESC LIMIT 10)").fetchone()[0] or EXPECTED_S
            job["percent"] = round(min(95.0, 100 * (time.monotonic() - started) / expected))
        return job | ({"interpretation": hit["id"]} if hit is not None else {})
    if hit is not None:
        return {"state": "done", "interpretation": hit["id"]} | ({"error": job["error"]} if job["state"] == "failed" else {})
    return job
