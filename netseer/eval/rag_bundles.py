"""Export retrieval bundles and prompts for the supervisor milestone (CONCEPTS A6 evaluation).

Deterministic and offline: builds the evidence package and prompt text for the three retrieval
methods. Never calls an LLM.

Usage:
  python -m netseer.eval.rag_bundles --intent <intent> --case N [--case N ...] --out DIR [--db PATH]
  python -m netseer.eval.rag_bundles --intent <intent> --case N --out DIR --eve EVE.json [--db PATH]

With --eve, one non-summary offline case is exported as the report-first K1 candidate: branch A is the typed
operational observations (O#) and branch B is the existing knowledge (K#). The caller must supply a single-run
EVE snapshot — the same file cannot attest a Suricata restart boundary.
"""

from __future__ import annotations

import argparse
import copy
import json
import sqlite3
import sys
from pathlib import Path

from netseer.ai import prompt_maker
from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.engine import operational

METHODS = ("exact", "bm25", "both")

OPERATIONAL_NOTE = ("Operational context (O# items) is only observed traffic: it does not establish "
                    "attack intent or outcome.")

_KNOWLEDGE_PROMPT_KEYS = ("id", "kind", "key", "title", "text")
_OPERATIONAL_PROMPT_KEYS = ("id", "type", "timestamp", "endpoints", "data")
_CITE_RULE = "(E# or K#)"
_CITE_RULE_CANDIDATE = "(E#, K# or O#)"


def _evidence(conn: sqlite3.Connection, case_id: int, intent: str, method: str) -> dict:
    """Case evidence, or the analysis evidence for summarise_analysis."""
    if intent == "summarise_analysis":
        row = conn.execute("SELECT analysis_id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise KeyError(case_id)
        return prompt_maker.build_analysis_evidence(conn, row["analysis_id"], intent=intent, method=method)
    return prompt_maker.build_evidence(conn, case_id, intent=intent, method=method)


def _print_block(case_id: int, method: str, evidence: dict) -> None:
    """Print one retrieval bundle summary to stdout."""
    ret = evidence["retrieval"]
    print(f"case {case_id} · method {method} · score {ret['score']}/3")
    for reason in ret["reasons"]:
        print(reason)
    for item in evidence["knowledge"]:
        bm25 = f"{item['bm25']:.2f}" if item["bm25"] is not None else "-"
        print(f"{item['id']}  {item['kind']}  {item['key']}  {item['method']}  {item['rank']}  {bm25}")
    for unknown in evidence["unknowns"]:
        if "Evidence gap:" in unknown:
            print(unknown)
    print(ret["kb_version"])
    print()


def _candidate_evidence(evidence: dict, op_result: dict) -> dict:
    """Annotate branch B (knowledge) and attach branch A (operational), keeping the legacy score knowledge-only."""
    ev = copy.deepcopy(evidence)
    kb_version = ev["retrieval"].get("kb_version")
    for item in ev["knowledge"]:
        item["branch"] = "knowledge"
        item["role"] = "reference"
        item["version"] = "unconfirmed" if item["kind"] == "rule" else kb_version
        item["match"] = {"method": item.get("method"), "rank": item.get("rank"), "bm25": item.get("bm25")}
    ev["retrieval"]["score_scope"] = "knowledge-only"
    ev["operational"] = op_result
    if any(i["kind"] == "rule" for i in ev["knowledge"]):
        ev.setdefault("unknowns", []).append(
            "KB rule versions are unconfirmed: the knowledge base stores SID without revision.")
    return ev


def _candidate_system(evidence: dict, intent: str) -> str:
    """The candidate system prompt: the case prompt with O# allowed for observation claims."""
    system, _ = prompt_maker.messages(evidence, intent)
    return system.replace(_CITE_RULE, _CITE_RULE_CANDIDATE)


def _write_candidate(case_id: int, method: str, evidence: dict, op_result: dict, intent: str, out: Path) -> None:
    """Write one candidate bundle: full-provenance evidence JSON plus a prompt with trimmed O records."""
    ev = _candidate_evidence(evidence, op_result)
    system = _candidate_system(evidence, intent)
    instruction = prompt_maker.INTENTS[intent][1]
    package = {
        "facts": ev["facts"],
        "unknowns": ev["unknowns"] + list(op_result.get("gaps", [])),
        "knowledge": [{k: item[k] for k in _KNOWLEDGE_PROMPT_KEYS} for item in ev["knowledge"]],
        "operational": [{k: item[k] for k in _OPERATIONAL_PROMPT_KEYS} for item in op_result.get("items", [])],
    }
    user = f"{instruction}\n\n{OPERATIONAL_NOTE}\n\nEvidence package:\n{json.dumps(package, ensure_ascii=False)}"
    (out / f"case{case_id}-{method}-candidate.prompt.txt").write_text(
        system + "\n\n---\n\n" + user, encoding="utf-8")
    (out / f"case{case_id}-{method}-candidate.evidence.json").write_text(
        json.dumps(ev, indent=2), encoding="utf-8")


def _run_candidate(conn: sqlite3.Connection, args: argparse.Namespace) -> int:
    """One-case K1 candidate export inside a single read transaction; 2 on refusal, no files."""
    case_id = args.case[0]
    conn.execute("BEGIN")
    try:
        rejections = operational.candidate_rejections(conn, case_id)
        if rejections:
            conn.execute("ROLLBACK")
            for reason in rejections:
                print(reason, file=sys.stderr)
            return 2
        try:
            op_result = operational.operational_observations(conn, case_id, args.eve)
        except FileNotFoundError:
            conn.execute("ROLLBACK")
            print(f"EVE snapshot not found: {args.eve}", file=sys.stderr)
            return 2
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
        for method in METHODS:
            evidence = _evidence(conn, case_id, args.intent, method)
            _write_candidate(case_id, method, evidence, op_result, args.intent, args.out)
        conn.execute("COMMIT")
        return 0
    except Exception:
        conn.execute("ROLLBACK")
        raise


def main(argv: list[str] | None = None) -> int:
    """Build, print and write bundles and prompts for the given cases and intent."""
    parser = argparse.ArgumentParser(prog="rag_bundles")
    parser.add_argument("--intent", required=True, choices=tuple(prompt_maker.INTENTS))
    parser.add_argument("--case", type=int, action="append", required=True, metavar="N")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--eve", type=Path, default=None,
                        help="EVE snapshot for the report-first K1 candidate (one case, non-summary, offline). "
                             "The caller must supply a single-run snapshot: the same file cannot attest a "
                             "Suricata restart boundary.")
    args = parser.parse_args(argv)
    if args.eve is not None:
        if len(args.case) != 1:
            print("--eve supports exactly one --case", file=sys.stderr)
            return 2
        if args.intent == "summarise_analysis":
            print("--eve is not supported for summarise_analysis", file=sys.stderr)
            return 2
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if args.eve is not None:
            return _run_candidate(conn, args)
        for case_id in args.case:
            if conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
                print(f"Unknown case id {case_id}", file=sys.stderr)
                return 1
        args.out.mkdir(parents=True, exist_ok=True)
        for case_id in args.case:
            for method in METHODS:
                evidence = _evidence(conn, case_id, args.intent, method)
                _print_block(case_id, method, evidence)
                system, user = prompt_maker.messages(evidence, args.intent)
                (args.out / f"case{case_id}-{method}.prompt.txt").write_text(
                    system + "\n\n---\n\n" + user, encoding="utf-8")
                (args.out / f"case{case_id}-{method}.evidence.json").write_text(
                    json.dumps(evidence, indent=2), encoding="utf-8")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
