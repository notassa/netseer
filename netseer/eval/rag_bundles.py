"""Export retrieval bundles and prompts for the supervisor milestone (CONCEPTS A6 evaluation).

Deterministic and offline: builds the evidence package and prompt text for the three retrieval
methods. Never calls an LLM.

Usage:
  python -m netseer.eval.rag_bundles --intent <intent> --case N [--case N ...] --out DIR [--db PATH]
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from netseer.ai import prompt_maker
from netseer.src.config import DEFAULT_DB_PATH

METHODS = ("exact", "bm25", "both")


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


def main(argv: list[str] | None = None) -> int:
    """Build, print and write bundles and prompts for the given cases and intent."""
    parser = argparse.ArgumentParser(prog="rag_bundles")
    parser.add_argument("--intent", required=True, choices=tuple(prompt_maker.INTENTS))
    parser.add_argument("--case", type=int, action="append", required=True, metavar="N")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    args = parser.parse_args(argv)
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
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
