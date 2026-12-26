"""Draw scoring cases at random per band and prepare a blinded rating form (RAG experiment step 3).

Usage:
  python -m netseer.eval.scoring_cases sample --db PATH --analysis N --per-band 10 --seed 20261226 --out sample.json
  python -m netseer.eval.scoring_cases generate --db PATH --data DIR --sample sample.json --out runs.json
  python -m netseer.eval.scoring_cases form --db PATH --runs runs.json --seed 20261226 --out form.md --key key.json

`sample` draws cases per severity band (never Note). `generate` writes one RAG-R0 (retrieval off) and one RAG-R3
(retrieval on) explanation per case; it refuses the live database and resumes by skipping runs already recorded.
`form` blinds the runs into a rating sheet whose case ids, variant names and interpretation ids are hidden.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sqlite3
import sys
from pathlib import Path

from netseer.ai import explain, prompt_maker
from netseer.ai.llm_caller import OllamaBackend
from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db

BANDS = ("Critical", "High", "Medium", "Low")
INTENT = "what_to_do"
MODEL = "llama3.2:3b"
VARIANTS = ("R0", "R3")

_ID_LIST = re.compile(r"[\[(][EK]\d+(?:\s*[,;]\s*[EK]\d+)*[\])]")
_ID_TOKEN = re.compile(r"\b[EK]\d+\b")

_RATING_TABLE = (
    "|  | Rating 0–4 | Comment |\n"
    "| --- | --- | --- |\n"
    "| Correctness |  |  |\n"
    "| Countermeasures |  |  |\n"
    "| Intuitiveness |  |  |\n"
)


def strip_ids(text: str) -> str:
    """Remove E#/K# evidence ids from text (lone tokens and bracketed lists), collapsing the gaps."""
    text = _ID_LIST.sub(" ", text)
    text = _ID_TOKEN.sub(" ", text)
    return re.sub(r" +", " ", text).strip()


def without_retrieval(conn: sqlite3.Connection, case_id: int) -> dict:
    """R0 evidence: the case facts with retrieval switched off (no K#, no Evidence-gap unknowns)."""
    ev = prompt_maker.build_evidence(conn, case_id, intent=INTENT)
    ev["knowledge"] = []
    ev["unknowns"] = [u for u in ev["unknowns"] if not u.startswith("Evidence gap:")]
    ev["retrieval"] = {"method": "none", "kb_version": None, "score": 0,
                       "reasons": ["Retrieval was switched off."]}
    return ev


def _readonly(path: Path) -> sqlite3.Connection:
    """A read-only connection to the given database file."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _sample(args: argparse.Namespace) -> int:
    """Draw up to `per_band` cases per band and write the sample JSON; 1 on refusal or no cases."""
    if args.out.exists():
        print(f"Refusing to overwrite an existing sample: {args.out}", file=sys.stderr)
        return 1
    conn = _readonly(args.db)
    try:
        rng = random.Random(args.seed)
        population: dict[str, int] = {}
        cases: list[dict] = []
        for band in BANDS:
            ids = [r["id"] for r in conn.execute(
                "SELECT id FROM cases WHERE analysis_id = ? AND band = ? ORDER BY id",
                (args.analysis, band))]
            population[band] = len(ids)
            cases.extend({"case_id": cid, "band": band}
                         for cid in rng.sample(ids, min(args.per_band, len(ids))))
    finally:
        conn.close()
    if not cases:
        print(f"Analysis {args.analysis} has no cases to sample.", file=sys.stderr)
        return 1
    sample = {"analysis": args.analysis, "seed": args.seed, "per_band": args.per_band,
              "created_at": db.utcnow(), "population": population, "cases": cases}
    args.out.write_text(json.dumps(sample, indent=2), encoding="utf-8")
    return 0


def _generate(args: argparse.Namespace) -> int:
    """Write an R0 and R3 explanation per sampled case, skipping runs already recorded; 1 on the live database."""
    if Path(args.db).resolve() == DEFAULT_DB_PATH.resolve():
        print(f"Refusing to run against the live database {DEFAULT_DB_PATH}; use a copy.", file=sys.stderr)
        return 1
    sample = json.loads(Path(args.sample).read_text())
    runs = json.loads(Path(args.out).read_text()) if args.out.exists() else []
    done = {(r["case_id"], r["variant"]) for r in runs}
    conn = db.connect(args.db)
    backend = OllamaBackend(MODEL)
    try:
        for index, case in enumerate(sample["cases"]):
            for variant in (VARIANTS if index % 2 == 0 else VARIANTS[::-1]):
                if (case["case_id"], variant) in done:
                    continue
                if variant == "R3":
                    ev = explain.evidence_for(conn, case["case_id"], INTENT, data_dir=args.data, read=True)
                    if ev.get("operational", {}).get("state") != "read":
                        raise SystemExit(f"case {case['case_id']}: operational state "
                                         f"{ev.get('operational', {}).get('state')!r}, not 'read'")
                else:
                    ev = without_retrieval(conn, case["case_id"])
                iid = explain.generate(conn, case["case_id"], INTENT, backend, evidence=ev)
                row = conn.execute("SELECT latency_s, output_json, verification_json FROM interpretations "
                                   "WHERE id = ?", (iid,)).fetchone()
                output = json.loads(row["output_json"])["output"]
                verification = json.loads(row["verification_json"])
                usable = "raw" not in output
                runs.append({"case_id": case["case_id"], "band": case["band"], "variant": variant,
                             "interpretation_id": iid, "latency_s": row["latency_s"], "usable": usable,
                             "schema_retry": verification["schema_retry"],
                             "n_flags": len(verification["flags"])})
                args.out.write_text(json.dumps(runs, indent=2), encoding="utf-8")
                print(f"case {case['case_id']} · {variant} · {row['latency_s']:.1f}s · "
                      f"{'usable' if usable else 'raw'}")
    finally:
        conn.close()
    return 0


def _explanation(output: dict) -> str:
    """One explanation's text fields, without evidence ids, or the fallback for an unusable reply."""
    if "raw" in output:
        return "No usable explanation was produced."
    fields = (("Summary", "summary"), ("What happened", "what_happened"),
              ("Why it matters", "why_it_matters"), ("Risk", "risk_explanation"),
              ("Not known", "uncertainty"))
    lines = [f"**{label}:** {strip_ids(output[key])}" for label, key in fields]
    lines.append("")
    lines.append("**Recommended actions:**")
    for i, action in enumerate(output["recommended_actions"], 1):
        lines.append(f"{i}. {strip_ids(action['action']).rstrip('.')}. Reason: {strip_ids(action['reason'])}")
    return "\n".join(lines)


def _form(args: argparse.Namespace) -> int:
    """Write the blinded rating form and its key; 1 if a case lacks one of the two variants."""
    runs = json.loads(Path(args.runs).read_text())
    by_case: dict[int, dict[str, dict]] = {}
    for r in runs:
        by_case.setdefault(r["case_id"], {})[r["variant"]] = r
    missing = sorted(cid for cid, variants in by_case.items()
                     if not (VARIANTS[0] in variants and VARIANTS[1] in variants))
    if missing:
        print(f"Cases missing a variant in {args.runs}: {', '.join(map(str, missing))}", file=sys.stderr)
        return 1
    conn = _readonly(args.db)
    try:
        interpretations = {r["interpretation_id"]:
                           json.loads(conn.execute("SELECT output_json FROM interpretations WHERE id = ?",
                                                   (r["interpretation_id"],)).fetchone()["output_json"])
                           for r in runs}
    finally:
        conn.close()
    rng = random.Random(args.seed)
    case_ids = list(by_case)
    rng.shuffle(case_ids)
    key_cases: list[dict] = []
    lines = ["# Rating sheets", ""]
    for number, cid in enumerate(case_ids, 1):
        order = list(VARIANTS)
        rng.shuffle(order)
        a, b = order
        runs_a, runs_b = by_case[cid][a], by_case[cid][b]
        key_cases.append({"number": number, "case_id": cid, "band": runs_a["band"],
                          "A": {"variant": a, "interpretation_id": runs_a["interpretation_id"]},
                          "B": {"variant": b, "interpretation_id": runs_b["interpretation_id"]}})
        evidence = interpretations[by_case[cid]["R3"]["interpretation_id"]]["evidence"]
        lines.append(f"## Case {number}")
        lines.append("")
        lines.append("**Facts**")
        lines.append("")
        lines.extend(f"- {fact['text']}" for fact in evidence["facts"])
        for label, run in (("A", runs_a), ("B", runs_b)):
            lines.append("")
            lines.append(f"### Explanation {label}")
            lines.append("")
            lines.append(_explanation(interpretations[run["interpretation_id"]]["output"]))
            lines.append("")
            lines.append(_RATING_TABLE.rstrip("\n"))
    args.out.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    args.key.write_text(json.dumps({"seed": args.seed, "cases": key_cases}, indent=2), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Dispatch the sample, generate or form subcommand."""
    parser = argparse.ArgumentParser(prog="scoring_cases")
    sub = parser.add_subparsers(dest="command", required=True)
    p_sample = sub.add_parser("sample")
    p_sample.add_argument("--db", type=Path, required=True)
    p_sample.add_argument("--analysis", type=int, required=True)
    p_sample.add_argument("--per-band", type=int, default=10)
    p_sample.add_argument("--seed", type=int, default=20261226)
    p_sample.add_argument("--out", type=Path, required=True)
    p_generate = sub.add_parser("generate")
    p_generate.add_argument("--db", type=Path, required=True)
    p_generate.add_argument("--data", type=Path, required=True)
    p_generate.add_argument("--sample", type=Path, required=True)
    p_generate.add_argument("--out", type=Path, required=True)
    p_form = sub.add_parser("form")
    p_form.add_argument("--db", type=Path, required=True)
    p_form.add_argument("--runs", type=Path, required=True)
    p_form.add_argument("--seed", type=int, default=20261226)
    p_form.add_argument("--out", type=Path, required=True)
    p_form.add_argument("--key", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "sample":
        return _sample(args)
    if args.command == "generate":
        return _generate(args)
    return _form(args)


if __name__ == "__main__":
    sys.exit(main())
