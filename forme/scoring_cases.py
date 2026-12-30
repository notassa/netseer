"""Draw scoring cases at random per band and prepare a blinded rating form (RAG experiment step 3).

Usage:
  python -m netseer.eval.scoring_cases sample --db PATH --analysis N --per-band 10 --seed 20261226 --out sample.json
  python -m netseer.eval.scoring_cases generate --db PATH --data DIR --sample sample.json --out runs.json
  python -m netseer.eval.scoring_cases form --db PATH --runs runs.json --seed 20261226 --out form.md --key key.json
  python -m netseer.eval.scoring_cases compare --db PATH --runs runs.json --out results.json

`sample` draws cases per severity band (never Note). `generate` writes one RAG-R0 (retrieval off) and one RAG-R3
(retrieval on) explanation per case; it refuses the live database and resumes by skipping runs already recorded.
`form` blinds the runs into a rating sheet whose case ids, variant names and interpretation ids are hidden.
`compare` scores saved runs from one or more models into a single results file.
Assessor sheets for the human measures are written by `python -m netseer.eval.assessment`.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sqlite3
import statistics
import sys
from pathlib import Path

from netseer.ai import explain, prompt_maker
from netseer.ai.llm_caller import CloudBackend, OllamaBackend, PROVIDERS
from netseer.eval import ai_eval
from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db
from netseer.src.keystore import get_key

BANDS = ("Critical", "High", "Medium", "Low")
INTENT = "what_to_do"
MODEL = "llama3.2:3b"
TARGET = 0.8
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
    for r in runs:
        if r.get("model", MODEL) != args.model:
            print(f"Runs file {args.out} already holds model {r.get('model', MODEL)!r}; "
                  f"refusing to mix in {args.model!r}.", file=sys.stderr)
            return 1
    done = {(r["case_id"], r["variant"]) for r in runs}
    conn = db.connect(args.db)
    try:
        if args.provider:
            key = get_key(conn, args.provider)
            if not key:
                print(f"No API key stored for provider {args.provider!r}.", file=sys.stderr)
                return 1
            backend = CloudBackend(args.model, args.provider, key)
        else:
            backend = OllamaBackend(args.model)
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
                             "n_flags": len(verification["flags"]), "model": args.model})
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


def blinded(runs: list[dict], seed: int) -> list[dict]:
    """Shuffle cases and variants with `seed`: [{number, case_id, A: run, B: run}]; ValueError if a variant is missing."""
    by_case: dict[int, dict[str, dict]] = {}
    for r in runs:
        by_case.setdefault(r["case_id"], {})[r["variant"]] = r
    missing = sorted(cid for cid, variants in by_case.items()
                     if not (VARIANTS[0] in variants and VARIANTS[1] in variants))
    if missing:
        raise ValueError(", ".join(map(str, missing)))
    rng = random.Random(seed)
    case_ids = list(by_case)
    rng.shuffle(case_ids)
    cases: list[dict] = []
    for number, cid in enumerate(case_ids, 1):
        order = list(VARIANTS)
        rng.shuffle(order)
        cases.append({"number": number, "case_id": cid,
                      "A": by_case[cid][order[0]], "B": by_case[cid][order[1]]})
    return cases


def _form(args: argparse.Namespace) -> int:
    """Write the blinded rating form and its key; 1 if a case lacks one of the two variants."""
    runs = json.loads(Path(args.runs).read_text())
    try:
        cases = blinded(runs, args.seed)
    except ValueError as exc:
        print(f"Cases missing a variant in {args.runs}: {exc}", file=sys.stderr)
        return 1
    conn = _readonly(args.db)
    try:
        interpretations = {r["interpretation_id"]:
                           json.loads(conn.execute("SELECT output_json FROM interpretations WHERE id = ?",
                                                   (r["interpretation_id"],)).fetchone()["output_json"])
                           for r in runs}
    finally:
        conn.close()
    key_cases: list[dict] = []
    lines = ["# Rating sheets", ""]
    for c in cases:
        number, runs_a, runs_b = c["number"], c["A"], c["B"]
        key_cases.append({"number": number, "case_id": c["case_id"], "band": runs_a["band"],
                          "A": {"variant": runs_a["variant"], "interpretation_id": runs_a["interpretation_id"]},
                          "B": {"variant": runs_b["variant"], "interpretation_id": runs_b["interpretation_id"]}})
        r3 = runs_a if runs_a["variant"] == "R3" else runs_b
        evidence = interpretations[r3["interpretation_id"]]["evidence"]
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


def _compare(args: argparse.Namespace) -> int:
    """Score saved runs from one or more models into one results file; 1 on a missing, mixed or mismatched input."""
    if args.out.exists():
        print(f"Refusing to overwrite an existing results file: {args.out}", file=sys.stderr)
        return 1
    conn = _readonly(args.db)
    try:
        files: list[dict] = []
        seen_models: set[str] = set()
        for path in args.runs:
            runs = json.loads(Path(path).read_text())
            models: set[str] = set()
            rows: list[dict] = []
            for r in runs:
                iid = r["interpretation_id"]
                irow = conn.execute("SELECT model, output_json FROM interpretations WHERE id = ?",
                                    (iid,)).fetchone()
                if irow is None:
                    print(f"Interpretation {iid} from {path} not found in the database.", file=sys.stderr)
                    return 1
                data = json.loads(irow["output_json"])
                models.add(irow["model"])
                rows.append({"case_id": r["case_id"], "variant": r["variant"], "band": r["band"],
                             "latency_s": r["latency_s"], "n_flags": r["n_flags"], "model": irow["model"],
                             "evidence": data["evidence"], "output": data["output"]})
            if len(models) != 1:
                print(f"Runs file {path} must hold one model, found: {', '.join(sorted(models)) or 'none'}.",
                      file=sys.stderr)
                return 1
            model = next(iter(models))
            if model in seen_models:
                print(f"Model {model!r} was given more than once.", file=sys.stderr)
                return 1
            seen_models.add(model)
            files.append({"model": model, "rows": rows})
    finally:
        conn.close()
    coverage = [{(r["case_id"], r["variant"]) for r in f["rows"]} for f in files]
    if any(c != coverage[0] for c in coverage[1:]):
        print("The runs files do not cover the same set of cases.", file=sys.stderr)
        return 1
    by_case: dict[int, set[str]] = {}
    for cid, variant in coverage[0]:
        by_case.setdefault(cid, set()).add(variant)
    missing_variant = sorted(cid for cid, variants in by_case.items() if set(variants) != set(VARIANTS))
    if missing_variant:
        print(f"Cases missing a variant: {', '.join(map(str, missing_variant))}.", file=sys.stderr)
        return 1
    first_evidence: dict[tuple[int, str], dict] | None = None
    models: list[dict] = []
    for f in files:
        for r in f["rows"]:
            r["score"], r["missing"], usable = ai_eval.score_saved(r)
            r["raw"] = not usable
        variants: dict[str, dict] = {}
        for variant in VARIANTS:
            vrows = [r for r in f["rows"] if r["variant"] == variant]
            scores = [r["score"] for r in vrows]
            missing: dict[str, int] = {}
            for r in vrows:
                for name in r["missing"]:
                    missing[name] = missing.get(name, 0) + 1
            by_band = {band: statistics.mean([r["score"] for r in vrows if r["band"] == band])
                       for band in BANDS if any(r["band"] == band for r in vrows)}
            variants[variant] = {
                "n": len(vrows),
                "usable": sum(1 for r in vrows if not r["raw"]),
                "mean": statistics.mean(scores),
                "median": statistics.median(scores),
                "at_target": sum(1 for s in scores if s >= TARGET),
                "by_band": by_band,
                "missing": missing,
                "flagged": sum(1 for r in vrows if r["n_flags"] > 0),
                "median_latency_s": statistics.median([r["latency_s"] for r in vrows]),
            }
        r0 = {r["case_id"]: r["score"] for r in f["rows"] if r["variant"] == "R0"}
        r3 = {r["case_id"]: r["score"] for r in f["rows"] if r["variant"] == "R3"}
        r3_vs_r0 = {"better": 0, "worse": 0, "same": 0}
        for cid, s3 in r3.items():
            s0 = r0[cid]
            if s3 > s0:
                r3_vs_r0["better"] += 1
            elif s3 < s0:
                r3_vs_r0["worse"] += 1
            else:
                r3_vs_r0["same"] += 1
        if first_evidence is None:
            first_evidence = {(r["case_id"], r["variant"]): r["evidence"] for r in f["rows"]}
            different_evidence = 0
        else:
            different_evidence = sum(1 for r in f["rows"]
                                     if first_evidence[(r["case_id"], r["variant"])] != r["evidence"])
        models.append({"model": f["model"], "variants": variants, "r3_vs_r0": r3_vs_r0,
                       "different_evidence": different_evidence})
    result = {"created_at": db.utcnow(), "intent": INTENT, "target": TARGET,
              "n_cases": len(by_case), "models": models}
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for m in models:
        for variant in VARIANTS:
            v = m["variants"][variant]
            print(f"{m['model']} {variant}: mean {v['mean']:.2f}, median {v['median']:.2f}, "
                  f"{v['at_target']}/{v['n']} at {TARGET} or more, {v['median_latency_s']:.1f} s")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Dispatch the sample, generate, form or compare subcommand."""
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
    p_generate.add_argument("--model", default=MODEL)
    p_generate.add_argument("--provider", choices=sorted(PROVIDERS), default=None)
    p_form = sub.add_parser("form")
    p_form.add_argument("--db", type=Path, required=True)
    p_form.add_argument("--runs", type=Path, required=True)
    p_form.add_argument("--seed", type=int, default=20261226)
    p_form.add_argument("--out", type=Path, required=True)
    p_form.add_argument("--key", type=Path, required=True)
    p_compare = sub.add_parser("compare")
    p_compare.add_argument("--db", type=Path, required=True)
    p_compare.add_argument("--runs", type=Path, action="append", required=True)
    p_compare.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "sample":
        return _sample(args)
    if args.command == "generate":
        return _generate(args)
    if args.command == "form":
        return _form(args)
    return _compare(args)


if __name__ == "__main__":
    sys.exit(main())
