"""Assessor sheets for the human-judged RAG measures (objective iii), made from saved R0/R3 runs.

Usage:
  python -m netseer.eval.assessment --db PATH --runs runs.json [--seed 20261226] --out DIR --key key.json

Writes retrieval, explanation, statement, citation and evidence sheets (CSV) plus a guide into DIR, and a key file
(outside DIR) that maps case numbers and A/B back to runs. Case numbers and letters match `scoring_cases form` for the
same runs and seed. Never calls a model; refuses to overwrite an existing --out or --key.
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path

from netseer.ai import prompt_maker, rag
from netseer.ai.schemas import TEXT_FIELDS
from netseer.eval import ai_eval, scoring_cases
from netseer.eval.scoring_cases import INTENT, strip_ids
from netseer.src.api.routers.cases import csv_cell
from netseer.src.database import db

NO_ITEM = "(no such evidence item)"

GUIDE = """# How to assess these explanations

Two versions of the AI explanation, A and B, exist for every case. Their order is random. Case numbers and letters match the rating form made from the same runs with the same seed.

Work in this order. Later files show things that would influence earlier answers.

1. Finish the reference answer for every case before you open any file here.
2. `retrieval.csv`: write 1 in `relevant` if the item helps answer the question for this case, otherwise 0. The `facts` are on the first row of each case.
3. `explanations.csv`: count the facts in your reference answer (`reference_facts`), then how many of them the explanation states in any wording (`reference_facts_present`).
4. `statements.csv`: count the factual claims in the text (`claims`), how many the evidence supports (`supported`) and how many match your reference answer (`correct`). Use `evidence.csv` for the evidence each explanation was given. Count a repeated claim once, where it first appears. Write 0 if there is no factual claim.
5. `citations.csv`: write 1 in `supports` if the cited item supports the statement, otherwise 0.

A and B are not fully blind in `citations.csv` and `evidence.csv`: only one version cites background knowledge (K numbers).

## Measures

Work these out from the filled sheets and the key file, separately for the two versions.

| Measure | Formula |
|---|---|
| Retrieval precision | retrieved items marked relevant / all retrieved items |
| Retrieval recall | retrieved items marked relevant / all listed items marked relevant |
| Faithfulness | supported / claims |
| Correctness | correct / claims |
| Semantic completeness | reference_facts_present / reference_facts |
| Citation precision | citations with supports = 1 / all citations |

- Retrieval precision and recall describe only the version with retrieval (RAG-R3). The other version retrieves nothing, so there is no baseline for them. The key file says which items were retrieved.
- Work out retrieval separately by `kind`, with counts beside percentages, and give no combined figure: exact lookup (rule, classtype, technique, mitigation), text search (playbook) and network records (precision only).
- The number of retrieved items differs per case, so report the number returned beside the precision. This is not precision@k.
- Recall is measured against the items listed here, not the whole knowledge base. Leave network records out of recall: only the retrieved ones are listed.
- Report a case with no relevant items, and a reply that could not be used, separately.
- The key file also holds the automatic results: keyword coverage (`keyword_completeness`), response time and verifier flags. They are text checks and timings, not judgements of factual accuracy. Don't look at them until the sheets are filled.
"""


def _cut(text: str) -> str:
    """Cut a knowledge text exactly as prompt_maker does, so a cut never shows what was retrieved."""
    limit = prompt_maker.KNOWLEDGE_CHARS
    return text if len(text) <= limit else text[:limit] + " …"


def _item(kind: str, key: str, title: str, text: str) -> dict:
    return {"kind": kind, "key": key, "title": title or "", "text": _cut(text or "")}


def _candidates(conn: sqlite3.Connection, kb: sqlite3.Connection, case_id: int, r3_evidence: dict) -> list[dict]:
    """The candidate pool of one case: deduplicated, sorted by (kind, key), then the R3 network records."""
    case = conn.execute("SELECT evidence_json FROM cases WHERE id = ?", (case_id,)).fetchone()
    ev = json.loads(case["evidence_json"] or "{}")
    sids = [r["sid"] for r in conn.execute(
        "SELECT DISTINCT g.sid FROM case_groups cg JOIN alert_groups g ON g.id = cg.group_id "
        "WHERE cg.case_id = ? AND g.sid IS NOT NULL ORDER BY g.sid", (case_id,))]
    techniques = list(ev.get("techniques") or [])
    classtypes = list(ev.get("classtypes") or {})
    pool: dict[tuple[str, str], dict] = {}

    def add(item: dict) -> None:
        pool.setdefault((item["kind"], item["key"]), item)

    def add_bundle(*args, **kwargs) -> None:
        for it in rag.retrieve_bundle(*args, method="exact", **kwargs)["items"]:
            add(_item(it["kind"], it["key"], it["title"], it["text"]))

    for sid in sids:
        add_bundle([sid])
        rule = kb.execute("SELECT techniques, classtype FROM kb_rules WHERE sid = ?", (sid,)).fetchone()
        if rule is not None:
            techniques += [t for t in (rule["techniques"] or "").split(",") if t]
            classtypes += [rule["classtype"]] if rule["classtype"] else []
    for tid in dict.fromkeys(techniques):
        tech = kb.execute("SELECT id, name, description FROM kb_attack WHERE id = ?", (tid,)).fetchone()
        if tech is None:
            continue
        add(_item("technique", tech["id"], tech["name"], tech["description"]))
        for m in kb.execute("SELECT a.id, a.name, a.description FROM kb_mitigates k "
                            "JOIN kb_attack a ON a.id = k.mitigation_id WHERE k.technique_id = ? ORDER BY a.id",
                            (tid,)):
            add(_item("mitigation", m["id"], m["name"], m["description"]))
    for name in dict.fromkeys(classtypes):
        add_bundle([], classtypes=[name])
    for pb in kb.execute("SELECT id, title, body FROM kb_playbooks"):
        add(_item("playbook", pb["id"], pb["title"], pb["body"]))
    for k in r3_evidence["knowledge"]:
        pool.setdefault((k["kind"], k["key"]), {"kind": k["kind"], "key": k["key"],
                                                "title": k["title"] or "", "text": k["text"]})
    items = [pool[k] for k in sorted(pool)]
    items += [{"kind": "network record", "key": "", "title": "", "text": f["text"]}
              for f in r3_evidence["facts"] if f["kind"] == "record"]
    return items


def _lookup(evidence: dict, ref: str) -> str:
    """The text a citation points at, from the evidence that explanation was given."""
    for k in evidence["knowledge"]:
        if k["id"] == ref:
            return f"{k['title']}: {k['text']}"
    for f in evidence["facts"]:
        if f["id"] == ref:
            return f["text"]
    return NO_ITEM


def _statements(output: dict) -> list[tuple[str, str, list[str]]]:
    """(part, text, refs) for each field, claim and action of a usable reply; refs are empty for fields."""
    rows = [(f, strip_ids(output[f]), []) for f in TEXT_FIELDS]
    rows += [(f"claim {i}", strip_ids(c["text"]), c["refs"]) for i, c in enumerate(output["claims"], 1)]
    rows += [(f"action {i}", f"{strip_ids(a['action']).rstrip('.')}. Reason: {strip_ids(a['reason'])}", a["refs"])
             for i, a in enumerate(output["recommended_actions"], 1)]
    return rows


def _write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows([csv_cell(v) for v in row] for row in rows)


def _load(conn: sqlite3.Connection, run: dict) -> dict:
    """One run's saved interpretation, checked against the run entry; ValueError on a mismatch."""
    iid = run["interpretation_id"]
    row = conn.execute("SELECT case_id, model, latency_s, output_json, verification_json "
                       "FROM interpretations WHERE id = ?", (iid,)).fetchone()
    if row is None:
        raise ValueError(f"Interpretation {iid} not found in the database.")
    model = run.get("model", row["model"])       # runs files made before 2026-12-29 name no model
    if row["case_id"] != run["case_id"] or row["model"] != model:
        raise ValueError(f"Interpretation {iid} is case {row['case_id']} with model {row['model']!r}, "
                         f"not case {run['case_id']} with model {model!r}.")
    data = json.loads(row["output_json"])
    score, missing, usable = ai_eval.score_saved(data)
    return {"run": run, "output": data["output"], "evidence": data["evidence"], "usable": usable,
            "model": row["model"],
            "key": {"variant": run["variant"], "interpretation_id": iid, "usable": usable,
                    "response_time_s": row["latency_s"], "keyword_completeness": score, "missing_facts": missing,
                    "verifier_flags": json.loads(row["verification_json"] or "{}").get("flags", []),
                    "kb_version": data["evidence"]["retrieval"].get("kb_version")}}


def build(conn: sqlite3.Connection, runs: list[dict], seed: int) -> tuple[dict[str, tuple[list, list]], dict]:
    """The sheets as {file name: (header, rows)} and the key; ValueError with a message if the runs are unusable."""
    if not rag.kb_ready():
        raise ValueError("The knowledge base is not built.")
    try:
        cases = scoring_cases.blinded(runs, seed)
    except ValueError as exc:
        raise ValueError(f"Cases missing a variant: {exc}") from exc
    kb_version = rag.retrieve_bundle([], method="exact")["kb_version"]
    sheets = {name: (header, []) for name, header in (
        ("retrieval.csv", ["case", "question", "facts", "item", "kind", "key", "title", "text", "relevant"]),
        ("explanations.csv", ["case", "explanation", "text", "reference_facts", "reference_facts_present"]),
        ("statements.csv", ["case", "explanation", "part", "text", "claims", "supported", "correct"]),
        ("citations.csv", ["case", "explanation", "part", "text", "ref", "cited_text", "supports"]),
        ("evidence.csv", ["case", "explanation", "id", "kind", "title", "text", "url"]))}
    key_cases: list[dict] = []
    models: set[str] = set()
    kb = sqlite3.connect(f"file:{rag.KB_PATH}?mode=ro", uri=True)
    kb.row_factory = sqlite3.Row
    try:
        for c in cases:
            n = c["number"]
            loaded = {label: _load(conn, c[label]) for label in ("A", "B")}
            models |= {v["model"] for v in loaded.values()}
            r3 = next(v for v in loaded.values() if v["run"]["variant"] == "R3")
            r3_ev = r3["evidence"]
            if r3_ev["retrieval"].get("kb_version") != kb_version:
                print(f"Warning: case {c['case_id']} R3 used knowledge base version "
                      f"{r3_ev['retrieval'].get('kb_version')}, not {kb_version}.", file=sys.stderr)
            items = _candidates(conn, kb, c["case_id"], r3_ev)
            facts = "\n".join(f["text"] for f in r3_ev["facts"] if f["kind"] != "record")
            for i, it in enumerate(items, 1):
                sheets["retrieval.csv"][1].append([n, prompt_maker.INTENTS[INTENT][0], facts if i == 1 else "",
                                                   f"C{i}", it["kind"], it["key"], it["title"], it["text"], ""])
            by_key = {(it["kind"], it["key"]): f"C{i}" for i, it in enumerate(items, 1) if it["key"]}
            retrieved = [{"item": by_key[(k["kind"], k["key"])], "id": k["id"], "method": k["method"],
                          "rank": k["rank"], "bm25": k["bm25"]} for k in r3_ev["knowledge"]]
            records = [f for f in r3_ev["facts"] if f["kind"] == "record"]
            first_record = len(items) - len(records) + 1
            retrieved += [{"item": f"C{first_record + j}", "id": f["id"], "method": "record", "rank": j + 1,
                           "bm25": None} for j, f in enumerate(records)]
            for label, v in loaded.items():
                out, ev = v["output"], v["evidence"]
                sheets["explanations.csv"][1].append([n, label, scoring_cases._explanation(out), "", ""])
                if v["usable"]:
                    for part, text, refs in _statements(out):
                        sheets["statements.csv"][1].append([n, label, part, text, "", "", ""])
                        for ref in refs:
                            sheets["citations.csv"][1].append([n, label, part, text, ref, _lookup(ev, ref), ""])
                rows = sheets["evidence.csv"][1]
                rows += [[n, label, f["id"], f["kind"], "", f["text"], ""] for f in ev["facts"]]
                rows += [[n, label, k["id"], k["kind"], k["title"], k["text"], k["url"] or ""] for k in ev["knowledge"]]
                rows += [[n, label, "", "unknown", "", u, ""] for u in ev["unknowns"]]
            key_cases.append({"number": n, "case_id": c["case_id"], "band": c["A"]["band"],
                              "A": loaded["A"]["key"], "B": loaded["B"]["key"], "retrieved": retrieved})
    finally:
        kb.close()
    if len(models) != 1:
        raise ValueError(f"The runs must hold exactly one model, found: {', '.join(sorted(models)) or 'none'}.")
    key = {"seed": seed, "model": models.pop(), "created_at": db.utcnow(), "kb_version": kb_version,
           "cases": key_cases}
    return sheets, key


def main(argv: list[str] | None = None) -> int:
    """Write the assessor sheets and key; 1 (writing nothing) if an input or output path is unsafe or the runs are bad."""
    parser = argparse.ArgumentParser(prog="assessment")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261226)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists() or args.key.exists():
        print("--out or --key already exists; refusing to overwrite filled sheets.", file=sys.stderr)
        return 1
    if args.key.resolve().is_relative_to(args.out.resolve()):
        print("--key must not be inside --out: the assessors would see it.", file=sys.stderr)
        return 1
    conn = scoring_cases._readonly(args.db)
    try:
        sheets, key = build(conn, json.loads(args.runs.read_text()), args.seed)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        conn.close()
    args.key.write_text(json.dumps(key, indent=2), encoding="utf-8")
    args.out.mkdir(parents=True)
    for name, (header, rows) in sheets.items():
        _write_csv(args.out / name, header, rows)
    (args.out / "guide.md").write_text(GUIDE, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
