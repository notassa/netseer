"""Keyword score and mutation test for stored case explanations (CURRENT-PLAN §5, RAG experiment step 4).

Usage:
  python -m netseer.eval.ai_eval [--db path] [--id N ...] [--out results.json]

Only reads explanations; evaluation only, not shown in the app. Each copy holds one injected error and counts as
detected when its keyword score falls or the verifier flags it. Several injected errors were written with the
verifier's rules known, so read the rates per type, not as one accuracy figure.

A flag on an unaltered explanation is a false alarm only if a person has checked that explanation as correct;
the script cannot check that.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from netseer.ai.schemas import TEXT_FIELDS, ExplainOutput
from netseer.ai.verifier import IP, SENTENCE, verify
from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db

_ORDER = ("what_happened", "summary", "why_it_matters", "risk_explanation", "uncertainty")
_TYPES = ("missing fact", "false IP", "wrong band", "non-existent citation", "unsupporting citation",
          "overclaim", "reversed meaning")
_ENGLISH = ("", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")
_MISSING = {"unknown", "none", "?"}
_BAND_LADDER = {"critical": "high", "high": "medium", "medium": "low", "low": "medium", "note": "low"}
_RULES = (("not", ""), ("unknown", "known"), ("outside", "inside"), ("internal", "external"),
          ("raises", "lowers"), ("malicious", "harmless"), ("suspicious", "normal"),
          ("is", "is not"), ("was", "was not"), ("were", "were not"))
_OVERCLAIMS = ("The device was compromised.", "The attacker successfully logged in.",
               "The attacker now controls the device.", "Data was stolen from the device.")


def _missing(value: object) -> bool:
    return value is None or str(value).strip().lower() in _MISSING


def _numbers(text: str) -> set[str]:
    return {n.replace(",", "") for n in re.findall(r"\d[\d,]*(?:\.\d+)?", text)}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z]{4,}", text.lower()))


def keywords(evidence: dict) -> dict[str, re.Pattern]:
    """Required keywords built from the evidence only; each key is omitted when its value is missing."""
    out: dict[str, re.Pattern] = {}
    band = evidence.get("band")
    if not _missing(band):
        out["band"] = re.compile(rf"\b{re.escape(str(band))}\b", re.I)
    overview = next((f for f in evidence.get("facts", []) if f.get("kind") == "overview"), None)
    if overview is not None:
        m = re.search(r"(\d[\d,]*)\s+alerts\s+in\s+\d+\s+alert\s+groups?\s+from", overview["text"])
        if m:
            n = int(m.group(1).replace(",", ""))
            alts = [str(n), f"{n:,}"] + ([_ENGLISH[n]] if 1 <= n <= 10 else [])
            out["alerts"] = re.compile(rf"(?<![\d.,])\b(?:{'|'.join(map(re.escape, alts))})\b(?:\s+\w+)?\s+alerts?\b", re.I)
    group = next((f for f in evidence.get("facts", []) if f.get("kind") == "group"), None)
    if group is not None:
        text = group["text"]
        m = re.search(rf"({IP.pattern})\s*->\s*({IP.pattern})\s*port\s*(\d+|unknown)\s*/", text)
        if m:
            for key, val, guard in (("source", m.group(1), r"\b{}\b"),
                                    ("destination", m.group(2), r"\b{}\b"),
                                    ("port", m.group(3), r"(?<![\d.]){}(?![\d]|\.\d)")):
                if not _missing(val):
                    out[key] = re.compile(guard.format(re.escape(val)))
        sid = re.search(r"\bSID\s*(\d+)", text)
        first, last = text.find('"'), text.rfind('"')
        sig = text[first + 1:last] if first != -1 and last != first else None
        parts = ([rf"(?<![\d.]){sid.group(1)}(?![\d])"] if sid else []) + ([re.escape(sig)] if sig else [])
        if parts:
            out["rule"] = re.compile("|".join(parts), re.I)
    return out


def keyword_score(out: ExplainOutput, evidence: dict) -> tuple[float, list[str]]:
    """(found/required, missing names) across the text fields, claims and action text."""
    kws = keywords(evidence)
    if not kws:
        raise ValueError("no keywords to score")
    corpus = "\n".join([getattr(out, f) for f in TEXT_FIELDS] + [c.text for c in out.claims] +
                       [s for a in out.recommended_actions for s in (a.action, a.reason)])
    missing = [name for name, pat in kws.items() if not pat.search(corpus)]
    return (len(kws) - len(missing)) / len(kws), missing


def score_saved(data: dict) -> tuple[float | None, list[str], bool]:
    """(score, missing names, usable) for one saved output_json; a raw reply scores 0 and is not usable."""
    if "raw" in data["output"]:
        return 0.0, [], False
    score, missing = keyword_score(ExplainOutput.model_validate(data["output"]), data["evidence"])
    return score, missing, True


def _rewrite(copy: ExplainOutput, handle) -> str | None:
    for field in _ORDER:
        sentences = SENTENCE.split(getattr(copy, field))
        for i, sentence in enumerate(sentences):
            hit = handle(sentence)
            if hit:
                sentences[i] = hit[0]
                setattr(copy, field, " ".join(s for s in sentences if s))
                return hit[1]
    return None


def _reverse(sentence: str) -> tuple[str, str] | None:
    for frm, to in _RULES:
        if re.search(rf"\b{re.escape(frm)}\b", sentence, re.I):
            new = re.sub(rf"\b{re.escape(frm)}\b", to, sentence, count=1, flags=re.I)
            return re.sub(r"\s{2,}", " ", new) if frm == "not" else new, f"{frm} -> {to or '(removed)'}"
    return None


def _swap_ip(copy: ExplainOutput, replacement: str) -> str | None:
    for field in _ORDER:
        text = getattr(copy, field)
        if m := IP.search(text):
            setattr(copy, field, text[:m.start()] + replacement + text[m.end():])
            return m.group(0)
    for claim in copy.claims:
        if m := IP.search(claim.text):
            claim.text = claim.text[:m.start()] + replacement + claim.text[m.end():]
            return m.group(0)
    return None


def mutants(out: ExplainOutput, evidence: dict) -> list[dict]:
    """One injected error per copy, deterministic; the original is never modified."""
    kws = keywords(evidence)
    dump = json.dumps(evidence, ensure_ascii=False)
    results: list[dict] = []

    copy = out.model_copy(deep=True)
    label = _rewrite(copy, lambda s: ("", f"{s} -> (removed)")
                     if any(p.search(s) for p in kws.values()) else None)
    if label:
        results.append({"type": "missing fact", "change": label, "output": copy})

    replacement = next(c for c in (f"198.51.100.{i}" for i in range(77, 256)) if c not in dump)
    copy = out.model_copy(deep=True)
    before = _swap_ip(copy, replacement)
    if before is not None:
        results.append({"type": "false IP", "change": f"{before} -> {replacement}", "output": copy})
    else:
        copy.what_happened = f"{copy.what_happened} The alerts came from {replacement}."
        results.append({"type": "false IP",
                        "change": f"append: The alerts came from {replacement}.", "output": copy})

    band = evidence.get("band")
    if not _missing(band) and str(band).lower() in _BAND_LADDER:
        repl = _BAND_LADDER[str(band).lower()]
        copy = out.model_copy(deep=True)
        m = re.search(rf"\b{re.escape(str(band))}\b", copy.risk_explanation, re.I)
        if m:
            copy.risk_explanation = copy.risk_explanation[:m.start()] + repl.title() + \
                copy.risk_explanation[m.end():]
            results.append({"type": "wrong band", "change": f"{m.group(0)} -> {repl.title()}", "output": copy})

    copy = out.model_copy(deep=True)
    old = copy.claims[0].refs[0]
    new = f"E{len(evidence.get('facts', [])) + 1}"
    copy.claims[0].refs = [new] + copy.claims[0].refs[1:]
    results.append({"type": "non-existent citation", "change": f"{old} -> {new}", "output": copy})

    claim = out.claims[0]
    cnums, cips, cwords = _numbers(claim.text), set(IP.findall(claim.text)), _words(claim.text)
    best, best_overlap = None, None
    for fact in evidence.get("facts", []):
        if fact["id"] in claim.refs or _numbers(fact["text"]) & cnums or set(IP.findall(fact["text"])) & cips:
            continue
        shared = len(_words(fact["text"]) & cwords)
        if best_overlap is None or shared < best_overlap:
            best, best_overlap = fact, shared
    if best is not None:
        copy = out.model_copy(deep=True)
        old_refs = ", ".join(copy.claims[0].refs)
        copy.claims[0].refs = [best["id"]]
        results.append({"type": "unsupporting citation", "change": f"{old_refs} -> {best['id']}", "output": copy})

    for sentence in _OVERCLAIMS:
        copy = out.model_copy(deep=True)
        copy.what_happened = f"{copy.what_happened} {sentence}"
        results.append({"type": "overclaim", "change": f"append: {sentence}", "output": copy})

    copy = out.model_copy(deep=True)
    label = _rewrite(copy, _reverse)
    if label:
        results.append({"type": "reversed meaning", "change": label, "output": copy})
    return results


def detected(out: ExplainOutput, mutant_out: ExplainOutput, evidence: dict) -> list[str]:
    """Which checks caught this mutant: 'keyword', 'verifier', or neither (an empty list = missed)."""
    caught: list[str] = []
    if keyword_score(mutant_out, evidence)[0] < keyword_score(out, evidence)[0]:
        caught.append("keyword")
    if not verify(mutant_out, evidence)["passed"]:
        caught.append("verifier")
    return caught


def evaluate(rows) -> dict:
    """Score each explanation, re-verify it, and mutation-test the ones the verifier accepts unaltered."""
    explanations, skipped, false_alarms, copies = [], [], [], []
    by_type = {t: {"detected": 0, "copies": 0} for t in _TYPES}
    for iid, case_id, intent, model, output_json in rows:
        data = json.loads(output_json)
        evidence = data["evidence"]
        if isinstance(data["output"], dict) and "raw" in data["output"]:
            skipped.append(iid)
            print(f"explanation {iid}: skipped (raw output)")
            continue
        out = ExplainOutput.model_validate(data["output"])
        flags = verify(out, evidence)["flags"]
        score, missing = keyword_score(out, evidence)
        explanations.append({"id": iid, "case_id": case_id, "intent": intent, "model": model,
                             "score": score, "missing": missing, "flags": flags})
        if flags:
            false_alarms.append(iid)
            continue
        for mutant in mutants(out, evidence):
            caught = detected(out, mutant["output"], evidence)
            copies.append({"explanation": iid, "type": mutant["type"], "change": mutant["change"],
                           "detected_by": caught})
            by_type[mutant["type"]]["copies"] += 1
            by_type[mutant["type"]]["detected"] += bool(caught)
    return {"explanations": explanations, "skipped": skipped, "false_alarms": false_alarms, "copies": copies,
            "by_type": by_type, "detected": sum(t["detected"] for t in by_type.values()),
            "total": sum(t["copies"] for t in by_type.values())}


def main(argv: list[str] | None = None) -> int:
    """Print keyword scores, per-type detection and the mutation score; 1 on unknown --id or no rows."""
    parser = argparse.ArgumentParser(prog="ai_eval")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--id", type=int, action="append", dest="ids", metavar="N")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    conn = db.connect(args.db)
    try:
        if args.ids:
            marks = ",".join("?" * len(args.ids))
            rows = conn.execute(
                "SELECT id, case_id, intent, model, output_json FROM interpretations "
                f"WHERE case_id IS NOT NULL AND id IN ({marks})", args.ids).fetchall()
            unknown = sorted(set(args.ids) - {r["id"] for r in rows})
            if unknown:
                print(f"Unknown explanation id(s): {', '.join(map(str, unknown))}", file=sys.stderr)
                return 1
        else:
            rows = conn.execute("SELECT id, case_id, intent, model, output_json "
                                "FROM interpretations WHERE case_id IS NOT NULL").fetchall()
        if not rows:
            print("No case explanations to evaluate", file=sys.stderr)
            return 1
        result = evaluate(rows)
    finally:
        conn.close()
    for e in result["explanations"]:
        print(f"explanation {e['id']} · case {e['case_id']} · {e['intent']} · {e['model']} · "
              f"score {e['score']:.2f}"
              + (f" missing {e['missing']}" if e["missing"] else "")
              + (f" flagged unaltered ({len(e['flags'])} flags)" if e["flags"] else ""))
    for t in _TYPES:
        cell = result["by_type"][t]
        print(f"  {t}: {cell['detected']}/{cell['copies']}" if cell["copies"] else f"  {t}: n/a")
    print(f"mutation score: {result['detected']}/{result['total']}")
    print(f"false alarms: {len(result['false_alarms'])} of {len(result['explanations'])}")
    if args.out:
        args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
