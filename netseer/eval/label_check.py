"""Label-based ACP check against Zeek-labelled ground truth (CTU-SME-11 style conn.log.labeled).

Usage:
  python -m netseer.eval.label_check <analysis_id> --labels DIR [--db path] [--detail]

Labels are used only after ACP has finished and never feed scoring or prompts. A case whose alerts are mostly
Malicious does not show that its alerts were grouped correctly; it only shows what the flows were labelled.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.engine.constants import BANDS

START_SLACK = 5     # seconds before a flow's start that an alert may still match
END_SLACK = 65      # seconds after a flow's end that an alert may still match
MEDIUM_UP = ("Critical", "High", "Medium")


def _key(proto: str, ip_a: str, port_a, ip_b: str, port_b) -> tuple:
    """Direction-free flow key: upper-case protocol plus the two sorted (ip, port) endpoints."""
    return (str(proto).upper(), *sorted([(ip_a, str(port_a)), (ip_b, str(port_b))]))


def load_labels(labels_dir: Path) -> dict:
    """Read DIR/*/conn.log.labeled into {key: [(start, end, label, detailed_label)]}."""
    files = sorted(Path(labels_dir).glob("*/conn.log.labeled"))
    if not files:
        raise FileNotFoundError(f"no */conn.log.labeled under {labels_dir}")
    flows: dict = defaultdict(list)
    for path in files:
        with open(path, errors="replace") as fh:
            for line in fh:
                if line.startswith("#"):
                    continue
                v = line.rstrip("\n").split("\t")
                start = float(v[0])
                duration = float(v[8]) if v[8] not in ("-", "") else 0.0
                flows[_key(v[6], *v[2:6])].append((start, start + duration, v[21], v[22]))
    return flows


def check(conn: sqlite3.Connection, analysis_id: int, labels: dict) -> dict:
    """Label every alert, then every case by majority; return counts, band table and ordered case rows."""
    alert_label: dict[int, str] = {}
    for r in conn.execute("SELECT id, ts, src_ip, src_port, dest_ip, dest_port, proto FROM alerts "
                          "WHERE analysis_id = ?", (analysis_id,)):
        t = datetime.fromisoformat(r["ts"]).timestamp()
        key = _key(r["proto"], r["src_ip"], r["src_port"], r["dest_ip"], r["dest_port"])
        found = {f[2] for f in labels.get(key, []) if f[0] - START_SLACK <= t <= f[1] + END_SLACK}
        alert_label[r["id"]] = "none" if not found else found.pop() if len(found) == 1 else "mixed"

    groups = {r["id"]: r for r in conn.execute("SELECT * FROM alert_groups WHERE analysis_id = ?", (analysis_id,))}
    members: dict[int, list] = defaultdict(list)
    for r in conn.execute("SELECT case_id, group_id FROM case_groups WHERE case_id IN "
                          "(SELECT id FROM cases WHERE analysis_id = ?)", (analysis_id,)):
        members[r["case_id"]].append(groups[r["group_id"]])

    bands = {b: {"malicious": 0, "benign": 0, "other": 0} for b in BANDS}
    rows, pure = [], 0
    cases = conn.execute("SELECT * FROM cases WHERE analysis_id = ?", (analysis_id,)).fetchall()
    cases.sort(key=lambda c: (BANDS.index(c["band"]) if c["band"] in BANDS else len(BANDS), -(c["score"] or 0)))
    for c in cases:
        ids = [i for g in members[c["id"]] for i in json.loads(g["alert_ids_json"])]
        tally = Counter(alert_label[i] for i in ids)
        n = len(ids)
        verdict = "malicious" if tally["Malicious"] > n / 2 else "benign" if tally["Benign"] > n / 2 else "other"
        if c["band"] in bands:
            bands[c["band"]][verdict] += 1
        pure += bool(tally) and max(tally.values()) == n
        sigs: Counter = Counter()
        for g in members[c["id"]]:
            sigs[g["signature"][:48]] += g["count"]
        rows.append({"band": c["band"], "score": c["score"], "rule": c["rule"], "n_alerts": c["n_alerts"],
                     "title": c["title"], "labels": dict(tally), "verdict": verdict, "signatures": sigs})

    medium_up = [r for r in rows if r["band"] in MEDIUM_UP]
    return {
        "alerts": len(alert_label),
        "matched": sum(v != "none" for v in alert_label.values()),
        "groups": len(groups), "cases": len(rows),
        "single_alert": sum(r["n_alerts"] == 1 for r in rows), "pure": pure,
        "bands": bands, "rows": rows,
        "medium_up_total": len(medium_up),
        "medium_up_malicious": sum(r["verdict"] == "malicious" for r in medium_up),
        "malicious_total": sum(r["verdict"] == "malicious" for r in rows),
    }


def _ratio(num: int, den: int) -> str:
    """'a/b (p%)' or 'a/b (unavailable)' when the denominator is 0."""
    return f"{num}/{den} ({100 * num / den:.1f}%)" if den else f"{num}/{den} (unavailable)"


def main(argv: list[str] | None = None) -> int:
    """Print the label check for one analysis; 1 on unknown analysis id or missing labels."""
    parser = argparse.ArgumentParser(prog="label_check")
    parser.add_argument("analysis_id", type=int)
    parser.add_argument("--labels", type=Path, required=True, help="folder holding */conn.log.labeled")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--detail", action="store_true", help="also list High and Critical cases")
    args = parser.parse_args(argv)
    try:
        labels = load_labels(args.labels)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)     # read-only: db.connect may write
    conn.row_factory = sqlite3.Row
    try:
        if conn.execute("SELECT 1 FROM analyses WHERE id = ?", (args.analysis_id,)).fetchone() is None:
            print(f"unknown analysis id {args.analysis_id}", file=sys.stderr)
            return 1
        r = check(conn, args.analysis_id, labels)
    finally:
        conn.close()
    print(f"alerts {r['alerts']} (labelled {r['matched']}) groups {r['groups']} cases {r['cases']} "
          f"single-alert {r['single_alert']} pure {r['pure']}")
    for b in BANDS:
        print(f"  {b:9}", r["bands"][b])
    hc = [x for x in r["rows"] if x["band"] in ("Critical", "High")]
    print(f"High and Critical that are malicious {_ratio(sum(x['verdict'] == 'malicious' for x in hc), len(hc))}")
    print(f"Medium and above that are malicious {_ratio(r['medium_up_malicious'], r['medium_up_total'])}")
    print(f"Malicious cases ranked Medium or above {_ratio(r['medium_up_malicious'], r['malicious_total'])}")
    print("Top 20 cases:", dict(Counter(x["verdict"] for x in r["rows"][:20])))
    if args.detail:
        for x in hc:
            print("   ", x["band"][:4], round(x["score"], 2), x["rule"], x["n_alerts"], x["labels"],
                  x["title"][:70], "|", x["signatures"].most_common(2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
