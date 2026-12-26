"""Risk-model evaluation for the report: expert-rank agreement.

Read-only on the database; no scorer changes. Reuses the `BANDS` order from `netseer.src.engine.constants`.

Usage:
  python -m netseer.eval.risk_eval <analysis_id> [--db path] --expert ranks.csv

`--expert` CSV has columns case_id,expert_rank (1 = most urgent); the rank is compared with NetSeer's order
(band in `BANDS` order, Critical first, then score descending) by Spearman rho with average ranks for ties.
"""

from __future__ import annotations

import argparse
import csv
import sqlite3
import sys
from pathlib import Path

from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db
from netseer.src.engine.constants import BANDS


def _average_ranks(values: list[float]) -> list[float]:
    """1-based average rank per value; tied values share the mean of their positions."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i, n = 0, len(values)
    while i < n:
        j = i
        while j + 1 < n and values[order[j + 1]] == values[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    return ranks


def spearman(a: list[float], b: list[float]) -> float:
    """Spearman rank correlation with average ranks for ties (stdlib only)."""
    if len(a) != len(b) or len(a) < 2:
        return 0.0
    ra, rb = _average_ranks(list(a)), _average_ranks(list(b))
    n = len(ra)
    ma, mb = sum(ra) / n, sum(rb) / n
    cov = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    va = sum((x - ma) ** 2 for x in ra)
    vb = sum((y - mb) ** 2 for y in rb)
    return cov / (va * vb) ** 0.5 if va and vb else 0.0


def _netseer_ranks(rows: list[sqlite3.Row]) -> dict[int, float]:
    """NetSeer rank per case id (1 = most urgent): band in BANDS order, then score descending."""
    scored = sorted((r for r in rows if r["band"] in BANDS and r["score"] is not None),
                    key=lambda r: (BANDS.index(r["band"]), -r["score"]))
    ranks: dict[int, float] = {}
    i, n = 0, len(scored)
    while i < n:
        j = i
        key = (scored[i]["band"], scored[i]["score"])
        while j + 1 < n and (scored[j + 1]["band"], scored[j + 1]["score"]) == key:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[scored[k]["id"]] = avg
        i = j + 1
    return ranks


def main(argv: list[str] | None = None) -> int:
    """Print the Spearman agreement between NetSeer's ranking and expert ranks."""
    parser = argparse.ArgumentParser(prog="risk_eval")
    parser.add_argument("analysis_id", type=int)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--expert", type=Path, required=True, help="expert ranks CSV (case_id, expert_rank)")
    args = parser.parse_args(argv)
    conn = db.connect(args.db)
    try:
        rows = conn.execute("SELECT * FROM cases WHERE analysis_id = ?", (args.analysis_id,)).fetchall()
    finally:
        conn.close()

    with open(args.expert, newline="", encoding="utf-8", errors="replace") as fh:
        expert = {int(r["case_id"]): float(r["expert_rank"]) for r in csv.DictReader(fh)}
    ranks = _netseer_ranks(rows)
    netseer_order, expert_order = [], []
    for iid, erank in expert.items():
        if iid in ranks:
            netseer_order.append(ranks[iid])
            expert_order.append(erank)
    rho = spearman(netseer_order, expert_order)
    print(f"Spearman vs expert ranks (n={len(netseer_order)}): {rho:.3f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
