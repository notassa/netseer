"""ACP metrics for the report (Table 4.13).

Usage:
  python -m netseer.eval.acp_metrics <analysis_id> [--db path] [--rerun]
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from netseer.src.config import DEFAULT_DB_PATH
from netseer.src.database import db
from netseer.src.engine.acp import run_acp
from netseer.src.engine.constants import BANDS


def metrics(conn: sqlite3.Connection, analysis_id: int) -> dict:
    """Counts, reduction percentages and band histogram for one analysis."""
    one = lambda sql: conn.execute(sql, (analysis_id,)).fetchone()[0]  # noqa: E731
    n_alerts = one("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?")
    n_groups = one("SELECT COUNT(*) FROM alert_groups WHERE analysis_id = ?")
    n_incidents = one("SELECT COUNT(*) FROM incidents WHERE analysis_id = ?")
    bands = dict(conn.execute("SELECT band, COUNT(*) FROM incidents WHERE analysis_id = ? GROUP BY band", (analysis_id,)))
    return {
        "alerts": n_alerts, "groups": n_groups, "incidents": n_incidents,
        "group_reduction_pct": 100 * (1 - n_groups / n_alerts) if n_alerts else 0.0,
        "incident_reduction_pct": 100 * (1 - n_incidents / n_alerts) if n_alerts else 0.0,
        "bands": {b: bands.get(b, 0) for b in BANDS},
    }


def main(argv: list[str] | None = None) -> int:
    """Print the metrics (optionally re-running ACP 3–6 first to time it)."""
    parser = argparse.ArgumentParser(prog="acp_metrics")
    parser.add_argument("analysis_id", type=int)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--rerun", action="store_true", help="re-run ACP 3–6 and report its time")
    args = parser.parse_args(argv)
    conn = db.connect(args.db)
    try:
        if args.rerun:
            print(f"ACP 3–6 time: {run_acp(conn, args.analysis_id)['seconds']:.2f} s")
        m = metrics(conn, args.analysis_id)
        print(f"Raw alerts: {m['alerts']}")
        print(f"Alert groups: {m['groups']} ({m['group_reduction_pct']:.1f}% fewer than alerts)")
        print(f"Possible incidents: {m['incidents']} ({m['incident_reduction_pct']:.1f}% fewer than alerts)")
        print("Bands: " + ", ".join(f"{b} {n}" for b, n in m["bands"].items()))
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
