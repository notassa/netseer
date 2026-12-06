"""System metrics for the report (Table 4.13): explanation latency and offline-analysis resource use.

Usage:
  python -m netseer.eval.sys_metrics latency [--db path]
  python -m netseer.eval.sys_metrics run <analysis_id> --workdir <scratch dir>
"""

from __future__ import annotations

import argparse
import resource
import sqlite3
import statistics
import sys
import threading
import time
from pathlib import Path

from netseer.eval import browser_env
from netseer.src.config import DATABASE_DIR, DEFAULT_DB_PATH
from netseer.src.database import db
from netseer.src.engine.ingest import pcap_dir, reset_analysis, run_offline


def llm_latency(conn: sqlite3.Connection) -> dict[str, dict]:
    """Per-model explanation latency (seconds) over timed `interpretations` rows."""
    rows = conn.execute(
        "SELECT model, latency_s FROM interpretations WHERE latency_s IS NOT NULL").fetchall()
    by_model: dict[str, list[float]] = {}
    for model, latency_s in rows:
        by_model.setdefault(model, []).append(latency_s)
    return {
        model: {
            "n": len(v),
            "mean": statistics.mean(v),
            "median": statistics.median(v),
            "min": min(v),
            "max": max(v),
        }
        for model, v in by_model.items()
    }


def read_cpu(stat_text: str) -> tuple[int, int]:
    """(busy, total) jiffies from the first "cpu " line of /proc/stat."""
    line = next(ln for ln in stat_text.splitlines() if ln.startswith("cpu "))
    nums = [int(x) for x in line.split()[1:9]]  # user nice system idle iowait irq softirq steal
    idle = nums[3] + nums[4]                    # idle + iowait
    total = sum(nums)
    return total - idle, total


def read_mem_used_mb(meminfo_text: str) -> float:
    """Used memory in MB from /proc/meminfo: (MemTotal - MemAvailable) kB / 1024."""
    vals = {}
    for line in meminfo_text.splitlines():
        if line.startswith("MemTotal:") or line.startswith("MemAvailable:"):
            key, rest = line.split(":", 1)
            vals[key] = int(rest.split()[0])
    return (vals["MemTotal"] - vals["MemAvailable"]) / 1024


def prepare_workdir(source_db: Path, source_data: Path, workdir: Path, analysis_id: int) -> Path:
    """Copy and clean `source_db` into a scratch `workdir` and symlink one analysis's captures; return the copy's DB path."""
    workdir = workdir.resolve()
    source_data = source_data.resolve()
    if workdir == source_data or source_data in workdir.parents:
        raise ValueError("workdir must not be the source data directory or a subdirectory of it")
    target = workdir / "netseer.db"
    if target.resolve() == source_db.resolve():
        raise ValueError("target database would overwrite the source database")
    workdir.mkdir(parents=True, exist_ok=True)
    browser_env.prepare_copy(source_db, target)

    src_pcap = pcap_dir(source_data, analysis_id)
    dst_pcap = pcap_dir(workdir, analysis_id)
    dst_pcap.mkdir(parents=True, exist_ok=True)
    conn = db.connect(target)
    try:
        files = [r["filename"] for r in conn.execute(
            "SELECT filename FROM analysis_files WHERE analysis_id = ?", (analysis_id,))]
    finally:
        conn.close()
    for filename in files:
        src = src_pcap / filename
        if not src.exists():
            raise ValueError(f"source capture missing: {src}")
        (dst_pcap / filename).symlink_to(src)
    return target


def run_timed(db_path: Path, data_dir: Path, analysis_id: int, interval: float = 1.0) -> dict:
    """Re-run one analysis in a thread, sampling CPU/memory until it ends; never touches the real DB or data dir."""
    db_path = db_path.resolve()
    data_dir = data_dir.resolve()
    if db_path == DEFAULT_DB_PATH.resolve():
        raise ValueError("refusing to run against the real database")
    if data_dir == DATABASE_DIR.resolve():
        raise ValueError("refusing to run against the real data directory")

    conn = db.connect(db_path)
    try:
        reset_analysis(conn, data_dir, analysis_id)
        size_mb = sum(r[0] for r in conn.execute(
            "SELECT size FROM analysis_files WHERE analysis_id = ?", (analysis_id,))) / (2 ** 20)
    finally:
        conn.close()

    busy_prev, total_prev = read_cpu(Path("/proc/stat").read_text())
    mem_peak = read_mem_used_mb(Path("/proc/meminfo").read_text())
    cpu_pcts: list[float] = []

    started = time.monotonic()
    thread = threading.Thread(target=run_offline, args=(db_path, data_dir, analysis_id), daemon=True)
    thread.start()
    try:
        while thread.is_alive():
            time.sleep(interval)
            busy, total = read_cpu(Path("/proc/stat").read_text())
            if total > total_prev:
                cpu_pcts.append(100 * (busy - busy_prev) / (total - total_prev))
            busy_prev, total_prev = busy, total
            mem_peak = max(mem_peak, read_mem_used_mb(Path("/proc/meminfo").read_text()))
    finally:
        thread.join()
    seconds = time.monotonic() - started

    conn = db.connect(db_path)
    try:
        row = conn.execute("SELECT status, error FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    finally:
        conn.close()
    status = row["status"] if row is not None else "failed"
    error = row["error"] if row is not None else "no such analysis"

    return {
        "size_mb": size_mb,
        "seconds": seconds,
        "mb_per_s": size_mb / seconds if seconds else 0.0,
        "cpu_mean_pct": statistics.fmean(cpu_pcts) if cpu_pcts else 0.0,
        "cpu_peak_pct": max(cpu_pcts) if cpu_pcts else 0.0,
        "mem_peak_used_mb": mem_peak,
        "child_maxrss_mb": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024,
        "status": status,
        "error": error,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI: `latency` prints per-model explanation latency; `run` re-times one analysis."""
    parser = argparse.ArgumentParser(prog="sys_metrics")
    sub = parser.add_subparsers(dest="command", required=True)

    lat = sub.add_parser("latency", help="per-model explanation latency")
    lat.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)

    run = sub.add_parser("run", help="re-run one analysis and time it")
    run.add_argument("analysis_id", type=int)
    run.add_argument("--workdir", type=Path, required=True)
    run.add_argument("--source-db", type=Path, default=DEFAULT_DB_PATH)
    run.add_argument("--source-data", type=Path, default=DATABASE_DIR)
    run.add_argument("--interval", type=float, default=1.0)

    args = parser.parse_args(argv)

    if args.command == "latency":
        conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            latencies = llm_latency(conn)
        finally:
            conn.close()
        if not latencies:
            print("No timed explanations.")
            return 0
        for model in sorted(latencies):
            m = latencies[model]
            print(f"{model}: n={m['n']}, mean {m['mean']:.2f} s, median {m['median']:.2f} s, "
                  f"min {m['min']:.2f} s, max {m['max']:.2f} s")
        return 0

    db_path = prepare_workdir(args.source_db, args.source_data, args.workdir, args.analysis_id)
    r = run_timed(db_path, args.workdir, args.analysis_id, args.interval)
    for key in ("size_mb", "seconds", "mb_per_s", "cpu_mean_pct", "cpu_peak_pct",
                "mem_peak_used_mb", "child_maxrss_mb"):
        print(f"{key}: {r[key]:.2f}")
    print(f"status: {r['status']}")
    if r["error"]:
        print(f"error: {r['error']}")
    return 1 if r["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
