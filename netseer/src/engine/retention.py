"""Data retention (CONCEPTS A15): delete sessions some days after their last run, except the ones an admin keeps."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netseer.src.config import get_setting
from netseer.src.database import db
from netseer.src.engine import ingest, live

# CIS Controls v8.1, Safeguard 8.10: "Retain audit logs across enterprise assets for a minimum of 90 days."
MIN_DAYS = 90
SWEEP_S = 3600
# `pending` holds captures nobody has analysed yet, and no upload time is stored to age them by.
_NEVER = (*ingest.ACTIVE_STATUSES, *live.OPEN_STATES, "pending")


def expiry(row: sqlite3.Row, days: int) -> datetime | None:
    """When the session is due for deletion; None if it never is (retention off, kept, busy or not analysed)."""
    if not days or row["kept_at"] or row["status"] in _NEVER:
        return None
    try:
        return datetime.fromisoformat(max(row["created_at"], row["stopped_at"] or "")) + timedelta(days=days)
    except ValueError:                # never delete on a date that cannot be read
        return None


def sweep(conn: sqlite3.Connection, data_dir: Path) -> int:
    """Delete every session past its retention date; returns how many. A failed one is audited and retried next time."""
    deleted = 0
    for (analysis_id,) in conn.execute("SELECT id FROM analyses ORDER BY id").fetchall():
        # read again: deleting a large session takes a while, and an admin may have kept the next one meanwhile
        row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        due = row and expiry(row, int(get_setting(conn, "retention_days")))
        if not due or due > datetime.now(timezone.utc):
            continue
        try:
            ingest.delete_analysis(conn, data_dir, analysis_id)
        except Exception as exc:  # noqa: BLE001 - one bad session must not stop the others
            db.audit(conn, None, "retention_error", f"analysis {analysis_id}: {exc}"[:500])
            continue
        db.audit(conn, None, "analysis_expired", f"{analysis_id}: {row['name']}")
        deleted += 1
    return deleted


def start(db_path: Path, data_dir: Path) -> threading.Thread:
    """Sweep once an hour in a daemon thread. The first sweep waits, so an admin can keep a session after a long shutdown."""
    def loop() -> None:
        while True:
            time.sleep(SWEEP_S)
            try:
                conn = db.connect(db_path)
                try:
                    sweep(conn, data_dir)
                finally:
                    conn.close()
            except Exception:  # noqa: BLE001 - keep sweeping; the failure is logged
                logging.getLogger(__name__).exception("retention sweep failed")
    thread = threading.Thread(target=loop, name="netseer-retention", daemon=True)
    thread.start()
    return thread
