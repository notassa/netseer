"""SQLite access: connections in WAL mode and schema initialisation."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def utcnow() -> str:
    """Current UTC time as an ISO-8601 string with seconds precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a connection with WAL, foreign keys and dict-like rows."""
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db(db_path: str | Path) -> None:
    """Create the database file and all tables if they do not exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        _migrate(conn)
        conn.executescript(SCHEMA_PATH.read_text())
    finally:
        conn.close()


ADDED_COLUMNS = [("audit_log", "ip"), ("audit_log", "mac"), ("sessions", "expires_at"), ("analyses", "note"),
                 ("devices", "profile_json")]


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring databases from earlier builds up to the current schema (before its index script runs)."""
    for table, col in ADDED_COLUMNS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if cols and col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT")
    if "hour" in {r[1] for r in conn.execute("PRAGMA table_info(packet_stats)")}:
        conn.execute("ALTER TABLE packet_stats RENAME COLUMN hour TO minute")   # 'HH:00' values stay valid
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "api_keys" in tables:
        conn.execute("DELETE FROM api_keys WHERE name = 'cloud_llm'")           # per-provider keys replace the shared one
    if "settings" in tables:
        conn.execute("DELETE FROM settings WHERE key = 'cloud_url'")
    if "incidents" in tables and "cases" not in tables:
        conn.execute("DROP INDEX IF EXISTS idx_incidents_analysis")
        conn.execute("DROP INDEX IF EXISTS idx_incident_groups_incident")
        conn.execute("DROP INDEX IF EXISTS idx_interpretations_incident")
        conn.execute("ALTER TABLE incidents RENAME TO cases")                  # RENAME TO updates foreign keys (SQLite 3.45)
        conn.execute("ALTER TABLE incident_groups RENAME TO case_groups")
        conn.execute("ALTER TABLE case_groups RENAME COLUMN incident_id TO case_id")
        conn.execute("ALTER TABLE interpretations RENAME COLUMN incident_id TO case_id")
    icols = {r[1] for r in conn.execute("PRAGMA table_info(interpretations)")}
    if "intent" in icols and "analysis_id" not in icols:
        _rebuild_interpretations(conn)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(cases)")}
    if {"id", "rule", "title", "dest_ips_json", "factors_json"} <= cols:
        from netseer.src.engine.contextor import r2_title
        from netseer.src.engine.scorer import RULE_WHY
        old_why = "R2: one source → 5 or more destinations (sweep/scan)"
        conn.create_function("r2_title", 1, lambda n: r2_title(int(n)))
        conn.execute(
            """
            UPDATE cases SET
              title = CASE
                WHEN title LIKE 'Sweep from %' AND instr(',' || rule || ',', ',R2,') > 0
                     AND json_valid(dest_ips_json)
                THEN CASE WHEN json_type(dest_ips_json) = 'array'
                          THEN r2_title(json_array_length(dest_ips_json)) ELSE title END
                ELSE title END,
              factors_json = CASE
                WHEN (rule = 'R2' OR rule LIKE 'R2,%') AND json_valid(factors_json)
                THEN CASE WHEN json_type(factors_json, '$.L3.why') = 'text'
                               AND json_extract(factors_json, '$.L3.why') = :old_why
                          THEN json_set(factors_json, '$.L3.why', :new_why) ELSE factors_json END
                ELSE factors_json END
            WHERE (title LIKE 'Sweep from %' AND instr(',' || rule || ',', ',R2,') > 0
                   AND CASE WHEN json_valid(dest_ips_json) THEN json_type(dest_ips_json) END = 'array')
               OR ((rule = 'R2' OR rule LIKE 'R2,%')
                   AND CASE WHEN json_valid(factors_json) THEN json_extract(factors_json, '$.L3.why') END = :old_why)
            """,
            {"old_why": old_why, "new_why": RULE_WHY["R2"]},
        )
    if {"id", "title", "rule"} <= cols \
            and {"case_id", "group_id"} <= {r[1] for r in conn.execute("PRAGMA table_info(case_groups)")} \
            and {"id", "sid", "proto", "dest_port"} <= {r[1] for r in conn.execute("PRAGMA table_info(alert_groups)")}:
        from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE, is_ssdp_discovery_alert
        conn.create_function("is_ssdp_discovery", 3, is_ssdp_discovery_alert)
        conn.execute(
            "UPDATE cases SET title = :new WHERE rule = 'single' AND title LIKE :prefix || '%' "
            "AND (SELECT COUNT(*) FROM case_groups cg WHERE cg.case_id = cases.id) = 1 "
            "AND EXISTS (SELECT 1 FROM case_groups cg JOIN alert_groups g ON g.id = cg.group_id "
            "WHERE cg.case_id = cases.id AND is_ssdp_discovery(g.sid, g.proto, g.dest_port))",
            {"new": SSDP_DISCOVERY_TITLE, "prefix": "ET DOS Possible SSDP Amplification Scan in Progress"},
        )


def _rebuild_interpretations(conn: sqlite3.Connection) -> None:
    """Rebuild interpretations with a nullable case_id and a new analysis_id column (single-table ownership).

    Legacy 'summarise_analysis' rows were owned by their anchor case; they move to that case's analysis
    (clearing case_id) so deleting or rebuilding a case no longer drops the summary. Runs atomically with
    foreign keys ON: nothing references interpretations, so the table can be swapped in place.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        if any(r[1] == "analysis_id" for r in conn.execute("PRAGMA table_info(interpretations)")):
            conn.execute("COMMIT")
            return
        conn.execute(
            "CREATE TABLE interpretations_new ("
            "id INTEGER PRIMARY KEY,"
            "case_id INTEGER REFERENCES cases(id) ON DELETE CASCADE,"
            "analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,"
            "intent TEXT NOT NULL,"
            "model TEXT NOT NULL,"
            "evidence_hash TEXT NOT NULL,"
            "output_json TEXT,"
            "verification_json TEXT,"
            "created_at TEXT NOT NULL,"
            "latency_s REAL,"
            "CHECK ((case_id IS NULL) != (analysis_id IS NULL)),"
            "CHECK ((intent = 'summarise_analysis') = (analysis_id IS NOT NULL)))")
        conn.execute(
            "INSERT INTO interpretations_new (id, case_id, analysis_id, intent, model, evidence_hash, "
            "output_json, verification_json, created_at, latency_s) "
            "SELECT id, "
            "CASE WHEN intent = 'summarise_analysis' THEN NULL ELSE case_id END, "
            "CASE WHEN intent = 'summarise_analysis' "
            "THEN (SELECT analysis_id FROM cases WHERE cases.id = interpretations.case_id) ELSE NULL END, "
            "intent, model, evidence_hash, output_json, verification_json, created_at, latency_s "
            "FROM interpretations")
        conn.execute("DROP TABLE interpretations")
        conn.execute("ALTER TABLE interpretations_new RENAME TO interpretations")
        conn.execute("CREATE INDEX idx_interpretations_case ON interpretations(case_id, intent, evidence_hash)")
        conn.execute("CREATE INDEX idx_interpretations_analysis ON interpretations(analysis_id, intent, evidence_hash)")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def audit(conn: sqlite3.Connection, user_id: int | None, action: str, detail: str = "",
          ip: str | None = None, mac: str | None = None) -> None:
    """Append an entry to the audit log (CONCEPTS A9); ip/mac identify the client for account events."""
    conn.execute(
        "INSERT INTO audit_log(ts, user_id, action, detail, ip, mac) VALUES (?, ?, ?, ?, ?, ?)",
        (utcnow(), user_id, action, detail, ip, mac),
    )
