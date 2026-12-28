"""Scorer (ACP 6, CONCEPTS A5): alert score, case band and score, device risk.

Every number comes from `rules.py` (with its source). The pure functions below
are the model; `score_cases` and `roll_up` apply them to an analysis and store
the results (`cases.*`, `devices.risk`).
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

from netseer.src.engine.constants import BANDS
from netseer.src.engine.contextor import multi_tactic_flags
from netseer.src.engine.rules import (CHECKSUM_SIDS, FLAG_SCORE, LOOKBACK_DAYS, MAX_ALERTS,
                                      PRIORITY_SEVERITY, RANK_POWER, RISK_LEVELS, SEVERITY_SCORE)

MODEL_VERSION = "A5-2.2"       # CONCEPTS A5 risk model; bump when A5 rules change
# Sum of the rank weights over the alert cap, as Kibana's getRiemannZetaValue does (E2): all-100 scores give 100.
_DENOM = sum(1 / k ** RANK_POWER for k in range(1, MAX_ALERTS + 1))


# --- the model (pure functions) -------------------------------------------------------------------------------

def alert_score(priority: int | None) -> tuple[str, int] | None:
    """Severity name and score (0-100) for a Suricata priority; None for priority 4 or missing."""
    severity = PRIORITY_SEVERITY.get(priority)
    if severity is None:
        return None
    return severity, SEVERITY_SCORE[severity]


def device_risk(scores: Iterable[float]) -> float:
    """Rank-damped device risk 0-100: sum(s/k^1.5) / sum(1/k^1.5), highest score first."""
    ordered = sorted(scores, reverse=True)[:MAX_ALERTS]
    if not ordered:
        return 0.0
    return sum(s / k ** RANK_POWER for k, s in enumerate(ordered, 1)) / _DENOM


def risk_level(percent: float) -> str:
    """Device risk level (OCSF names): Info < 20, Low 20-40, Medium 40-70, High 70-90, Critical > 90."""
    low, medium, high, critical = RISK_LEVELS
    if percent < low:
        return "Info"
    if percent < medium:
        return "Low"
    if percent < high:
        return "Medium"
    if percent <= critical:
        return "High"
    return "Critical"


# --- applying it to an analysis ------------------------------------------------------------------------------

def _devices(conn: sqlite3.Connection, analysis_id: int) -> dict[str, sqlite3.Row]:
    return {r["ip"]: r for r in conn.execute("SELECT * FROM devices WHERE analysis_id = ?", (analysis_id,))}


def _case_alerts(conn: sqlite3.Connection, analysis_id: int) -> dict[int, list[sqlite3.Row]]:
    rows = conn.execute(
        "SELECT ig.case_id, a.id, a.ts, a.sid, a.signature, a.priority FROM case_groups ig "
        "JOIN alert_groups g ON g.id = ig.group_id JOIN json_each(g.alert_ids_json) j "
        "JOIN alerts a ON a.id = j.value WHERE g.analysis_id = ?", (analysis_id,))
    out: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for r in rows:
        out[r["case_id"]].append(r)
    return out


def _deciding_alert(members: list[sqlite3.Row]) -> sqlite3.Row:
    """The lowest-priority scored alert (tie: earliest ts, then id); the first alert for an all-unscored case."""
    scored = [a for a in members if a["priority"] in (1, 2, 3)]
    if scored:
        return min(scored, key=lambda a: (a["priority"], a["ts"], a["id"]))
    return min(members, key=lambda a: (a["ts"], a["id"]))


def score_cases(conn: sqlite3.Connection, analysis_id: int) -> int:
    """Store each case's band, score and factor breakdown; returns the count."""
    alerts = _case_alerts(conn, analysis_id)
    updates = []
    for inc in conn.execute("SELECT * FROM cases WHERE analysis_id = ?", (analysis_id,)):
        members = alerts[inc["id"]]
        deciding = _deciding_alert(members)
        scored = alert_score(deciding["priority"])
        if scored is None:
            severity, score, band = None, None, "Note"
        else:
            severity, score = scored
            band = severity
        factors = {
            "model_version": MODEL_VERSION,
            "deciding_alert": {"id": deciding["id"], "sid": deciding["sid"],
                               "signature": deciding["signature"], "priority": deciding["priority"]},
            "severity": severity,
            "score": score,
            "rules": inc["rule"].split(","),
        }
        updates.append((band, score, json.dumps(factors), inc["id"]))
    conn.execute("BEGIN")
    conn.executemany("UPDATE cases SET band = ?, score = ?, factors_json = ?, likelihood = NULL, impact = NULL "
                     "WHERE id = ?", updates)
    conn.execute("COMMIT")
    return len(updates)


def analysis_end(conn: sqlite3.Connection, analysis_id: int) -> datetime:
    """Age reference (A5.4): the last alert for an offline analysis, now for a live one."""
    row = conn.execute("SELECT a.mode, (SELECT MAX(ts) FROM alerts WHERE analysis_id = a.id) AS last "
                       "FROM analyses a WHERE a.id = ?", (analysis_id,)).fetchone()
    if row is None or row["mode"] == "live" or not row["last"]:
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(row["last"])


def _lookback_start(conn: sqlite3.Connection, analysis_id: int) -> str:
    """ISO timestamp where the device-risk look-back begins."""
    return (analysis_end(conn, analysis_id) - timedelta(days=LOOKBACK_DAYS)).isoformat()


def roll_up(conn: sqlite3.Connection, analysis_id: int) -> None:
    """Store each device's risk (0-1): rank-damped over one score per Suricata rule (its highest) in the
    look-back, plus a flag score."""
    devices = _devices(conn, analysis_id)
    start = _lookback_start(conn, analysis_id)
    rows = conn.execute(
        "SELECT id, ts, src_ip, dest_ip, sid, priority, mitre_tactic FROM alerts "
        "WHERE analysis_id = ? AND ts >= ? ORDER BY ts, id",
        (analysis_id, start)).fetchall()
    rows = [r for r in rows if r["sid"] not in CHECKSUM_SIDS]
    internal = lambda ip: ip in devices  # noqa: E731

    scores: dict[str, dict[int, int]] = defaultdict(dict)
    for a in rows:
        scored = alert_score(a["priority"])
        if scored is None:
            continue
        for ip in {a["src_ip"], a["dest_ip"]}:
            if ip in devices:
                scores[ip][a["sid"]] = max(scored[1], scores[ip].get(a["sid"], 0))
    flagged = {f["host"] for f in multi_tactic_flags(rows, internal)}

    updates = []
    for ip, d in devices.items():
        vals = list(scores[ip].values()) + ([FLAG_SCORE] if ip in flagged else [])
        updates.append((device_risk(vals) / 100.0, d["id"]))
    conn.execute("BEGIN")
    conn.executemany("UPDATE devices SET risk = ? WHERE id = ?", updates)
    conn.execute("COMMIT")


def device_alert_counts(conn: sqlite3.Connection, analysis_id: int) -> dict[str, tuple[int, int]]:
    """ip -> (scored alerts, different rules) in the look-back, read from the alert groups."""
    start = _lookback_start(conn, analysis_id)
    half = ("SELECT {ip} AS ip, sid, count AS n FROM alert_groups WHERE analysis_id = ? "
            "AND max_priority IN (1,2,3) AND last_seen >= ?{extra}")
    sql = ("SELECT ip, SUM(n), COUNT(DISTINCT sid) FROM ("
           + half.format(ip="src_ip", extra="") + " UNION ALL "
           + half.format(ip="dest_ip", extra=" AND dest_ip IS NOT src_ip")
           + ") WHERE ip IS NOT NULL GROUP BY ip")      # a group straddling the start is counted whole
    return {ip: (n, m) for ip, n, m in conn.execute(sql, (analysis_id, start, analysis_id, start))}


def risk_note(counts: tuple[int, int] | None) -> str:
    """'5,420 alerts from 413 rules' (singular for 1); empty when there are no scored alerts."""
    if not counts or not counts[0]:
        return ""
    n, m = counts
    return f"{n:,} alert{'s' * (n != 1)} from {m:,} rule{'s' * (m != 1)}"


def device_levels(conn: sqlite3.Connection, analysis_id: int) -> dict[str, str]:
    """Risk band of every device, from its stored risk (0-1)."""
    return {r["ip"]: risk_level(r["risk"] * 100)
            for r in conn.execute("SELECT ip, risk FROM devices WHERE analysis_id = ?", (analysis_id,))}


def device_bands(conn: sqlite3.Connection, analysis_id: int) -> dict[str, str]:
    """Device colour (A5.4): the worst band among the non-Note cases involving each IP; absent if none."""
    out: dict[str, str] = {}
    for inc in conn.execute("SELECT band, src_ips_json, dest_ips_json FROM cases WHERE analysis_id = ? "
                            "AND band IS NOT NULL AND band != 'Note'", (analysis_id,)):
        for ip in set(json.loads(inc["src_ips_json"])) | set(json.loads(inc["dest_ips_json"])):
            if ip not in out or BANDS.index(inc["band"]) < BANDS.index(out[ip]):
                out[ip] = inc["band"]
    return out
