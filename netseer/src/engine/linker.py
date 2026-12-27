"""Linker (ACP L1): findings that group alerts sharing one internal address.

A finding links, never merges, cases: it groups high/medium alerts that share
one internal host in one role (source or destination) and one Suricata category
while they stay within `FINDING_WINDOW_H` of the first such alert, and it keeps
only groups with at least `FINDING_MIN_PEERS` different peer addresses. Every
number comes from `rules.py`.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta

from netseer.src.config import analysis_lan
from netseer.src.engine.logger import is_internal, parse_networks
from netseer.src.engine.rules import CHECKSUM_SIDS, FINDING_MIN_PEERS, FINDING_WINDOW_H, PRIORITY_SEVERITY


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _keys(a: sqlite3.Row, internal) -> list[tuple[str, str, str]]:
    """The (role, host, peer) keys an alert can join: target when dest_ip is internal, actor when src_ip is."""
    keys = []
    for role, host, peer in (("target", a["dest_ip"], a["src_ip"]),
                             ("actor", a["src_ip"], a["dest_ip"])):
        if internal(host) and peer and peer != host:
            keys.append((role, host, peer))
    return keys


def run_linker(conn: sqlite3.Connection, analysis_id: int) -> int:
    """Rebuild the analysis's findings and their case links; returns the number of findings."""
    nets = parse_networks(analysis_lan(conn, analysis_id))
    internal = lambda ip: is_internal(ip, nets)  # noqa: E731
    alerts = conn.execute(
        "SELECT id, ts, src_ip, dest_ip, sid, category, priority FROM alerts "
        "WHERE analysis_id = ? AND priority IN (1, 2) AND category IS NOT NULL AND category != '' "
        "ORDER BY ts, id", (analysis_id,)).fetchall()

    window = timedelta(hours=FINDING_WINDOW_H)
    buckets: list[dict] = []
    open_by_key: dict[tuple, dict] = {}
    for a in alerts:
        if a["sid"] in CHECKSUM_SIDS:
            continue
        for role, host, peer in _keys(a, internal):
            key = (role, host, a["category"])
            ts = _ts(a["ts"])
            bucket = open_by_key.get(key)
            if bucket is None or ts - bucket["t0"] > window:
                bucket = {"t0": ts, "role": role, "host": host, "category": a["category"],
                          "members": [], "peers": set(), "sids": set()}
                buckets.append(bucket)
                open_by_key[key] = bucket
            bucket["members"].append(a)
            bucket["peers"].add(peer)
            bucket["sids"].add(a["sid"])

    wanted = {a["id"] for a in alerts}
    alert_case: dict[int, int] = {}      # an alert belongs to exactly one case
    for r in conn.execute(
            "SELECT ig.case_id, j.value FROM case_groups ig JOIN alert_groups g ON g.id = ig.group_id "
            "JOIN json_each(g.alert_ids_json) j WHERE g.analysis_id = ?", (analysis_id,)):
        if r["value"] in wanted:
            alert_case[r["value"]] = r["case_id"]

    conn.execute("BEGIN")
    try:
        kept_ids: list[int] = []
        for b in (b for b in buckets if len(b["peers"]) >= FINDING_MIN_PEERS):
            members = b["members"]
            anchor = min(m["id"] for m in members)
            row = conn.execute(
                "INSERT INTO findings(analysis_id, rule, role, host, category, anchor_alert_id, first_seen, "
                "last_seen, band, n_alerts, n_signatures, n_peers) "
                "VALUES (?, 'shared-host', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(analysis_id, rule, role, host, category, anchor_alert_id) DO UPDATE SET "
                "first_seen = excluded.first_seen, last_seen = excluded.last_seen, band = excluded.band, "
                "n_alerts = excluded.n_alerts, n_signatures = excluded.n_signatures, n_peers = excluded.n_peers "
                "RETURNING id",
                (analysis_id, b["role"], b["host"], b["category"], anchor, members[0]["ts"], members[-1]["ts"],
                 PRIORITY_SEVERITY[min(m["priority"] for m in members)],
                 len(members), len(b["sids"]), len(b["peers"]))).fetchone()
            fid = row["id"]
            kept_ids.append(fid)
            conn.execute("DELETE FROM finding_cases WHERE finding_id = ?", (fid,))
            conn.executemany("INSERT INTO finding_cases(finding_id, case_id) VALUES (?, ?)",
                             [(fid, c) for c in sorted({alert_case[m["id"]] for m in members})])
        if kept_ids:
            conn.execute(f"DELETE FROM findings WHERE analysis_id = ? AND id NOT IN ({','.join('?' * len(kept_ids))})",
                         (analysis_id, *kept_ids))
        else:
            conn.execute("DELETE FROM findings WHERE analysis_id = ?", (analysis_id,))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return len(kept_ids)
