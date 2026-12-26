"""Contextor (ACP 3-5, CONCEPTS A4): alerts → alert groups → cases.

A case is one source/destination address pair; it takes alerts while
`ts - first alert ts <= CASE_WINDOW_H`. Within a case, alerts aggregate one group
per (src_ip, dest_ip, sid, proto, dest_port). A host with at least MIN_RULES
distinct sids and MIN_TACTICS distinct tactics on priority 1-2 alerts inside
TACTIC_WINDOW_H is flagged (multi-tactic); the flag never merges cases. Checksum
alerts are left out of groups, cases and scoring but stay in `alerts`.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Iterable

from netseer.src.config import analysis_lan
from netseer.src.engine.constants import MITRE_TACTICS
from netseer.src.engine.logger import is_internal, parse_networks
from netseer.src.engine.rules import (CASE_WINDOW_H, CHECKSUM_SIDS, MIN_RULES, MIN_TACTICS,
                                      SSDP_DEST_PORT, SSDP_SID, TACTIC_WINDOW_H)

SSDP_DISCOVERY_TITLE = "SSDP discovery requests observed"


@dataclass
class Group:
    """One alert group (ACP 3): a single (src, dest, sid, proto, dest_port) inside one case."""

    src_ip: str | None
    dest_ip: str | None
    sid: int | None
    proto: str | None
    dest_port: int | None
    signature: str | None
    classtype: str | None
    first_seen: str
    last_seen: str
    t0: datetime
    t1: datetime
    alert_ids: list[int] = field(default_factory=list)
    max_priority: int | None = None
    tactics: list[str] = field(default_factory=list)       # in order of first appearance
    techniques: set[str] = field(default_factory=set)
    directions: Counter = field(default_factory=Counter)
    id: int | None = None

    def add(self, a: sqlite3.Row) -> None:
        """Fold one alert (already in this group's case) into the group."""
        self.last_seen, self.t1 = a["ts"], _ts(a["ts"])
        self.alert_ids.append(a["id"])
        if a["priority"] is not None:
            self.max_priority = a["priority"] if self.max_priority is None else min(self.max_priority, a["priority"])
        for tactic in (a["mitre_tactic"] or "").split(","):
            if tactic and tactic not in self.tactics:
                self.tactics.append(tactic)
        self.techniques.update(t for t in (a["mitre_technique"] or "").split(",") if t)
        if a["direction"]:
            self.directions[a["direction"]] += 1


@dataclass
class Case:
    """One case (ACP 4): the same (src_ip, dest_ip) pair within CASE_WINDOW_H of its first alert."""

    src_ip: str | None
    dest_ip: str | None
    t0: datetime
    groups: dict[tuple, Group] = field(default_factory=dict)

    def add(self, a: sqlite3.Row) -> None:
        key = (a["src_ip"], a["dest_ip"], a["sid"], a["proto"], a["dest_port"])
        group = self.groups.get(key)
        if group is None:
            ts = _ts(a["ts"])
            group = Group(a["src_ip"], a["dest_ip"], a["sid"], a["proto"], a["dest_port"],
                          a["signature"], a["classtype"], a["ts"], a["ts"], ts, ts)
            self.groups[key] = group
        group.add(a)


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _build_cases(alerts: Iterable[sqlite3.Row]) -> list[Case]:
    """Split non-checksum alerts (ordered by ts, id) into directional (src, dest) cases."""
    window = timedelta(hours=CASE_WINDOW_H)
    cases: list[Case] = []
    open_by_key: dict[tuple, Case] = {}
    for a in alerts:
        if a["sid"] in CHECKSUM_SIDS:
            continue
        key = (a["src_ip"], a["dest_ip"])
        ts = _ts(a["ts"])
        case = open_by_key.get(key)
        if case is None or ts - case.t0 > window:
            case = Case(key[0], key[1], ts)
            cases.append(case)
            open_by_key[key] = case
        case.add(a)
    return cases


def multi_tactic_flags(alerts: Iterable[sqlite3.Row],
                       internal: Callable[[str | None], bool]) -> list[dict]:
    """Flag records, one per internal host, for the first qualifying multi-tactic window.

    Counts only priority 1 or 2 alerts (checksum alerts left out). A window of at most
    TACTIC_WINDOW_H holding >= MIN_RULES distinct sids and >= MIN_TACTICS distinct tactics
    flags the host; tactic order does not matter. Two pointers keep it near-linear.
    """
    by_host: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for a in alerts:
        if a["sid"] in CHECKSUM_SIDS or a["priority"] not in (1, 2):
            continue
        for ip in {a["src_ip"], a["dest_ip"]}:
            if internal(ip):
                by_host[ip].append(a)
    flags: list[dict] = []
    for host in sorted(by_host):
        flag = _first_flag(by_host[host], host)
        if flag is not None:
            flags.append(flag)
    return flags


def _first_flag(rows: list[sqlite3.Row], host: str) -> dict | None:
    """First window (earliest last_seen) of at most TACTIC_WINDOW_H that qualifies, or None."""
    sids: Counter = Counter()
    tactics: Counter = Counter()
    window = timedelta(hours=TACTIC_WINDOW_H)
    left = 0

    def remove(a: sqlite3.Row) -> None:
        sids[a["sid"]] -= 1
        if sids[a["sid"]] == 0:
            del sids[a["sid"]]
        for t in (a["mitre_tactic"] or "").split(","):
            if t:
                tactics[t] -= 1
                if tactics[t] == 0:
                    del tactics[t]

    for right, a in enumerate(rows):
        sids[a["sid"]] += 1
        for t in (a["mitre_tactic"] or "").split(","):
            if t:
                tactics[t] += 1
        while _ts(rows[right]["ts"]) - _ts(rows[left]["ts"]) > window:
            remove(rows[left])
            left += 1
        if len(sids) >= MIN_RULES and len(tactics) >= MIN_TACTICS:
            members = rows[left:right + 1]
            first_by_sid: dict[int, int] = {}
            for m in members:
                first_by_sid.setdefault(m["sid"], m["id"])
            return {
                "host": host,
                "first_seen": members[0]["ts"],
                "last_seen": members[-1]["ts"],
                "n_alerts": len(members),
                "sids": list(first_by_sid),
                "tactics": sorted({t for m in members for t in (m["mitre_tactic"] or "").split(",") if t}),
                "alerts": list(first_by_sid.values()),
            }
    return None


def checksum_left_out(conn: sqlite3.Connection, analysis_id: int) -> int:
    """Number of alerts in the analysis whose sid is in CHECKSUM_SIDS (left out of cases)."""
    row = conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ? AND sid >= ? AND sid <= ?",
                       (analysis_id, CHECKSUM_SIDS.start, CHECKSUM_SIDS.stop - 1)).fetchone()
    return row[0]


def is_ssdp_discovery_alert(sid: int | None, proto: str | None, dest_port: int | None) -> bool:
    """True for the known SSDP discovery signature (ET Open SID 2019102) on UDP 1900."""
    return sid == SSDP_SID and (proto or "").upper() == "UDP" and dest_port == SSDP_DEST_PORT


def _title(case: Case) -> str:
    """Most frequent signature by alert count (tie: earliest first alert), or the SSDP title."""
    members = list(case.groups.values())
    if len(members) == 1 and is_ssdp_discovery_alert(members[0].sid, members[0].proto, members[0].dest_port):
        return SSDP_DISCOVERY_TITLE
    count: Counter = Counter()
    first: dict[str, str] = {}
    for g in members:
        sig = g.signature or f"SID {g.sid}"
        count[sig] += len(g.alert_ids)
        if sig not in first or g.first_seen < first[sig]:
            first[sig] = g.first_seen
    top = min(count, key=lambda s: (-count[s], first[s]))
    if case.src_ip is None and case.dest_ip is None:
        return f"{top} (no addresses)"
    return f"{top}: {case.src_ip or 'unknown'} → {case.dest_ip or 'unknown'}"


def _evidence(rules: list[str], members: list[Group], internal: Callable[[str | None], bool],
              links: list[dict], multi_tactic: list[dict]) -> dict:
    """ACP 5 case context, read by the Cases page."""
    sigs: Counter = Counter()
    classtypes: Counter = Counter()
    directions: Counter = Counter()
    ports: Counter = Counter()
    tactics: list[str] = []
    techniques: set[str] = set()
    for g in sorted(members, key=lambda g: g.t0):
        n = len(g.alert_ids)
        sigs[(g.sid, g.signature)] += n
        classtypes[g.classtype or "unknown"] += n
        directions.update(g.directions)
        if g.dest_port is not None:
            ports[g.dest_port] += n
        tactics += [t for t in g.tactics if t not in tactics]
        techniques |= g.techniques
    hosts = sorted({h for g in members for h in (g.src_ip, g.dest_ip) if internal(h)})
    return {
        "rules": rules,
        "groups": len(members),
        "signatures": [{"sid": s, "signature": name, "alerts": n} for (s, name), n in sigs.most_common(10)],
        "classtypes": dict(classtypes.most_common()),
        "tactics": [{"id": t, "name": MITRE_TACTICS.get(t, t)} for t in tactics],
        "techniques": sorted(techniques),
        "directions": dict(directions.most_common()),
        "dest_ports": [p for p, _ in ports.most_common(10)],
        "internal_hosts": hosts,
        "links": links,
        "multi_tactic": multi_tactic,
    }


def run_contextor(conn: sqlite3.Connection, analysis_id: int) -> tuple[int, int]:
    """Rebuild the analysis's alert groups and cases; returns (n_groups, n_cases)."""
    nets = parse_networks(analysis_lan(conn, analysis_id))
    internal = lambda ip: is_internal(ip, nets)  # noqa: E731
    alerts = conn.execute(
        "SELECT id, ts, src_ip, dest_ip, sid, proto, dest_port, signature, classtype, priority, mitre_tactic, "
        "mitre_technique, direction FROM alerts WHERE analysis_id = ? ORDER BY ts, id", (analysis_id,)).fetchall()
    cases = _build_cases(alerts)
    flags = multi_tactic_flags(alerts, internal)
    flagged = {f["host"] for f in flags}

    # A case keeps its id while its first alert stays the same: live sessions rebuild ACP every interval.
    old = dict(conn.execute(
        "SELECT MIN(j.value), ig.case_id FROM case_groups ig JOIN alert_groups g ON g.id = ig.group_id "
        "JOIN json_each(g.alert_ids_json) j WHERE g.analysis_id = ? GROUP BY ig.case_id", (analysis_id,)).fetchall())
    conn.execute("BEGIN")
    try:
        conn.execute("DELETE FROM alert_groups WHERE analysis_id = ?", (analysis_id,))
        for g in (g for case in cases for g in sorted(case.groups.values(), key=lambda g: g.t0)):
            g.id = conn.execute(
                "INSERT INTO alert_groups(analysis_id, src_ip, dest_ip, sid, signature, classtype, proto, dest_port, "
                "first_seen, last_seen, count, max_priority, rep_alert_id, alert_ids_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (analysis_id, g.src_ip, g.dest_ip, g.sid, g.signature, g.classtype, g.proto, g.dest_port,
                 g.first_seen, g.last_seen, len(g.alert_ids), g.max_priority, g.alert_ids[0],
                 json.dumps(g.alert_ids))).lastrowid
        kept: list[int] = []
        for case in cases:
            members = sorted(case.groups.values(), key=lambda g: g.t0)
            first_seen, last_seen = min(g.first_seen for g in members), max(g.last_seen for g in members)
            rules = "pair,multi-tactic" if (case.src_ip in flagged or case.dest_ip in flagged) else "pair"
            links = [{"rule": "pair", "group_ids": [g.id for g in members],
                      "first_seen": first_seen, "last_seen": last_seen,
                      "scope": {"source": case.src_ip, "destination": case.dest_ip}}]
            multi_tactic = [f for f in flags if f["host"] in (case.src_ip, case.dest_ip)]
            values = (_title(case), rules,
                      json.dumps(sorted({g.src_ip for g in members if g.src_ip})),
                      json.dumps(sorted({g.dest_ip for g in members if g.dest_ip})),
                      first_seen, last_seen,
                      sum(len(g.alert_ids) for g in members),
                      json.dumps(_evidence(rules.split(","), members, internal, links, multi_tactic)))
            case_id = old.pop(min(a for g in members for a in g.alert_ids), None)
            if case_id is None:
                case_id = conn.execute(
                    "INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, "
                    "last_seen, n_alerts, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (analysis_id, *values)).lastrowid
            else:
                conn.execute("UPDATE cases SET title = ?, rule = ?, src_ips_json = ?, dest_ips_json = ?, "
                             "first_seen = ?, last_seen = ?, n_alerts = ?, evidence_json = ? WHERE id = ?",
                             (*values, case_id))
            kept.append(case_id)
            conn.executemany("INSERT INTO case_groups(case_id, group_id) VALUES (?, ?)",
                             [(case_id, g.id) for g in members])
        conn.execute(f"DELETE FROM cases WHERE analysis_id = ? AND id NOT IN ({','.join('?' * len(kept))})",
                     (analysis_id, *kept))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return sum(len(case.groups) for case in cases), len(cases)
