"""Operational retrieval for the report-first K1 candidate (offline only).

Extracts typed observations (flow, dns, http) from one Suricata EVE snapshot that corroborate the
representative alert of each mandatory alert group of a case, and verifies each anchor alert against the same
file. Every observation is a small typed fact (times, packet counts, an HTTP status or a DNS rcode, and the
transaction id) — never event payloads, headers, URLs, DNS names or raw text.

Offline candidate only: it reads the database (the caller owns the transaction), never writes, changes no
schema and does not activate the app. The caller must supply a single-run snapshot — the same EVE file cannot
attest a Suricata restart boundary, because flow windows and transaction ids only hold within one continuous
run.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_GROUPS = 5           # first-5 mandatory groups, matching prompt_maker.MAX_GROUPS
MAX_ITEMS = 5            # per-anchor buffering cap (distinct observations)
MAX_OBSERVATIONS = 5     # global exported observations cap

_TCP_UDP = frozenset({"TCP", "UDP"})
DNS_RCODES = frozenset({"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "NOTIMP"})
_OBS_TYPES = frozenset({"flow", "dns", "http"})


def _parse_aware(value: Any) -> datetime | None:
    """An ISO-8601 timestamp as an aware UTC datetime (fraction preserved); None when naive or invalid."""
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _canonical_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= 65535 else None


def _flow_id(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value >= 0 else None


def _endpoints(src_ip: str, src_port: int, dest_ip: str, dest_port: int) -> tuple:
    a, b = (src_ip, src_port), (dest_ip, dest_port)
    return (a, b) if a <= b else (b, a)


def _flow_key(flow_id: int, proto: str, src_ip: str, src_port: int, dest_ip: str, dest_port: int) -> tuple:
    return (flow_id, proto, _endpoints(src_ip, src_port, dest_ip, dest_port))


def _identity(obs: dict) -> tuple:
    """Full observation identity for dedup: flow, transaction, time and typed fields."""
    return (obs["type"], obs["flow_key"], obs["tx_id"], obs["timestamp"],
            json.dumps(obs["data"], sort_keys=True))


def _anchor_from_alert(raw_json: str) -> dict | None:
    """Parse one alert's raw EVE JSON into an anchor, or None when it is not a usable anchor."""
    try:
        ev = json.loads(raw_json)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("event_type") != "alert":
        return None
    flow_id = _flow_id(ev.get("flow_id"))
    proto = ev.get("proto")
    src_ip = _canonical_ip(ev.get("src_ip"))
    dest_ip = _canonical_ip(ev.get("dest_ip"))
    src_port = _port(ev.get("src_port"))
    dest_port = _port(ev.get("dest_port"))
    ts = _parse_aware(ev.get("timestamp"))
    if flow_id is None or not isinstance(proto, str) or proto not in _TCP_UDP \
            or not src_ip or not dest_ip or src_port is None or dest_port is None or ts is None:
        return None
    return {"flow_id": flow_id, "proto": proto, "src_ip": src_ip, "dest_ip": dest_ip,
            "src_port": src_port, "dest_port": dest_port, "ts": ts, "tx_id": _nonneg_int(ev.get("tx_id")),
            "raw": raw_json}


def _group_anchor(conn: sqlite3.Connection, group: sqlite3.Row, analysis_id: int, cutoff: datetime) -> dict:
    """One mandatory group's representative alert as a usable anchor, or a dict with an explicit status."""
    anchor = {"group_id": group["id"], "sid": group["sid"], "alert_id": None, "parsed": None,
              "status": None, "verified": False, "occurrences": 0, "line": None}
    rep_id = group["rep_alert_id"]
    if rep_id is None:
        anchor["status"] = "group has no representative alert"
        return anchor
    alert = conn.execute("SELECT raw_json FROM alerts WHERE id = ? AND analysis_id = ?",
                         (rep_id, analysis_id)).fetchone()
    if alert is None:
        anchor["status"] = f"representative alert {rep_id} is missing or not in this analysis"
        return anchor
    try:
        ids = json.loads(group["alert_ids_json"] or "[]")
    except ValueError:
        ids = None
    if not isinstance(ids, list) or rep_id not in ids:
        anchor["status"] = f"representative alert {rep_id} is not a member of group {group['id']}"
        return anchor
    parsed = _anchor_from_alert(alert["raw_json"])
    if parsed is None:
        anchor["status"] = "alert raw JSON is not a usable EVE alert (numeric flow_id, TCP/UDP, complete IPs/ports)"
        return anchor
    if parsed["ts"] > cutoff:
        anchor["status"] = "alert timestamp is after the case last_seen cutoff"
        return anchor
    anchor["alert_id"] = rep_id
    anchor["parsed"] = parsed
    anchor["status"] = "usable"
    return anchor


def _record_key(ev: Any) -> tuple | None:
    """Validated event type, flow key and ordered endpoints, or None."""
    if not isinstance(ev, dict):
        return None
    etype = ev.get("event_type")
    if not isinstance(etype, str) or etype not in _OBS_TYPES:
        return None
    proto = ev.get("proto")
    if not isinstance(proto, str) or proto not in _TCP_UDP:
        return None
    flow_id = _flow_id(ev.get("flow_id"))
    if flow_id is None:
        return None
    src_ip = _canonical_ip(ev.get("src_ip"))
    dest_ip = _canonical_ip(ev.get("dest_ip"))
    src_port = _port(ev.get("src_port"))
    dest_port = _port(ev.get("dest_port"))
    if not src_ip or not dest_ip or src_port is None or dest_port is None:
        return None
    return (etype, _flow_key(flow_id, proto, src_ip, src_port, dest_ip, dest_port),
            src_ip, src_port, dest_ip, dest_port)


def _observe(ev: dict, etype: str, anchor: dict, src_ip: str, src_port: int, dest_ip: str, dest_port: int,
             line: int, cutoff: datetime) -> dict | None:
    """One typed observation for an anchor, or None when the record does not qualify."""
    ordered = (src_ip == anchor["src_ip"] and dest_ip == anchor["dest_ip"]
               and src_port == anchor["src_port"] and dest_port == anchor["dest_port"])
    reverse = (src_ip == anchor["dest_ip"] and dest_ip == anchor["src_ip"]
               and src_port == anchor["dest_port"] and dest_port == anchor["src_port"])
    if not (ordered or reverse):
        return None
    if etype == "flow":
        flow = ev.get("flow")
        if not isinstance(flow, dict):
            return None
        start = _parse_aware(flow.get("start"))
        end = _parse_aware(flow.get("end"))
        pkts_ts = _nonneg_int(flow.get("pkts_toserver"))
        pkts_tc = _nonneg_int(flow.get("pkts_toclient"))
        if start is None or end is None or pkts_ts is None or pkts_tc is None:
            return None
        # The flow's own end decides the observation time; the record's flush timestamp is ignored.
        if not (start <= anchor["ts"] <= end) or end > cutoff:
            return None
        if reverse:
            pkts_ts, pkts_tc = pkts_tc, pkts_ts
        return {"type": "flow", "timestamp": _iso(end), "line": line, "flow_id": anchor["flow_id"], "tx_id": None,
                "data": {"start": _iso(start), "end": _iso(end),
                         "packets_from_alert_source": pkts_ts,
                         "packets_from_alert_destination": pkts_tc,
                         "direction": "reverse" if reverse else "ordered"},
                "reason": f"flow {_iso(start)}..{_iso(end)} contains the alert "
                          f"({'reverse' if reverse else 'ordered'} orientation)"}
    if etype in ("dns", "http"):
        tx = _nonneg_int(ev.get("tx_id"))
        if tx is None or anchor["tx_id"] is None or tx != anchor["tx_id"]:
            return None
        ts = _parse_aware(ev.get("timestamp"))
        if ts is None or ts > cutoff:
            return None
        if etype == "dns":
            dns = ev.get("dns")
            if not isinstance(dns, dict) or dns.get("type") in ("query", "request"):
                return None
            rcode = dns.get("rcode")
            if not isinstance(rcode, str) or rcode not in DNS_RCODES:
                return None
            return {"type": "dns", "timestamp": _iso(ts), "line": line, "flow_id": anchor["flow_id"], "tx_id": tx,
                    "data": {"rcode": rcode, "tx_id": tx},
                    "reason": f"DNS response rcode {rcode} on transaction {tx}"}
        http = ev.get("http")
        if not isinstance(http, dict):
            return None
        status = http.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599):
            return None
        return {"type": "http", "timestamp": _iso(ts), "line": line, "flow_id": anchor["flow_id"], "tx_id": tx,
                "data": {"status": status, "tx_id": tx},
                "reason": f"HTTP status {status} on transaction {tx}"}
    return None


def candidate_rejections(conn: sqlite3.Connection, case_id: int) -> list[str]:
    """Reasons one case cannot be a K1 candidate (empty list when eligible); reads only."""
    row = conn.execute(
        "SELECT c.analysis_id, c.last_seen, a.mode FROM cases c JOIN analyses a ON a.id = c.analysis_id "
        "WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        return [f"Unknown case id {case_id}"]
    reasons: list[str] = []
    if row["mode"] != "offline":
        reasons.append(f"Case {case_id} is a {row['mode']} analysis; the K1 candidate is offline only.")
    if _parse_aware(row["last_seen"]) is None:
        reasons.append(f"Case {case_id} has no valid last_seen cutoff.")
    for g in conn.execute(
            "SELECT cg.group_id, g.analysis_id AS g_analysis, g.rep_alert_id FROM case_groups cg "
            "JOIN alert_groups g ON g.id = cg.group_id WHERE cg.case_id = ?", (case_id,)):
        if g["g_analysis"] != row["analysis_id"]:
            reasons.append(f"Alert group {g['group_id']} belongs to analysis {g['g_analysis']}, "
                           f"not {row['analysis_id']}.")
        elif g["rep_alert_id"] is None:
            reasons.append(f"Alert group {g['group_id']} has no representative alert.")
        elif conn.execute("SELECT 1 FROM alerts WHERE id = ? AND analysis_id = ?",
                          (g["rep_alert_id"], row["analysis_id"])).fetchone() is None:
            reasons.append(f"Representative alert {g['rep_alert_id']} of group {g['group_id']} is missing or "
                           "not in this analysis.")
    return reasons


def _groups(conn: sqlite3.Connection, case_id: int, analysis_id: int) -> list[sqlite3.Row]:
    """The first MAX_GROUPS mandatory alert groups of a case, in export order."""
    return conn.execute(
        "SELECT g.* FROM case_groups cg JOIN alert_groups g ON g.id = cg.group_id "
        "WHERE cg.case_id = ? AND g.analysis_id = ? ORDER BY g.count DESC, g.first_seen, g.id LIMIT ?",
        (case_id, analysis_id, MAX_GROUPS)).fetchall()


def records_stamp(conn: sqlite3.Connection, case_id: int, eve_path: str | Path) -> str:
    """A canonical fingerprint of one case's operational inputs (identity, groups, EVE file)."""
    row = conn.execute(
        "SELECT c.analysis_id, c.last_seen FROM cases c JOIN analyses a ON a.id = c.analysis_id "
        "WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    st = Path(eve_path).stat()          # raises OSError when the file is missing
    groups = _groups(conn, case_id, row["analysis_id"])
    payload = [case_id, row["analysis_id"], row["last_seen"], st.st_size, st.st_mtime_ns,
               [[g["id"], g["rep_alert_id"], g["count"], g["last_seen"]] for g in groups]]
    return hashlib.sha256(json.dumps(payload).encode()).hexdigest()


def operational_observations(conn: sqlite3.Connection, case_id: int, eve_path: str | Path) -> dict:
    """Typed operational observations for one case from one EVE snapshot.

    Returns {case_id, analysis_id, mode, cutoff, snapshot, anchors, items, gaps, capped}. `items` are scoped
    O1..O5 records; `gaps` says what is missing or unverified. The caller owns the read transaction (this
    function issues no BEGIN/COMMIT). Live cases and cases with no usable/verified anchors return an empty
    `items` with an explicit gap (fail closed).
    """
    eve_path = Path(eve_path)
    row = conn.execute(
        "SELECT c.analysis_id, c.last_seen, a.mode FROM cases c JOIN analyses a ON a.id = c.analysis_id "
        "WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    analysis_id, last_seen, mode = row["analysis_id"], row["last_seen"], row["mode"]
    cutoff = _parse_aware(last_seen)

    result: dict[str, Any] = {"case_id": case_id, "analysis_id": analysis_id, "mode": mode, "cutoff": last_seen,
                              "snapshot": None, "anchors": [], "items": [], "gaps": [], "capped": False}
    if mode != "offline":
        result["gaps"].append(
            f"Case {case_id} is a {mode} analysis: a single-run EVE snapshot cannot attest a restart boundary, "
            "so no operational observations are exported.")
        return result
    if cutoff is None:
        result["gaps"].append(f"Case {case_id} has no valid last_seen cutoff; no operational observations.")
        return result

    groups = _groups(conn, case_id, analysis_id)
    anchors = [_group_anchor(conn, g, analysis_id, cutoff) for g in groups]

    raw_to_idx: dict[bytes, list[int]] = {}
    by_flow: dict[tuple, list[int]] = {}
    flow_ids: set[bytes] = set()
    for i, a in enumerate(anchors):
        if a["parsed"] is None:
            continue
        raw_to_idx.setdefault(a["parsed"]["raw"].encode("utf-8").strip(), []).append(i)
        p = a["parsed"]
        by_flow.setdefault(_flow_key(p["flow_id"], p["proto"], p["src_ip"], p["src_port"],
                                     p["dest_ip"], p["dest_port"]), []).append(i)
        flow_ids.add(str(p["flow_id"]).encode("ascii"))

    buffers: list[list[dict]] = [[] for _ in anchors]
    seen: list[set] = [set() for _ in anchors]
    capped_anchor = [False] * len(anchors)
    occurrences = [0] * len(anchors)
    first_line: list[int | None] = [None] * len(anchors)

    sha = hashlib.sha256()
    n_bytes = 0
    n_lines = 0
    with eve_path.open("rb") as fh:
        for raw_line in fh:
            sha.update(raw_line)
            n_bytes += len(raw_line)
            n_lines += 1
            if n_lines % 500 == 0:
                time.sleep(0.0001)     # hand the interpreter to page requests; without it they wait seconds
            stripped = raw_line.strip()
            if not stripped:
                continue
            for i in raw_to_idx.get(stripped, ()):
                occurrences[i] += 1
                if occurrences[i] == 1:
                    first_line[i] = n_lines
            if not any(fid in stripped for fid in flow_ids):
                continue
            try:
                ev = json.loads(stripped)
            except ValueError:
                continue
            parsed = _record_key(ev)
            if parsed is None:
                continue
            etype, key, src_ip, src_port, dest_ip, dest_port = parsed
            for i in by_flow.get(key, ()):
                if capped_anchor[i]:
                    continue
                obs = _observe(ev, etype, anchors[i]["parsed"], src_ip, src_port, dest_ip, dest_port,
                               n_lines, cutoff)
                if obs is None:
                    continue
                obs["flow_key"] = key
                obs["endpoints"] = {"source_ip": src_ip, "source_port": src_port,
                                    "destination_ip": dest_ip, "destination_port": dest_port,
                                    "protocol": key[1]}
                identity = _identity(obs)
                if identity in seen[i]:
                    continue
                if len(buffers[i]) < MAX_ITEMS:
                    seen[i].add(identity)
                    buffers[i].append(obs)
                else:
                    capped_anchor[i] = True

    result["snapshot"] = {"sha256": sha.hexdigest(), "size": n_bytes, "lines": n_lines}

    for i, a in enumerate(anchors):
        if a["parsed"] is None:
            continue
        a["occurrences"] = occurrences[i]
        if occurrences[i] == 1:
            a["verified"] = True
            a["line"] = first_line[i]

    by_identity: dict[tuple, dict] = {}
    order: list[tuple] = []
    for i, a in enumerate(anchors):
        if not a["verified"]:
            continue
        for obs in buffers[i]:
            identity = _identity(obs)
            if identity not in by_identity:
                by_identity[identity] = {"obs": obs, "contrib": {}}
                order.append(identity)
            entry = by_identity[identity]
            if obs["line"] < entry["obs"]["line"]:
                entry["obs"] = obs
            entry["contrib"][(a["alert_id"], a["group_id"])] = a["line"]

    entries = [by_identity[i] for i in order]
    entries.sort(key=lambda e: e["obs"]["line"])   # stable: ties keep deterministic insertion order
    global_capped = len(entries) > MAX_OBSERVATIONS
    result["capped"] = global_capped or any(
        a["verified"] and capped_anchor[i] for i, a in enumerate(anchors))

    items = []
    for rank, entry in enumerate(entries[:MAX_OBSERVATIONS], 1):
        obs = entry["obs"]
        items.append({
            "id": f"O{rank}", "rank": rank, "type": obs["type"], "timestamp": obs["timestamp"],
            "data": obs["data"], "endpoints": obs["endpoints"], "line": obs["line"],
            "snapshot_sha256": sha.hexdigest(),
            "match_reason": obs["reason"],
            "contributing": [{"alert_id": aid, "group_id": gid, "line": line}
                             for (aid, gid), line in sorted(entry["contrib"].items())],
        })
    result["items"] = items
    result["anchors"] = [
        {"group_id": a["group_id"], "sid": a["sid"], "alert_id": a["alert_id"], "status": a["status"],
         "verified": a["verified"], "occurrences": a["occurrences"], "line": a["line"]}
        for a in anchors
    ]

    for i, a in enumerate(anchors):
        if a["parsed"] is None:
            result["gaps"].append(f"Alert group {a['group_id']} (SID {a['sid']}): {a['status']}.")
        elif not a["verified"]:
            result["gaps"].append(
                f"Alert {a['alert_id']} (group {a['group_id']}): raw EVE line appears {a['occurrences']} times; "
                "a contributing anchor must appear exactly once.")
        elif not buffers[i]:
            result["gaps"].append(
                f"Alert {a['alert_id']} (group {a['group_id']}) is verified but has no matching "
                "flow/dns/http observation.")
        if capped_anchor[i]:
            result["gaps"].append(
                f"Alert {a['alert_id']} (group {a['group_id']}): per-anchor observation cap ({MAX_ITEMS}) "
                "exceeded; further distinct observations dropped.")
    if global_capped:
        result["gaps"].append(f"Global observation cap ({MAX_OBSERVATIONS}) exceeded; "
                              "further distinct observations dropped.")
    if not items:
        result["gaps"].append("No usable/verified anchors yielded an observation; nothing is guessed.")
    return result
