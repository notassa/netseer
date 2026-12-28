"""Code-computed summary facts (CONCEPTS A7): every number, ranking and grouping shown on Home and in the report.

Nothing here needs the LLM, so the routers and the PDF report can use it without a model.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from netseer.ai.kb.build_kb import PLAIN_CLASSTYPES
from netseer.src.engine.constants import BANDS
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE
from netseer.src.engine.scorer import device_alert_counts, device_bands, device_levels, risk_note

MAX_CASES = 10
SSDP_CLASS = "SSDP discovery"      # its rule's classtype says denial of service, which discovery alone does not show
SSDP_MEANING = "Devices looked for other devices on the network. This alone does not show an attack."

# A case's review status (table case_reviews), joined on the case's key; it never orders or scores a case.
REVIEW_COLS = ("COALESCE(r.status, 'New') AS review_status, r.note AS review_note, r.updated_at AS review_updated_at, "
               "CASE WHEN r.status IN ('Reviewed', 'Closed') THEN MAX(0, c.n_alerts - r.n_alerts) ELSE 0 END AS new_alerts")
REVIEW_JOIN = ("LEFT JOIN case_reviews r ON r.analysis_id = c.analysis_id AND r.src_ips_json = c.src_ips_json "
               "AND r.dest_ips_json = c.dest_ips_json AND r.first_seen = c.first_seen")

# Note cases sort last (NULL band counts as Note); among the rest, score then its tie-breakers decide.
RANKED = f"""SELECT c.*, {REVIEW_COLS},
  (SELECT d.ip FROM devices d WHERE d.analysis_id = c.analysis_id AND d.ip IN
    (SELECT value FROM json_each(c.src_ips_json) UNION SELECT value FROM json_each(c.dest_ips_json))
    ORDER BY d.risk DESC, d.ip LIMIT 1) AS device_ip,
  (SELECT d.risk FROM devices d WHERE d.analysis_id = c.analysis_id AND d.ip IN
    (SELECT value FROM json_each(c.src_ips_json) UNION SELECT value FROM json_each(c.dest_ips_json))
    ORDER BY d.risk DESC, d.ip LIMIT 1) AS device_risk,
  COALESCE(json_array_length(c.evidence_json, '$.tactics'), 0) AS n_tactics,
  COALESCE(json_array_length(c.evidence_json, '$.signatures'), 0) AS n_signatures
  FROM cases c {REVIEW_JOIN} WHERE c.analysis_id = ?
  ORDER BY (c.band = 'Note' OR c.band IS NULL), c.score DESC, device_risk DESC, n_tactics DESC,
           n_signatures DESC, c.last_seen DESC, c.id"""


def format_total(nbytes: int, packets: int, unit: str) -> tuple[str, str]:
    """Human-readable total traffic for one analysis, in the user's chosen unit."""
    if unit == "packet":
        return f"{packets:,} pkt", "Total packets"
    value = nbytes * 8 if unit == "bit" else nbytes
    units = ["b", "kb", "Mb", "Gb"] if unit == "bit" else ["B", "KB", "MB", "GB"]
    label = "Total bits" if unit == "bit" else "Total bytes"
    x, i = float(value), 0
    while x >= 1000 and i < len(units) - 1:
        x /= 1000
        i += 1
    digits = 0 if (i == 0 or x >= 100) else (1 if x >= 10 else 2)
    return f"{x:.{digits}f} {units[i]}", label


def analysis_counts(conn: sqlite3.Connection, analysis_id: int) -> dict[str, int]:
    """Row counts shown on Home and in the report: alerts, groups, cases, devices."""
    return {
        "alerts": conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (analysis_id,)).fetchone()[0],
        "groups": conn.execute("SELECT COUNT(*) FROM alert_groups WHERE analysis_id = ?", (analysis_id,)).fetchone()[0],
        "cases": conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = ?", (analysis_id,)).fetchone()[0],
        "devices": conn.execute("SELECT COUNT(*) FROM devices WHERE analysis_id = ?", (analysis_id,)).fetchone()[0],
    }


def at_risk_devices(conn: sqlite3.Connection, analysis_id: int) -> list[dict]:
    """Devices in a Medium, High or Critical case, worst first (risk DESC, then IP for a stable order)."""
    bands = device_bands(conn, analysis_id)
    levels = device_levels(conn, analysis_id)
    counts = device_alert_counts(conn, analysis_id)
    return [dict(d) | {"label": levels.get(d["ip"], "Unknown"), "band": bands.get(d["ip"]),
                       "risk_note": risk_note(counts.get(d["ip"]))}
            for d in conn.execute("SELECT ip, hostname, type, risk FROM devices WHERE analysis_id = ? "
                                  "ORDER BY risk DESC, ip", (analysis_id,))
            if bands.get(d["ip"]) in ("Critical", "High", "Medium")]


def volume_totals(conn: sqlite3.Connection, analysis_id: int) -> tuple[int, int]:
    """Total bytes and packets observed for one analysis."""
    return conn.execute(
        "SELECT COALESCE(SUM(bytes), 0), COALESCE(SUM(packets), 0) FROM packet_stats WHERE analysis_id = ?",
        (analysis_id,)).fetchone()


def fmt_epoch(epoch: float) -> str:
    """Epoch seconds as a UTC minute label."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M")


def fmt_ts(value: str) -> str:
    """Stored ISO timestamp as a UTC minute label, unchanged when it will not parse."""
    try:
        return datetime.fromisoformat(str(value)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return str(value)


def report_period(conn: sqlite3.Connection, analysis_id: int) -> str:
    """Capture span from per-file epochs when known, else the observed packet/alert bounds; no outage inference."""
    starts: list[float] = []
    ends: list[float] = []
    for row in conn.execute("SELECT detail_json FROM analysis_info WHERE analysis_id = ? AND kind = 'capture'",
                            (analysis_id,)):
        for f in json.loads(row["detail_json"] or "{}").get("files", []):
            if not isinstance(f, dict):         # overlap and duplicate findings list plain file names
                continue
            if isinstance(f.get("start"), (int, float)) and isinstance(f.get("end"), (int, float)):
                starts.append(f["start"])
                ends.append(f["end"])
    if starts:
        return f"Capture · {fmt_epoch(min(starts))} to {fmt_epoch(max(ends))} UTC"
    packets = conn.execute("SELECT MIN(minute), MAX(minute) FROM packet_stats WHERE analysis_id = ?",
                           (analysis_id,)).fetchone()
    alerts = conn.execute("SELECT MIN(ts), MAX(ts) FROM alerts WHERE analysis_id = ? AND ts IS NOT NULL",
                          (analysis_id,)).fetchone()
    lo = min(x for x in (packets[0], alerts[0]) if x) if (packets[0] or alerts[0]) else None
    hi = max(x for x in (packets[1], alerts[1]) if x) if (packets[1] or alerts[1]) else None
    if lo is not None and hi is not None:
        return f"Observed · {fmt_ts(lo)} to {fmt_ts(hi)} UTC"
    return "unavailable"


def ranked_cases(conn: sqlite3.Connection, analysis_id: int) -> list[sqlite3.Row]:
    """Every case, Note (or unscored) last, then by score and the summary's tie-breakers."""
    return conn.execute(RANKED, (analysis_id,)).fetchall()


def summary_cases(conn: sqlite3.Connection, analysis_id: int) -> list[sqlite3.Row]:
    """The top non-Note cases: score, then device risk, ATT&CK tactics, distinct signatures, most recent activity, id."""
    return [r for r in ranked_cases(conn, analysis_id) if r["band"] not in (None, "Note")][:MAX_CASES]


def _alert_class(row: sqlite3.Row) -> str:
    """The classtype with the most alerts in a case (first on a tie), 'unknown' when none; SSDP discovery is its own."""
    if row["title"] == SSDP_DISCOVERY_TITLE:
        return SSDP_CLASS
    classtypes = json.loads(row["evidence_json"] or "{}").get("classtypes") or {}
    return max(classtypes, key=classtypes.get) if classtypes else "unknown"


def _needs_review(row: sqlite3.Row) -> bool:
    """A case needs a person's look when it is New or has alerts added since it was marked."""
    return row["review_status"] == "New" or row["new_alerts"] > 0


def analysis_summary(conn: sqlite3.Connection, analysis_id: int) -> dict:
    """Every code-computed fact of the analysis summary, from one ranked pass over the cases."""
    ranked = ranked_cases(conn, analysis_id)
    non_note = [r for r in ranked if r["band"] not in (None, "Note")]
    n_events = conn.execute("SELECT n_events FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    nbytes, packets = volume_totals(conn, analysis_id)

    band_counts: dict[str, int] = {}
    groups: dict[str, dict] = {}
    for r in ranked:
        band = r["band"] or "Note"
        band_counts[band] = band_counts.get(band, 0) + 1
        name = _alert_class(r)
        g = groups.setdefault(name, {"name": name, "meaning": SSDP_MEANING if name == SSDP_CLASS else PLAIN_CLASSTYPES.get(name, ""),
                                     "cases": 0, "alerts": 0, "band": band, "hosts": set()})
        g["cases"] += 1
        g["alerts"] += r["n_alerts"]
        if BANDS.index(band) < BANDS.index(g["band"]):
            g["band"] = band
        g["hosts"].update(json.loads(r["evidence_json"] or "{}").get("internal_hosts") or [])

    classes = [{"name": g["name"], "meaning": g["meaning"], "cases": g["cases"], "alerts": g["alerts"],
                "band": g["band"], "devices": len(g["hosts"])} for g in groups.values()]
    classes.sort(key=lambda c: (BANDS.index(c["band"]), -c["cases"], c["name"]))

    devices = at_risk_devices(conn, analysis_id)[:10]
    for d in devices:
        d["top_case"] = None
        for r in non_note:
            ips = json.loads(r["src_ips_json"] or "[]") + json.loads(r["dest_ips_json"] or "[]")
            if d["ip"] in ips:
                d["top_case"] = {"id": r["id"], "title": r["title"]}
                break

    review_band = next((b for b in BANDS if any(r["band"] == b and _needs_review(r) for r in non_note)), None)
    in_band = [r for r in non_note if r["band"] == review_band and _needs_review(r)]
    status_counts = {s: sum(r["review_status"] == s for r in ranked) for s in ("New", "Reviewed", "Closed")}
    return {
        "period": report_period(conn, analysis_id),
        "events": n_events["n_events"] or 0 if n_events is not None else 0,
        "counts": analysis_counts(conn, analysis_id),
        "traffic": format_total(nbytes, packets, "byte")[0],
        "bands": [(b, band_counts[b]) for b in BANDS if band_counts.get(b, 0) > 0],
        "classes": classes,
        "devices": devices,
        "review_band": review_band,
        "review_total": len(in_band),
        "review_cases": in_band[:MAX_CASES],
        "status_counts": status_counts,
    }
