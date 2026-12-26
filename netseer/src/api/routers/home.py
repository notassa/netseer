"""Home page (CONCEPTS A10) and PDF export: top cases, devices at risk, traffic volume, analysis status.

The report (report.pdf) is a read-only snapshot of one analysis, rendered by network_report.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from netseer.ai.guidance import ALERTS_REVIEW, EVIDENCE_LIMIT, case_alert_check
from netseer.ai.prompt_maker import summary_cases
from netseer.src.api import network_report
from netseer.src.api.deps import get_db, layout_context, render, require_user
from netseer.src.api.routers.alerts import traffic_series
from netseer.src.api.routers.cases import case_rows
from netseer.src.config import get_setting
from netseer.src.engine.acp import ensure_acp
from netseer.src.engine.constants import BANDS, DEVICE_TYPE_LABEL
from netseer.src.engine.scorer import device_bands, device_levels

router = APIRouter(dependencies=[Depends(require_user)])

REPORT_MAX_BINS = 12            # the report's traffic chart never draws more than this many bins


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
    return [dict(d) | {"label": levels.get(d["ip"], "Unknown"), "band": bands.get(d["ip"])}
            for d in conn.execute("SELECT ip, hostname, type, risk FROM devices WHERE analysis_id = ? "
                                  "ORDER BY risk DESC, ip", (analysis_id,))
            if bands.get(d["ip"]) in ("Critical", "High", "Medium")]


def volume_totals(conn: sqlite3.Connection, analysis_id: int) -> tuple[int, int]:
    """Total bytes and packets observed for one analysis."""
    return conn.execute(
        "SELECT COALESCE(SUM(bytes), 0), COALESCE(SUM(packets), 0) FROM packet_stats WHERE analysis_id = ?",
        (analysis_id,)).fetchone()


@router.get("/")
def home(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Overview of the selected analysis."""
    ctx = layout_context(request, conn, "home")
    selected = ctx["selected"]
    if selected is None:
        return render(request, "home.html", ctx)
    ensure_acp(conn, selected)
    aid = selected["id"]
    counts = analysis_counts(conn, aid)
    bands = dict(conn.execute("SELECT band, COUNT(*) FROM cases WHERE analysis_id = ? GROUP BY band",
                              (aid,)).fetchall())
    analysis = conn.execute("SELECT * FROM analyses WHERE id = ?", (aid,)).fetchone()
    nbytes, packets = volume_totals(conn, aid)
    return render(request, "home.html", {
        **ctx,
        "top_cases": case_rows(conn, aid, limit=5),
        "at_risk": at_risk_devices(conn, aid)[:10],
        "traffic": traffic_series(conn, aid),
        "data_unit": get_setting(conn, "data_unit"),
        "total_traffic": format_total(nbytes, packets, get_setting(conn, "data_unit")),
        "counts": counts,
        "bands": [(b, bands.get(b, 0)) for b in BANDS],
        "analysis": analysis,
        "types": DEVICE_TYPE_LABEL,
    })


def _fmt_epoch(epoch: float) -> str:
    """Epoch seconds as a UTC minute label."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M")


def _fmt_ts(value: str) -> str:
    """Stored ISO timestamp as a UTC minute label, unchanged when it will not parse."""
    try:
        return datetime.fromisoformat(str(value)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return str(value)


def _report_period(conn: sqlite3.Connection, analysis_id: int) -> str:
    """Capture span from per-file epochs when known, else the observed packet/alert bounds; no outage inference."""
    starts: list[float] = []
    ends: list[float] = []
    for row in conn.execute("SELECT detail_json FROM analysis_info WHERE analysis_id = ? AND kind = 'capture'",
                            (analysis_id,)):
        for f in json.loads(row["detail_json"] or "{}").get("files", []):
            if isinstance(f.get("start"), (int, float)) and isinstance(f.get("end"), (int, float)):
                starts.append(f["start"])
                ends.append(f["end"])
    if starts:
        return f"Capture · {_fmt_epoch(min(starts))} to {_fmt_epoch(max(ends))} UTC"
    packets = conn.execute("SELECT MIN(minute), MAX(minute) FROM packet_stats WHERE analysis_id = ?",
                           (analysis_id,)).fetchone()
    alerts = conn.execute("SELECT MIN(ts), MAX(ts) FROM alerts WHERE analysis_id = ? AND ts IS NOT NULL",
                          (analysis_id,)).fetchone()
    lo = min(x for x in (packets[0], alerts[0]) if x) if (packets[0] or alerts[0]) else None
    hi = max(x for x in (packets[1], alerts[1]) if x) if (packets[1] or alerts[1]) else None
    if lo is not None and hi is not None:
        return f"Observed · {_fmt_ts(lo)} to {_fmt_ts(hi)} UTC"
    return "unavailable"


def _report_warning(conn: sqlite3.Connection, analysis_id: int) -> str:
    """First capture warning plus how many more followed; empty when none."""
    titles = [r["title"] for r in conn.execute(
        "SELECT title FROM analysis_info WHERE analysis_id = ? AND kind = 'capture' AND level = 'warning' "
        "ORDER BY id", (analysis_id,))]
    if not titles:
        return ""
    return titles[0] if len(titles) == 1 else f"{titles[0]} (+{len(titles) - 1} more)"


def _report_traffic(conn: sqlite3.Connection, analysis_id: int) -> list[tuple[str, int | None]]:
    """Per-minute packet_stats bytes folded into at most REPORT_MAX_BINS elapsed UTC bins; missing bins stay None."""
    rows = [(r["minute"], r["bytes"]) for r in conn.execute(
        "SELECT minute, bytes FROM packet_stats WHERE analysis_id = ? ORDER BY minute", (analysis_id,))]
    if not rows:
        return []

    def epoch_min(minute: str) -> int:
        return int(datetime.fromisoformat(minute).replace(tzinfo=timezone.utc).timestamp() // 60)

    lo = epoch_min(rows[0][0])
    hi = epoch_min(rows[-1][0])
    span = hi - lo + 1
    label_format = "%H:%M" if lo // 1440 == hi // 1440 else "%m-%d %H:%M"
    width = -(-span // REPORT_MAX_BINS)              # ceil(span / REPORT_MAX_BINS)
    bins: dict[int, int] = {}
    for minute, nbytes in rows:
        idx = (epoch_min(minute) - lo) // width
        bins[idx] = bins.get(idx, 0) + nbytes
    out = []
    for idx in range(-(-span // width)):
        label = datetime.fromtimestamp((lo + idx * width) * 60, timezone.utc).strftime(label_format)
        out.append((label, bins.get(idx)))
    return out


def _proto_list(conn: sqlite3.Connection, analysis_id: int, kind: str) -> list[tuple[str, int]]:
    """Whole-network bytes per transport protocol or application, biggest first with a name tiebreak."""
    return [(r["name"], r["bytes"]) for r in conn.execute(
        "SELECT name, bytes FROM proto_stats WHERE analysis_id = ? AND ip = '' AND kind = ? "
        "ORDER BY bytes DESC, name", (analysis_id, kind))]


@router.get("/api/analyses/{analysis_id}/report.pdf")
def report_pdf(analysis_id: int, conn: sqlite3.Connection = Depends(get_db)) -> Response:
    """PDF export of one analysis: a read-only snapshot, built without ACP or the LLM."""
    conn.execute("BEGIN")                            # all reads in one read transaction
    try:
        analysis = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        if analysis is None:
            raise HTTPException(status_code=404, detail="No such analysis.")
        counts = analysis_counts(conn, analysis_id)
        nbytes, packets = volume_totals(conn, analysis_id)
        high_critical = conn.execute(
            "SELECT COUNT(*) FROM cases WHERE analysis_id = ? AND band IN ('High', 'Critical')",
            (analysis_id,)).fetchone()[0]
        metrics = [
            ("Events", f"{analysis['n_events']:,}"),
            ("Alerts", f"{counts['alerts']:,}"),
            ("Cases", f"{counts['cases']:,}"),
            ("Devices", f"{counts['devices']:,}"),
            ("High / Critical Cases", f"{high_critical:,}"),
            ("Observed Traffic", format_total(nbytes, packets, "byte")[0]),
            ("Observed Packets", format_total(nbytes, packets, "packet")[0]),
        ]
        devices = [(d["hostname"] or "—", d["ip"], DEVICE_TYPE_LABEL[d["type"]], d["label"], f"{100 * d['risk']:.0f}%")
                   for d in at_risk_devices(conn, analysis_id)[:5]]
        cases = [(str(r["id"]), r["title"], r["band"] or "—", "—" if r["score"] is None else f"{r['score']:.0f}", f"{r['n_alerts']:,}",
                  _fmt_ts(r["last_seen"]) if r["last_seen"] else "")
                 for r in case_rows(conn, analysis_id, limit=5)]
        period = _report_period(conn, analysis_id)
        warning = _report_warning(conn, analysis_id)
        traffic = _report_traffic(conn, analysis_id)
        protocols = _proto_list(conn, analysis_id, "proto")
        apps = _proto_list(conn, analysis_id, "app")
        top_case = next(iter(summary_cases(conn, analysis_id)), None)
        if top_case is not None:
            first_check = f"Case #{top_case['id']}. {case_alert_check()['instruction']}"
        elif counts["alerts"]:
            first_check = ALERTS_REVIEW
        else:
            first_check = ""
        evidence_limit = EVIDENCE_LIMIT if first_check else ""
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")

    pdf = network_report.render_report(
        name=analysis["name"], mode=analysis["mode"], status=analysis["status"], period=period,
        exported=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), metrics=metrics,
        traffic=traffic, warning=warning, devices=devices, cases=cases, protocols=protocols, apps=apps,
        first_check=first_check, evidence_limit=evidence_limit,
    )
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="analysis-{analysis_id}.pdf"',
                             "Cache-Control": "private, no-store"})
