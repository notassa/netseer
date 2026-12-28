"""Home page (CONCEPTS A10) and PDF export: do-first summary, devices at risk, traffic volume, analysis status.

The report (report.pdf) is a read-only snapshot of one analysis, rendered by network_report.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from netseer.ai.guidance import ALERTS_REVIEW, EVIDENCE_LIMIT, case_alert_check
from netseer.ai.summary import (analysis_counts, analysis_summary, at_risk_devices, fmt_ts, format_total,
                                report_period, summary_cases, volume_totals)
from netseer.src.api import network_report
from netseer.src.api.deps import get_db, layout_context, render, require_user
from netseer.src.api.routers.alerts import traffic_series
from netseer.src.api.routers.cases import case_rows
from netseer.src.config import get_setting
from netseer.src.engine.acp import ensure_acp
from netseer.src.engine.constants import BANDS, DEVICE_TYPE_LABEL

router = APIRouter(dependencies=[Depends(require_user)])

REPORT_MAX_BINS = 12            # the report's traffic chart never draws more than this many bins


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
    overall = analysis_summary(conn, aid)
    return render(request, "home.html", {
        **ctx,
        "overall": overall,
        "evidence_limit": EVIDENCE_LIMIT,
        "traffic": traffic_series(conn, aid, with_alerts=True),
        "data_unit": get_setting(conn, "data_unit"),
        "total_traffic": format_total(nbytes, packets, get_setting(conn, "data_unit")),
        "counts": counts,
        "bands": [(b, bands.get(b, 0)) for b in BANDS],
        "analysis": analysis,
        "types": DEVICE_TYPE_LABEL,
    })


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
        devices = [(d["hostname"] or "—", d["ip"], DEVICE_TYPE_LABEL[d["type"]], d["label"],
                    f"{100 * d['risk']:.0f}%" + (f" · {d['risk_note']}" if d["risk_note"] else ""))
                   for d in at_risk_devices(conn, analysis_id)[:5]]
        cases = [(str(r["id"]), r["title"], r["band"] or "—", "—" if r["score"] is None else f"{r['score']:.0f}", f"{r['n_alerts']:,}",
                  fmt_ts(r["last_seen"]) if r["last_seen"] else "")
                 for r in case_rows(conn, analysis_id, limit=5)]
        period = report_period(conn, analysis_id)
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
