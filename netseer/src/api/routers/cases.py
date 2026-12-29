"""Cases page and case detail (CONCEPTS A10, brief §9): cases with band, score and breakdown."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response

from netseer.ai import guidance
from netseer.ai.summary import REVIEW_COLS, REVIEW_JOIN
from netseer.src.api.deps import (distinct_values, get_db, layout_context, page_qs, redirect, render, require_user,
                                  templates, verify_csrf)
from netseer.src.config import analysis_lan
from netseer.src.database.db import audit, utcnow
from netseer.src.engine import scorer
from netseer.src.engine.acp import ensure_acp
from netseer.src.engine.constants import BANDS, DEVICE_TYPE_LABEL, MITRE_TACTICS
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE, checksum_left_out
from netseer.src.engine.logger import SCAN_SID, is_external, parse_networks
from netseer.src.engine.rules import CASE_WINDOW_H, RULES as RULE_DEFS, SOURCES

router = APIRouter(dependencies=[Depends(require_user)])

BAND_RANK = "CASE band " + " ".join(f"WHEN '{b}' THEN {i}" for i, b in enumerate(BANDS)) + f" ELSE {len(BANDS)} END"
RULES = ("pair", "multi-tactic")
TIMELINE_GROUPS = 30            # busiest groups drawn on the timeline until "Show all groups"
RAW_ALERTS = 200
STATUSES = ("New", "Reviewed", "Closed")
MAX_NOTE_LEN = 1000
FINDINGS_PAGE = 10             # findings rows per page on the Cases page


def _ts(value: str | None) -> str:
    """A stored timestamp shown as ``YYYY-MM-DD HH:MM:SS``."""
    return (value or "")[:19].replace("T", " ")


def _fmt_number(value: object) -> str:
    """One rule number as readable text (the value itself lives in rules.py)."""
    if isinstance(value, range):
        return f"{value.start}–{value.stop - 1}"
    if isinstance(value, (set, frozenset)):
        return ", ".join(str(v) for v in sorted(value))
    if isinstance(value, tuple):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return "; ".join(f"{k} = {v}" for k, v in value.items())
    return str(value)


templates.env.filters["fmt_number"] = _fmt_number


def _findings_page(value: str | None, pages: int) -> int:
    """Page from ?findings_page=: 1 for junk, zero and negatives, clamped to `pages` past the end."""
    if value is None or not value.isascii() or not value.isdigit():
        return 1
    if len(value.lstrip("0")) > len(str(pages)):
        return pages                      # int() refuses very long digit strings
    n = int(value)
    return 1 if n < 1 else min(n, pages)


def _rule_sources(rule) -> list:
    """A rule's sources: its own ids plus those of its numbers, deduped in order."""
    ids = list(rule.sources)
    for _value, src_ids in rule.numbers.values():
        for sid in src_ids:
            if sid not in ids:
                ids.append(sid)
    return [SOURCES[sid] for sid in ids]


def _how_it_works(conn: sqlite3.Connection, row, evidence: dict, factors: dict, groups) -> list[dict]:
    """The rules that apply to this case, each with this case's values and its sources."""
    src = ", ".join(json.loads(row["src_ips_json"])) or "unknown"
    dest = ", ".join(json.loads(row["dest_ips_json"])) or "unknown"
    deciding = factors.get("deciding_alert") or {}
    severity = factors.get("severity")
    score = factors.get("score")
    items: list[dict] = []

    items.append({"rule": RULE_DEFS["pair"], "values": [
        f"Source {src}, destination {dest}",
        f"First alert {_ts(row['first_seen'])}, last alert {_ts(row['last_seen'])} UTC",
        f"{row['n_alerts']} alerts in {len(groups)} groups",
    ], "sources": _rule_sources(RULE_DEFS["pair"])})

    if evidence.get("multi_tactic"):
        items.append({"rule": RULE_DEFS["multi-tactic"], "values": [
            f"Host {flag['host']}: {len(flag['sids'])} rules — "
            f"{', '.join(MITRE_TACTICS.get(t, t) for t in flag['tactics'])}; "
            f"{flag['n_alerts']} alerts from {_ts(flag['first_seen'])} to {_ts(flag['last_seen'])} UTC"
            for flag in evidence["multi_tactic"]
        ], "sources": _rule_sources(RULE_DEFS["multi-tactic"])})

    alert_score = (f"Deciding alert SID {deciding['sid']} \"{deciding['signature']}\", "
                   f"Suricata priority {deciding['priority']}, severity {severity}, score {score}."
                   if severity else "No alert in this case has a scored priority.")
    items.append({"rule": RULE_DEFS["alert-score"], "values": [alert_score],
                  "sources": _rule_sources(RULE_DEFS["alert-score"])})

    items.append({"rule": RULE_DEFS["case-band"], "values": [
        f"Band {row['band']}, score {score}" if score is not None else "Band Note, no score"
    ], "sources": _rule_sources(RULE_DEFS["case-band"])})

    case_ips = set(json.loads(row["src_ips_json"])) | set(json.loads(row["dest_ips_json"]))
    devices = conn.execute("SELECT ip, risk FROM devices WHERE analysis_id = ?", (row["analysis_id"],)).fetchall()
    counts = scorer.device_alert_counts(conn, row["analysis_id"])
    device_values = [f"{d['ip']}: {round(100 * d['risk'])}% ({scorer.risk_level(100 * d['risk'])}"
                     f"{', ' + scorer.risk_note(counts.get(d['ip'])) if counts.get(d['ip']) else ''})"
                     for d in devices if d["ip"] in case_ips] or ["No known device in this case."]
    items.append({"rule": RULE_DEFS["device-risk"], "values": device_values,
                  "sources": _rule_sources(RULE_DEFS["device-risk"])})

    scan_values = [f"{g['signature'] or f'SID {g['sid']}'}: {g['count']} alerts"
                   for g in groups if g["sid"] == SCAN_SID]
    if scan_values:
        items.append({"rule": RULE_DEFS["port-scan"], "values": scan_values,
                      "sources": _rule_sources(RULE_DEFS["port-scan"])})

    left_out = checksum_left_out(conn, row["analysis_id"])
    if left_out > 0:
        items.append({"rule": RULE_DEFS["checksum"], "values": [f"{left_out:,} alerts left out of this analysis"],
                      "sources": _rule_sources(RULE_DEFS["checksum"])})

    return items


def case_rows(conn: sqlite3.Connection, analysis_id: int, where: str = "", args: tuple = (),
                  limit: int | None = None) -> list[dict]:
    """Cases ordered by band then score (A5.3), with host lists decoded and review status joined (`where` uses c.)."""
    sql = (f"SELECT c.*, {REVIEW_COLS} FROM cases c {REVIEW_JOIN} WHERE c.analysis_id = ?{where} "
           f"ORDER BY {BAND_RANK}, c.score DESC, c.first_seen, c.id"
           + (f" LIMIT {int(limit)}" if limit else ""))
    return [dict(r) | {"src_ips": json.loads(r["src_ips_json"]), "dest_ips": json.loads(r["dest_ips_json"]),
                       "band_rank": BANDS.index(r["band"]) if r["band"] in BANDS else len(BANDS)}
            for r in conn.execute(sql, (analysis_id, *args))]


def _tactic_progression(conn: sqlite3.Connection, row, evidence: dict) -> list[dict]:
    """Each multi-tactic flag's tactics in the order first observed, one step per tactic."""
    progression: list[dict] = []
    for flag in evidence.get("multi_tactic") or []:
        placeholders = ",".join("?" * len(flag["alerts"]))
        alerts = conn.execute(
            f"SELECT id, ts, signature, sid, mitre_tactic FROM alerts WHERE id IN ({placeholders}) "
            f"ORDER BY ts, id", flag["alerts"]).fetchall()
        steps: list[dict] = []
        seen: set[str] = set()
        for a in alerts:
            for tactic in (a["mitre_tactic"] or "").split(","):
                if tactic and tactic not in seen:
                    seen.add(tactic)
                    steps.append({"ts": a["ts"], "tactic": MITRE_TACTICS.get(tactic, tactic),
                                  "signature": a["signature"] or f"SID {a['sid']}", "alert_id": a["id"]})
        progression.append({"host": flag["host"], "first_seen": flag["first_seen"], "last_seen": flag["last_seen"],
                            "outside": row["last_seen"] < flag["first_seen"] or row["first_seen"] > flag["last_seen"],
                            "steps": steps})
    return progression


def _case_filter(params: dict[str, str]) -> tuple[str, tuple]:
    """SQL condition and arguments for the Cases page filters (text, band, status, rule)."""
    clauses, args = [], []
    if params.get("q"):
        clauses.append("(c.title LIKE ? OR c.src_ips_json LIKE ? OR c.dest_ips_json LIKE ?)")
        args += [f"%{params['q']}%"] * 3
    if params.get("band") in BANDS:
        clauses.append("band = ?")
        args.append(params["band"])
    if params.get("status") in STATUSES:
        clauses.append("COALESCE(r.status, 'New') = ?")
        args.append(params["status"])
    if params.get("rule") in RULES:
        clauses.append("(',' || rule || ',') LIKE ?")
        args.append(f"%,{params['rule']},%")
    return "".join(f" AND {c}" for c in clauses), tuple(args)


def csv_cell(value: object) -> object:
    """Text that a spreadsheet would run as a formula gets a leading quote; rule names can come from an imported eve.json."""
    return f"'{value}" if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


@router.get("/cases.csv")
def cases_csv(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> Response:
    """The selected analysis's cases as CSV, with the same filters and order as the Cases page (report FR21)."""
    selected = layout_context(request, conn, "cases")["selected"]
    if selected is None:
        raise HTTPException(status_code=404, detail="No analysis selected.")
    ensure_acp(conn, selected)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Case ID", "Band", "Score", "Title", "Rule", "Sources", "Destinations", "First alert (UTC)",
                     "Last alert (UTC)", "Alerts", "Status"])
    for r in case_rows(conn, selected["id"], *_case_filter(dict(request.query_params))):
        writer.writerow([csv_cell(v) for v in (
            r["id"], r["band"], r["score"], r["title"], r["rule"], " ".join(r["src_ips"]), " ".join(r["dest_ips"]),
            r["first_seen"], r["last_seen"], r["n_alerts"], r["review_status"] or "New")])
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",      # BOM: Excel then reads UTF-8
                    headers={"Content-Disposition": f'attachment; filename="cases-{selected["id"]}.csv"',
                             "Cache-Control": "private, no-store"})


@router.get("/cases")
def cases_page(request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """Table of cases for the selected analysis, filterable by text, band and rule."""
    ctx = layout_context(request, conn, "cases")
    selected = ctx["selected"]
    if selected is None:
        return render(request, "cases.html", ctx)
    ensure_acp(conn, selected)
    params = {k: v for k, v in request.query_params.items() if v}
    rows = case_rows(conn, selected["id"], *_case_filter(params))
    devices = {d["ip"]: d for d in conn.execute("SELECT ip, hostname FROM devices WHERE analysis_id = ?",
                                                (selected["id"],))}
    nets = parse_networks(analysis_lan(conn, selected["id"]))
    for r in rows:
        r["src_end"] = _end_parts(r["src_ips"], "source", devices, nets)
        r["dest_end"] = _end_parts(r["dest_ips"], "destination", devices, nets)
    # Whole-analysis status counts: the filters above never apply to them.
    status_counts = dict.fromkeys(STATUSES, 0) | dict(conn.execute(
        f"SELECT COALESCE(r.status, 'New'), COUNT(*) FROM cases c {REVIEW_JOIN} WHERE c.analysis_id = ? "
        f"GROUP BY 1", (selected["id"],)).fetchall())
    total = conn.execute("SELECT COUNT(*) FROM cases WHERE analysis_id = ?", (selected["id"],)).fetchone()[0]
    n_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE analysis_id = ?", (selected["id"],)).fetchone()[0]
    n_groups = conn.execute("SELECT COUNT(*) FROM alert_groups WHERE analysis_id = ?", (selected["id"],)).fetchone()[0]
    left_out = checksum_left_out(conn, selected["id"])
    # Findings (linker) paged on their own; the case filters (q, band, rule) never apply to them.
    total_findings = conn.execute("SELECT COUNT(*) FROM findings WHERE analysis_id = ?", (selected["id"],)).fetchone()[0]
    finding_pages = max(1, -(-total_findings // FINDINGS_PAGE))
    findings_page = _findings_page(params.get("findings_page"), finding_pages)
    tab = "findings" if params.get("tab") == "findings" and total_findings else "cases"
    findings = [dict(f) for f in conn.execute(
        f"SELECT * FROM findings WHERE analysis_id = ? ORDER BY {BAND_RANK}, n_signatures DESC, first_seen DESC, id "
        f"LIMIT ? OFFSET ?", (selected["id"], FINDINGS_PAGE, (findings_page - 1) * FINDINGS_PAGE))] \
        if tab == "findings" else []
    linked: dict[int, list[dict]] = defaultdict(list)
    if findings:
        placeholders = ",".join("?" * len(findings))
        for r in conn.execute(
                f"SELECT fc.finding_id, c.id, c.title, c.band, c.score FROM finding_cases fc "
                f"JOIN cases c ON c.id = fc.case_id WHERE fc.finding_id IN ({placeholders}) "
                f"ORDER BY {BAND_RANK}, c.score DESC, c.id", [f["id"] for f in findings]):
            linked[r["finding_id"]].append(dict(r))
    for f in findings:
        f["cases"] = linked.get(f["id"], [])
    shared_host = RULE_DEFS["shared-host"]
    return render(request, "cases.html", {
        **ctx, "rows": rows, "total": total, "n_alerts": n_alerts, "n_groups": n_groups, "params": params,
        "export_qs": page_qs(params, "tab", "findings_page"),
        "tab": tab, "status_counts": status_counts, "first_check": guidance.case_alert_check(),
        "findings": findings, "total_findings": total_findings, "findings_page": findings_page,
        "finding_pages": finding_pages, "findings_qs": page_qs(params, "findings_page"),
        "shared_host": shared_host, "shared_host_sources": _rule_sources(shared_host),
        "bands": BANDS, "statuses": STATUSES, "rules": [{"id": r, "name": RULE_DEFS[r].name} for r in RULES],
        "rule_names": {r: RULE_DEFS[r].name for r in RULES},
        "left_out": left_out, "case_window_h": CASE_WINDOW_H,
        "ssdp_title": SSDP_DISCOVERY_TITLE, "evidence_limit": guidance.EVIDENCE_LIMIT,
        "options": distinct_values(conn, "SELECT title AS v FROM cases WHERE analysis_id = ? UNION ALL "
                                         "SELECT j.value FROM cases i, json_each(i.src_ips_json) j "
                                         "WHERE i.analysis_id = ? UNION ALL "
                                         "SELECT j.value FROM cases i, json_each(i.dest_ips_json) j "
                                         "WHERE i.analysis_id = ?", (selected["id"],) * 3),
    })


def _end_parts(ips: list[str], noun: str, devices: dict, nets: list) -> tuple[str, str]:
    """One end of a case as (IP or count, tag): the device hostname, "outside the LAN", or ""."""
    if not ips:
        return f"an unknown {noun}", ""
    if len(ips) > 1:
        return f"{len(ips)} {noun}s", ""
    dev = devices.get(ips[0])
    return ips[0], (dev["hostname"] if dev else None) or ("outside the LAN" if is_external(ips[0], nets) else "")


def _end(ips: list[str], noun: str, devices: dict, nets: list) -> str:
    """`_end_parts` as one phrase: ``IP (tag)``."""
    head, tag = _end_parts(ips, noun, devices, nets)
    return f"{head} ({tag})" if tag else head


def _what_was_seen(n_alerts: int, srcs: list[str], dests: list[str], n_sigs: int,
                   devices: dict, nets: list) -> str:
    """One plain sentence on who sent what to whom. It names no attack, cause or result."""
    one = n_alerts == 1
    return (f"Suricata raised {n_alerts:,} alert{'' if one else 's'} on traffic from "
            f"{_end(srcs, 'source', devices, nets)} to {_end(dests, 'destination', devices, nets)}. "
            f"{'It' if one else 'They'} came from {n_sigs:,} "
            f"signature{'' if n_sigs == 1 else 's'}.")


@router.get("/cases/{case_id}")
def case_detail(case_id: int, request: Request, conn: sqlite3.Connection = Depends(get_db)):
    """One case: score and deciding alert, alert groups with a timeline, and its raw alerts."""
    analysis = conn.execute("SELECT * FROM analyses WHERE id = "
                            "(SELECT analysis_id FROM cases WHERE id = ?)", (case_id,)).fetchone()
    ensure_acp(conn, analysis)
    conn.execute("BEGIN")  # Keep the case and its group IDs in one snapshot during a live rebuild.
    row = conn.execute(f"SELECT c.*, {REVIEW_COLS} FROM cases c {REVIEW_JOIN} WHERE c.id = ?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such case.")
    factors = json.loads(row["factors_json"] or "{}")
    groups = conn.execute(
        "SELECT g.* FROM case_groups ig JOIN alert_groups g ON g.id = ig.group_id WHERE ig.case_id = ? "
        "ORDER BY g.first_seen, g.id", (case_id,)).fetchall()
    alerts = conn.execute(
        "SELECT a.id, a.ts, a.src_ip, a.src_port, a.dest_ip, a.dest_port, a.proto, a.sid, a.signature, a.classtype, "
        "a.priority, a.sig_severity, a.direction FROM case_groups ig JOIN alert_groups g ON g.id = ig.group_id "
        "JOIN json_each(g.alert_ids_json) j JOIN alerts a ON a.id = j.value WHERE ig.case_id = ? "
        "ORDER BY a.ts, a.id LIMIT ?", (case_id, RAW_ALERTS)).fetchall()
    devices = {d["ip"]: d for d in conn.execute("SELECT ip, hostname, type FROM devices WHERE analysis_id = ?",
                                                (row["analysis_id"],))}
    pairs: dict[tuple, Counter] = defaultdict(Counter)        # (source, destination) → alerts per signature
    for g in groups:
        pairs[(g["src_ip"], g["dest_ip"])][g["signature"] or f"SID {g['sid']}"] += g["count"]
    attack_pairs = [{"src": src, "dest": dest, "alerts": sum(sigs.values()), "top": sigs.most_common(1)[0][0],
                     "src_dev": devices.get(src), "dest_dev": devices.get(dest)}
                    for (src, dest), sigs in sorted(pairs.items(), key=lambda kv: -sum(kv[1].values()))[:10]]
    evidence = json.loads(row["evidence_json"] or "{}")
    inc = dict(row) | {"src_ips": json.loads(row["src_ips_json"]), "dest_ips": json.loads(row["dest_ips_json"])}
    seen = _what_was_seen(row["n_alerts"], inc["src_ips"], inc["dest_ips"], len({g["sid"] for g in groups}),
                          devices, parse_networks(analysis_lan(conn, row["analysis_id"])))
    return render(request, "case.html", {
        **layout_context(request, conn, "cases"),
        "what_was_seen": seen, "seen_limit": guidance.EVIDENCE_LIMIT,
        "attack_pairs": attack_pairs,
        "ssdp": row["title"] == SSDP_DISCOVERY_TITLE,
        "n_pairs": len(pairs),
        "device_types": DEVICE_TYPE_LABEL,
        "inc": inc,
        "evidence": evidence,
        "deciding": factors.get("deciding_alert") or {},
        "severity": factors.get("severity"),
        "rule_names": {r: RULE_DEFS[r].name for r in RULES},
        "groups": groups,
        "timeline": [{"label": f"{g['signature'] or g['sid']} · {g['src_ip'] or 'unknown'} → {g['dest_ip'] or 'unknown'}",
                      "start": g["first_seen"], "end": g["last_seen"], "count": g["count"]} for g in groups],
        "timeline_groups": TIMELINE_GROUPS,
        "alerts": alerts,
        "raw_limit": RAW_ALERTS,
        "tactic_names": MITRE_TACTICS,
        "tactic_progression": _tactic_progression(conn, row, evidence),
        "how_it_works": _how_it_works(conn, row, evidence, factors, groups),
        "first_check": guidance.case_alert_check(),
        "evidence_limit": guidance.EVIDENCE_LIMIT,
        "statuses": STATUSES, "max_note_len": MAX_NOTE_LEN,
    })


@router.post("/cases/{case_id}/review", dependencies=[Depends(verify_csrf)])
def save_review(case_id: int, status: str = Form(""), note: str = Form(""), seen: int = Form(...), user=Depends(require_user),
                conn: sqlite3.Connection = Depends(get_db)):
    """Save a case's review status and note (any signed-in user). It never changes score, band or ranking.

    `seen` is the alert count on the page the user read, so alerts that arrived since then still show as new.
    """
    if conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
        raise HTTPException(status_code=404, detail="No such case.")
    note = note.strip()
    if status not in STATUSES:
        return redirect(f"/cases/{case_id}", "error", "Choose New, Reviewed or Closed.")
    if len(note) > MAX_NOTE_LEN:
        return redirect(f"/cases/{case_id}", "error", f"A note can be at most {MAX_NOTE_LEN} characters.")
    key = "analysis_id, src_ips_json, dest_ips_json, first_seen"
    if status == "New" and not note:
        conn.execute(f"DELETE FROM case_reviews WHERE ({key}) IN (SELECT {key} FROM cases WHERE id = ?)", (case_id,))
    else:
        conn.execute(
            f"INSERT INTO case_reviews({key}, status, note, n_alerts, updated_at) "
            f"SELECT {key}, ?, ?, MIN(n_alerts, MAX(0, ?)), ? FROM cases WHERE id = ? "
            "ON CONFLICT DO UPDATE SET status = excluded.status, note = excluded.note, "
            "n_alerts = excluded.n_alerts, updated_at = excluded.updated_at",
            (status, note or None, seen, utcnow(), case_id))
    audit(conn, user["id"], "case_review", f"case {case_id}: {status}")
    return redirect(f"/cases/{case_id}", "ok", "Case status saved.")
