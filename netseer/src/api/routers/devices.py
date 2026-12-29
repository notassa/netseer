"""Devices page and Device Attribution (CONCEPTS A14, brief §6a step 3)."""

from __future__ import annotations

import ipaddress
import json
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request

from netseer.src.api.deps import (distinct_values, get_db, layout_context, order_by, page_qs, paging, redirect, render,
                                  require_admin, require_user, verify_csrf, verify_csrf_header)
from netseer.ai.summary import format_total
from netseer.src.api.routers.cases import case_rows
from netseer.src.config import get_setting
from netseer.src.database.db import audit
from netseer.src.engine import ti
from netseer.src.engine.acp import ensure_acp
from netseer.src.engine.constants import DEVICE_TYPE_LABEL
from netseer.src.engine.netmap import build_map
from netseer.src.engine.networks import ensure_networks
from netseer.src.engine.oui import ROUTER_MAC_MIN_IPS, is_randomised
from netseer.src.engine.scorer import device_alert_counts, device_bands, device_levels, risk_note

router = APIRouter()

TABS = ("map", "devices", "networks", "external")   # first is the default
MAX_SERVICES = 50  # services listed per device; the page says how many more there are
UNIDENTIFIED_RANK = {"ftp-data": 1, "failed": 2, None: 3}


def order_services(services: list[dict]) -> list[dict]:
    """Port order; a list too long to show in full puts the identified services first."""
    capped = len(services) > MAX_SERVICES
    return sorted(services, key=lambda s: (UNIDENTIFIED_RANK.get(s.get("app"), 0) if capped else 0,
                                           s["port"], s["proto"]))


def set_device_type(conn: sqlite3.Connection, device_id: int, device_type: str) -> None:
    """Record a device's type (context, not scored) and mark it attributed."""
    if device_type not in DEVICE_TYPE_LABEL:
        raise HTTPException(status_code=400, detail="Unknown device type.")
    conn.execute("UPDATE devices SET type = ?, attributed = 1 WHERE id = ?",
                 (device_type, device_id))


def _finish_attribution(conn: sqlite3.Connection, analysis_id: int) -> None:
    """Move the analysis to done once no device awaits attribution."""
    pending = conn.execute("SELECT 1 FROM devices WHERE analysis_id = ? AND attributed = 0", (analysis_id,)).fetchone()
    if pending is None:
        conn.execute("UPDATE analyses SET status = 'done' WHERE id = ? AND status = 'awaiting_attribution'",
                     (analysis_id,))


@router.get("/devices")
def devices_page(request: Request, user=Depends(require_user), conn: sqlite3.Connection = Depends(get_db)):
    """Inventory of internal hosts with the attribution modal for unattributed ones; `?tab=` picks the section."""
    tab = request.query_params.get("tab")
    tab = tab if tab in TABS else TABS[0]
    ctx = layout_context(request, conn, "devices")
    selected = ctx["selected"]
    devices, device_rows = [], []
    if selected is not None:
        ensure_acp(conn, selected)
        rows = conn.execute("SELECT * FROM devices WHERE analysis_id = ?", (selected["id"],)).fetchall()
        levels = device_levels(conn, selected["id"])
        counts = device_alert_counts(conn, selected["id"])
        bands = device_bands(conn, selected["id"])
        unit = get_setting(conn, "data_unit")
        vol = {r["ip"]: (r["b"], r["p"]) for r in conn.execute(
            "SELECT ip, SUM(packets) AS p, SUM(bytes) AS b FROM proto_stats "
            "WHERE analysis_id = ? AND kind = 'proto' GROUP BY ip", (selected["id"],))}
        for r in rows:
            d = dict(r)
            d["randomised"] = is_randomised(r["mac"])
            d["services"] = order_services(json.loads(r["services_json"] or "[]"))
            d["profile"] = json.loads(r["profile_json"] or "{}")
            d["risk_label"] = levels.get(r["ip"], "Unknown")
            d["risk_note"] = risk_note(counts.get(r["ip"]))
            d["worst_band"] = bands.get(r["ip"])
            if r["ip"] in vol:
                b, p = vol[r["ip"]]
                d["bytes_total"], d["packets_total"] = b, p
                d["volume"] = format_total(b, p, unit)[0]
                d["volume_sort"] = p if unit == "packet" else b
            else:
                d["bytes_total"], d["packets_total"] = 0, 0
                d["volume"] = None
                d["volume_sort"] = -1
            devices.append(d)
        devices.sort(key=lambda d: (ipaddress.ip_address(d["ip"]).version, int(ipaddress.ip_address(d["ip"]))))
        # hosts behind a router all carry the router's MAC; the real DB has one MAC on 253 IPv4 addresses.
        mac4: dict[str, int] = {}
        for d in devices:
            if d["mac"] is not None and ipaddress.ip_address(d["ip"]).version == 4:
                mac4[d["mac"].lower()] = mac4.get(d["mac"].lower(), 0) + 1
        groups: dict[str, list[dict]] = {}
        for d in devices:
            key = d["mac"].lower() if d["mac"] is not None and mac4.get(d["mac"].lower(), 0) < ROUTER_MAC_MIN_IPS else d["ip"]
            groups.setdefault(key, []).append(d)
        for members in groups.values():
            for m in members:
                m["siblings"] = [x["ip"] for x in members if x["ip"] != m["ip"]]
        for members in groups.values():
            primary = max(members, key=lambda d: d["risk"])
            row = dict(primary)
            row["members"] = members
            row["hostname"] = primary["hostname"] or next((m["hostname"] for m in members if m["hostname"]), None)
            first = [m["first_seen"] for m in members if m["first_seen"]]
            last = [m["last_seen"] for m in members if m["last_seen"]]
            row["first_seen"] = min(first) if first else None
            row["last_seen"] = max(last) if last else None
            row["attributed"] = all(m["attributed"] for m in members)
            b_total = sum(m["bytes_total"] for m in members)
            p_total = sum(m["packets_total"] for m in members)
            if any(m["volume"] is not None for m in members):
                row["volume"] = format_total(b_total, p_total, unit)[0]
                row["volume_sort"] = p_total if unit == "packet" else b_total
            else:
                row["volume"] = None
                row["volume_sort"] = -1
            seen: set = set()
            svc = []
            for m in members:
                for s in m["services"]:
                    k = (s["port"], s["proto"], s.get("app"))
                    if k not in seen:
                        seen.add(k)
                        svc.append(s)
            row["services"] = order_services(svc)
            device_rows.append(row)
    networks = ensure_networks(conn, selected) if selected is not None else []
    pending = [d for d in devices if not d["attributed"]]
    awaiting = selected is not None and (selected["status"] == "awaiting_attribution" or selected["mode"] == "live")
    return render(request, "devices.html", {
        **ctx,
        "devices": devices,
        "max_services": MAX_SERVICES,
        "device_rows": device_rows,
        "networks": networks,
        "pending": pending,
        "show_modal": bool(pending) and awaiting and tab == "devices",   # not again on every tab click
        "types": DEVICE_TYPE_LABEL,
        "data_unit": get_setting(conn, "data_unit"),
        "tab": tab,
        "ext_all": conn.execute("SELECT COUNT(*) FROM external_hosts WHERE analysis_id = ?",
                                (selected["id"],)).fetchone()[0] if selected is not None else 0,
        **(_externals(request, conn, selected["id"]) if selected is not None and tab == "external" else {}),
    })


EXTERNAL_SORT = {"ip": "ip", "hostname": "hostname", "direction": "direction", "first": "first_seen",
                 "last": "last_seen", "flows": "n_flows", "bytes": "bytes", "alerts": "n_alerts"}


def _externals(request: Request, conn: sqlite3.Connection, analysis_id: int) -> dict:
    """External sources table: every IP outside the LAN CIDRs, paged, searchable and server-sorted."""
    params = {k: v for k, v in request.query_params.items() if v}
    where, args = "analysis_id = ?", [analysis_id]
    if params.get("ext_q"):
        where += " AND (ip LIKE ? OR hostname LIKE ?)"
        args += [f"%{params['ext_q']}%"] * 2
    total = conn.execute(f"SELECT COUNT(*) FROM external_hosts WHERE {where}", args).fetchone()[0]
    pg = paging(params, total)
    order = order_by(params, EXTERNAL_SORT, "n_alerts DESC, bytes DESC")
    rows = [dict(r) | {"ports": json.loads(r["ports_json"] or "[]"), "peers": json.loads(r["peers_json"] or "[]")}
            for r in conn.execute(f"SELECT * FROM external_hosts WHERE {where} ORDER BY {order}, id LIMIT ? OFFSET ?",
                                  (*args, pg["limit"], pg["offset"]))]
    return {
        "externals": rows, "ext_total": total, "ext_pg": pg,
        "ext_q": params.get("ext_q", ""),
        "ext_qs": page_qs(params),
        "ext_options": distinct_values(conn, "SELECT ip AS v FROM external_hosts WHERE analysis_id = ? UNION ALL "
                                             "SELECT hostname FROM external_hosts WHERE analysis_id = ?",
                                       (analysis_id, analysis_id)),
    }


@router.get("/api/analyses/{analysis_id}/protocols")
def protocols(analysis_id: int, ip: str = "", user=Depends(require_user), conn: sqlite3.Connection = Depends(get_db)):
    """Per-protocol, per-app and per-destination-port traffic for one device (whole network when `ip` is empty), for the pie charts."""
    if conn.execute("SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)).fetchone() is None:
        raise HTTPException(status_code=404, detail="No such analysis.")

    def rows(kind: str) -> list[dict]:
        return [{"name": r["name"], "flows": r["flows"], "packets": r["packets"], "bytes": r["bytes"]}
                for r in conn.execute("SELECT name, flows, packets, bytes FROM proto_stats "
                                      "WHERE analysis_id = ? AND ip = ? AND kind = ? ORDER BY bytes DESC, name",
                                      (analysis_id, ip, kind))]

    metric = "packets" if get_setting(conn, "data_unit") == "packet" else "bytes"

    def ports() -> list[dict]:
        # Whole network only; a session can hold ~100k distinct ports, so rank and fold in SQL.
        if ip:
            return []
        top = [{"name": r["name"], "flows": r["flows"], "packets": r["packets"], "bytes": r["bytes"]}
               for r in conn.execute(f"SELECT name, flows, packets, bytes FROM proto_stats "
                                     f"WHERE analysis_id = ? AND ip = '' AND kind = 'port' "
                                     f"ORDER BY {metric} DESC, name LIMIT 8", (analysis_id,))]
        if len(top) <= 7:
            return top
        rest = conn.execute("SELECT COUNT(*) AS n, COALESCE(SUM(flows), 0) AS flows, COALESCE(SUM(packets), 0) AS packets, "
                            "COALESCE(SUM(bytes), 0) AS bytes FROM proto_stats "
                            f"WHERE analysis_id = ? AND ip = '' AND kind = 'port' AND name NOT IN "
                            f"({', '.join('?' * 7)})", (analysis_id, *[r["name"] for r in top[:7]])).fetchone()
        other = f"Other ({rest['n']} port{'s' if rest['n'] != 1 else ''})"
        return top[:7] + [{"name": other, "flows": rest["flows"], "packets": rest["packets"],
                           "bytes": rest["bytes"]}]

    return {"proto": rows("proto"), "app": rows("app"), "port": ports()}


@router.get("/api/analyses/{analysis_id}/map")
def network_map(analysis_id: int, user=Depends(require_user), conn: sqlite3.Connection = Depends(get_db)):
    """Nodes and edges of the Devices network map (Cytoscape.js elements)."""
    analysis = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if analysis is None:
        raise HTTPException(status_code=404, detail="No such analysis.")
    ensure_networks(conn, analysis)
    return build_map(conn, analysis_id)


@router.post("/devices/attribute", dependencies=[Depends(verify_csrf)])
async def attribute(request: Request, admin=Depends(require_admin), conn: sqlite3.Connection = Depends(get_db)):
    """Save the attribution modal: `type_<id>` fields, or `skip` to keep the rest Unknown."""
    form = await request.form()
    analysis_id = int(form.get("analysis_id", "0") or 0)
    ids = {r["id"] for r in conn.execute("SELECT id FROM devices WHERE analysis_id = ? AND attributed = 0",
                                         (analysis_id,))}
    skip = form.get("action") == "skip"
    for device_id in ids:
        chosen = "unknown" if skip else str(form.get(f"type_{device_id}", "unknown"))
        set_device_type(conn, device_id, chosen)
    _finish_attribution(conn, analysis_id)
    audit(conn, admin["id"], "attribution_saved", f"analysis {analysis_id}: {len(ids)} devices{' (skipped)' if skip else ''}")
    return redirect("/devices?tab=devices", "ok", "Device types saved." if not skip else "Devices kept as Unknown. You can change them any time.")


@router.post("/devices/{device_id}/type", dependencies=[Depends(verify_csrf)])
async def change_type(device_id: int, request: Request, admin=Depends(require_admin),
                      conn: sqlite3.Connection = Depends(get_db)):
    """Change one device's type from the Devices table (context only, not scored)."""
    row = conn.execute("SELECT analysis_id, ip FROM devices WHERE id = ?", (device_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such device.")
    form = await request.form()
    device_type = str(form.get("type", ""))
    set_device_type(conn, device_id, device_type)
    extra = 0
    for other in form.getlist("also"):
        if not other.isdigit():
            continue
        other_row = conn.execute("SELECT id, ip FROM devices WHERE id = ? AND analysis_id = ?",
                                 (other, row["analysis_id"])).fetchone()
        if other_row is None:
            continue
        set_device_type(conn, other_row["id"], device_type)
        audit(conn, admin["id"], "device_type", f"{other_row['ip']} → {device_type}")
        extra += 1
    _finish_attribution(conn, row["analysis_id"])
    audit(conn, admin["id"], "device_type", f"{row['ip']} → {device_type}")
    message = f"{row['ip']} is now {DEVICE_TYPE_LABEL[device_type]}."
    if extra:
        message = f"{row['ip']} and {extra} more are now {DEVICE_TYPE_LABEL[device_type]}."
    return redirect("/devices?tab=devices", "ok", message)


@router.get("/api/devices/{device_id}/cases")
def device_cases(device_id: int, user=Depends(require_user), conn: sqlite3.Connection = Depends(get_db)):
    """Cases that involve one device, for its pop-up on the Devices page."""
    row = conn.execute("SELECT analysis_id, ip FROM devices WHERE id = ?", (device_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such device.")
    return [{"id": i["id"], "title": i["title"], "band": i["band"]}
            for i in case_rows(conn, row["analysis_id"])
            if row["ip"] in i["src_ips"] or row["ip"] in i["dest_ips"]]


@router.post("/api/ti/{ip}", dependencies=[Depends(verify_csrf_header)])
def ti_lookup(ip: str, user=Depends(require_user), conn: sqlite3.Connection = Depends(get_db)) -> dict:
    """On-demand reputation lookup of one external IP for the Devices pop-up (cached first)."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not an IP address.")
    return ti.lookup_one(conn, ip)
