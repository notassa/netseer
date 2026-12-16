"""A13 live discovery scan: one arp-scan + nmap from the LAN NIC, imported as session devices.

The app writes the scan unit's EnvironmentFile (OUT_DIR), then asks sudo to start
`netseer-scan@<nic>.service`; the shell script runs arp-scan then nmap and drops the
`scan.start` / `scan.done` markers the app reads to know when the results are ready.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from netseer.src.engine.ingest import eve_dir
from netseer.src.engine.logger import own_identity
from netseer.src.engine.oui import vendor_for

SCAN_SLACK_S = 30


def unit(nic: str) -> str:
    """The systemd unit name for a discovery scan on `nic`."""
    return f"netseer-scan@{nic}.service"


def start_scan(data_dir: Path, analysis_id: int, lan_if: str) -> None:
    """Write the scan unit's EnvironmentFile, then start it through sudo."""
    out = eve_dir(data_dir, analysis_id).resolve()
    (Path(data_dir) / "eves").mkdir(parents=True, exist_ok=True)
    (Path(data_dir) / "eves" / f"scan-{lan_if}.env").write_text(f"OUT_DIR={out}\n")
    r = subprocess.run(["sudo", "-n", "systemctl", "start", unit(lan_if)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[:300])


def stop_scan(lan_if: str) -> None:
    """Stop the scan unit; a failure is ignored (the scan may already be done)."""
    subprocess.run(["sudo", "-n", "systemctl", "stop", unit(lan_if)], capture_output=True, text=True)


def scan_window(out: Path) -> tuple[float, float | None] | None:
    """(start epoch, end epoch incl. slack) of a scan; None before it starts; end None while it runs."""
    start = out / "scan.start"
    if not start.exists():
        return None
    try:
        t0 = float(start.read_text().strip())
    except (OSError, ValueError):
        return None
    done = out / "scan.done"
    if done.exists():
        try:
            return (t0, float(done.read_text().strip()) + SCAN_SLACK_S)
        except (OSError, ValueError):
            return None
    return (t0, None)


def parse_arp(text: str) -> dict[str, str]:
    """IP → lowercase MAC from arp-scan's one-host-per-line output; unparseable lines are skipped."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ip, mac = parts[0].strip(), parts[1].strip().lower()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out[ip] = mac
    return out


def parse_nmap(xml_text: str) -> dict[str, dict]:
    """IP → {mac, ports} from an nmap XML scan; {} on malformed XML."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}
    out: dict[str, dict] = {}
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip: str | None = None
        mac: str | None = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = (addr.get("addr") or "").lower() or None
        if not ip:
            continue
        ports = sorted(int(p.get("portid")) for p in host.iter("port")
                       if p.get("protocol") == "tcp"
                       and (st := p.find("state")) is not None and st.get("state") == "open")
        out[ip] = {"mac": mac, "ports": ports}
    return out


def import_scan(conn: sqlite3.Connection, analysis_id: int, out: Path, oui_csv: str) -> int:
    """Merge a finished scan's arp-scan + nmap results into `devices`; returns IPs imported. Idempotent."""
    if not (out / "scan.done").exists() or (out / "scan.imported").exists():
        return 0
    arp = parse_arp((out / "arp-scan.txt").read_text(errors="replace")) if (out / "arp-scan.txt").exists() else {}
    nmap = parse_nmap((out / "scan.xml").read_text(errors="replace")) if (out / "scan.xml").exists() else {}
    own = own_identity()[0]
    try:
        t = float((out / "scan.done").read_text().strip())
    except (OSError, ValueError):
        t = datetime.now(timezone.utc).timestamp()
    seen = datetime.fromtimestamp(t, timezone.utc).isoformat()
    imported = 0
    for ip in sorted(set(arp) | set(nmap)):
        if ip in own:
            continue
        mac = nmap.get(ip, {}).get("mac") or arp.get(ip)
        ports = nmap.get(ip, {}).get("ports", [])
        new_services = {(p, "TCP", None) for p in ports}
        existing = conn.execute("SELECT mac, vendor, services_json FROM devices WHERE analysis_id = ? AND ip = ?",
                                (analysis_id, ip)).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO devices(analysis_id, ip, mac, vendor, services_json, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (analysis_id, ip, mac, vendor_for(mac, oui_csv),
                 json.dumps([{"port": p, "proto": "TCP", "app": None} for p in ports]), seen, seen))
        else:
            services = {(s["port"], s["proto"], s["app"]) for s in json.loads(existing["services_json"] or "[]")}
            services |= new_services
            merged = json.dumps([{"port": p, "proto": pr, "app": a}
                                 for p, pr, a in sorted(services, key=lambda s: (s[0], s[1], s[2] or ""))])
            conn.execute("UPDATE devices SET mac = COALESCE(mac, ?), vendor = COALESCE(vendor, ?), "
                         "services_json = ? WHERE analysis_id = ? AND ip = ?",
                         (mac, vendor_for(mac, oui_csv), merged, analysis_id, ip))
        imported += 1
    (out / "scan.imported").write_text("done\n")
    return imported
