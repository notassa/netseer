"""ACP 1 Normalise + 2 Preliminary enrich: eve.json → alerts, devices and packet statistics.

Missing values are stored as NULL (shown as "unknown"); nothing is guessed (CONCEPTS A2).
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from netseer.src.engine.evidence import NetEvidence
from netseer.src.engine.oui import is_unicast, vendor_for
from netseer.src.engine.rules import SCAN_MIN_PORTS, SCAN_MIN_SENSITIVE, SENSITIVE_PORTS

ALERT_BATCH = 1000
PROGRESS_EVERY = 5000
NULL_IPS = {"0.0.0.0", "255.255.255.255"}
TAILSCALE_PORT = 41641         # Tailscale's default WireGuard UDP port
SCAN_SID = 9000001
TRAFFIC_BUCKET_S = 5           # traffic_stats bucket width in seconds
PROFILE_MAX = 5                # max distinct values kept per software-profile field
OWN_HOSTNAME = "NetSeer"       # the machine's own device name in every analysis

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@lru_cache(maxsize=4)
def load_classtypes(path: str) -> dict[str, str]:
    """Map classtype description → short name from Suricata's classification.config.

    eve.json alerts carry only the description (`alert.category`); the short name (e.g. `attempted-recon`)
    is what the risk model (CONCEPTS A5.2 I3) uses.
    """
    table: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return table
    for line in lines:
        if line.startswith("config classification:"):
            parts = [p.strip() for p in line.split(":", 1)[1].split(",")]
            if len(parts) >= 2:
                table[parts[1]] = parts[0]
    return table


def parse_networks(cidrs: Iterable[str]) -> list[IPNetwork]:
    """Parse the LAN CIDR setting."""
    return [ipaddress.ip_network(c, strict=False) for c in cidrs]


def is_internal(ip: str | None, nets: list[IPNetwork]) -> bool:
    """True for a unicast address inside the LAN CIDRs."""
    if not ip or ip in NULL_IPS:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified:
        return False
    return any(addr in net for net in nets if net.version == addr.version)


def _on_lan(ip: str | None, nets: list[IPNetwork]) -> bool:
    """Link-local, multicast and broadcast traffic never leaves the LAN, so it is not egress."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified or str(addr) == "255.255.255.255":
        return True
    return any(addr in net for net in nets if net.version == addr.version)


def direction(src: str | None, dest: str | None, nets: list[IPNetwork]) -> str | None:
    """Traffic direction relative to the LAN: ext->int, int->ext, int->int or ext->ext."""
    if not src or not dest:
        return None
    s = "int" if is_internal(src, nets) else "ext"
    d = "int" if is_internal(dest, nets) else "ext"
    return f"{s}->{d}"


def to_utc(ts: str | None) -> str | None:
    """Normalise a Suricata timestamp (e.g. 2025-10-09T09:53:20.080000+0000) to ISO-8601 UTC."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts).astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


def spread_minutes(start: str, end: str, packets: int, nbytes: int) -> list[tuple[str, int, int]]:
    """Split a flow's packets/bytes evenly over the UTC minutes it spans (remainder to the first minute)."""
    t0 = datetime.fromisoformat(start).replace(second=0, microsecond=0)
    t1 = max(datetime.fromisoformat(end).replace(second=0, microsecond=0), t0)
    n = int((t1 - t0).total_seconds() // 60) + 1
    return [((t0 + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M"),
             packets // n + (packets % n if i == 0 else 0), nbytes // n + (nbytes % n if i == 0 else 0))
            for i in range(n)]


def spread_seconds(start: str, end: str, packets: int, nbytes: int,
                   width: int = TRAFFIC_BUCKET_S) -> list[tuple[int, int, int]]:
    """Split a flow's packets/bytes evenly over UTC epoch `width`-second buckets (remainder to the first)."""
    t0 = int(datetime.fromisoformat(start).timestamp()) // width * width
    t1 = max(int(datetime.fromisoformat(end).timestamp()) // width * width, t0)
    n = (t1 - t0) // width + 1
    return [(t0 + i * width,
             packets // n + (packets % n if i == 0 else 0), nbytes // n + (nbytes % n if i == 0 else 0))
            for i in range(n)]


def _first(meta: dict[str, Any], key: str) -> str | None:
    values = meta.get(key) or []
    return values[0] if values else None


def _joined(meta: dict[str, Any], key: str) -> str | None:
    values = meta.get(key) or []
    return ",".join(values) if values else None


_MDNS_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)


def _valid_name(name: str | None) -> str | None:
    """The name unchanged, or None when empty, unprintable, byte-escaped, or overlong."""
    if not name or not name.isprintable() or "\\x" in name or len(name) > 253:
        return None
    return name


def _mdns_name(name: str | None) -> str | None:
    """An mDNS name with its trailing dot stripped, or None for privacy/random names."""
    name = _valid_name(name)
    if not name:
        return None
    name = name.rstrip(".")
    label = name.split(".", 1)[0]
    if _MDNS_UUID.fullmatch(label) or re.fullmatch(r"[0-9a-f]{12,}", label, re.IGNORECASE):
        return None
    return name


@dataclass
class _Host:
    first_seen: str | None = None
    last_seen: str | None = None
    active: bool = False                     # sent traffic, or answered a flow
    macs: Counter = field(default_factory=Counter)
    services: set[tuple[int, str, str | None]] = field(default_factory=set)
    profile: dict[str, set[str]] = field(default_factory=dict)

    def seen(self, ts: str | None) -> None:
        if ts:
            self.first_seen = min(self.first_seen or ts, ts)
            self.last_seen = max(self.last_seen or ts, ts)

    def add(self, key: str, value: Any) -> None:
        """Record one distinct profile value, capped at PROFILE_MAX per key."""
        if not isinstance(value, str) or not value:
            return
        values = self.profile.setdefault(key, set())
        if len(values) < PROFILE_MAX:
            values.add(value)


@dataclass
class _External:
    first_seen: str | None = None
    last_seen: str | None = None
    n_flows: int = 0
    n_alerts: int = 0
    bytes: int = 0
    inbound: bool = False                    # it opened a flow toward an internal host
    outbound: bool = False                   # an internal host opened a flow toward it
    ports: set[int] = field(default_factory=set)
    peers: set[str] = field(default_factory=set)
    names: Counter = field(default_factory=Counter)   # HTTP host / TLS SNI seen toward it

    def seen(self, ts: str | None) -> None:
        if ts:
            self.first_seen = min(self.first_seen or ts, ts)
            self.last_seen = max(self.last_seen or ts, ts)


EXTERNAL_LIST_CAP = 20


def is_external(ip: str | None, nets: list[IPNetwork]) -> bool:
    """True for a routable unicast address outside the LAN CIDRs (not broadcast, link-local, loopback...)."""
    if not ip or ip in NULL_IPS or is_internal(ip, nets):
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified or addr.is_link_local or addr.is_loopback
                or addr.is_reserved)


def canonical_ip(ip: str | None) -> str | None:
    """The address in one standard spelling (Suricata writes IPv6 in full), or None if it is not an IP."""
    try:
        return str(ipaddress.ip_address(ip))
    except (TypeError, ValueError):
        return None


def own_identity() -> tuple[frozenset[str], frozenset[str]]:
    """NetSeer's own (IPs, MACs) from `ip -j addr`, for naming the machine in every analysis."""
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True)
        interfaces = json.loads(out.stdout or "[]")
    except (OSError, ValueError):
        return (frozenset(), frozenset())
    ips: set[str] = set()
    macs: set[str] = set()
    for iface in interfaces:
        if iface.get("ifname") == "lo":
            continue
        for addr in iface.get("addr_info") or []:
            if addr.get("scope") == "link":
                continue
            ip = canonical_ip(addr.get("local"))
            if ip:
                ips.add(ip)
        mac = (iface.get("address") or "").lower()
        if mac and mac != "00:00:00:00:00:00":
            macs.add(mac)
    return (frozenset(ips), frozenset(macs))


def is_own_traffic(event: dict[str, Any], own_ips: frozenset[str]) -> bool:
    """True for an alert on a flow this machine started, or on Tailscale UDP to or from it."""
    if not own_ips:
        return False
    src, dest = canonical_ip(event.get("src_ip")), canonical_ip(event.get("dest_ip"))
    starter = canonical_ip((event.get("flow") or {}).get("src_ip")) or src
    if starter in own_ips:
        return True
    return event.get("proto") == "UDP" and TAILSCALE_PORT in (event.get("src_port"), event.get("dest_port")) \
        and (src in own_ips or dest in own_ips)


def merge_services(*lists: Iterable[dict]) -> list[dict]:
    """Merge service entries into unique {port, proto, app} dicts: the proto is lowercased, entries are unique
    by (port, proto, app), a bare (app None) entry is dropped when the same port+proto also has a named app,
    and the result is sorted by (port, proto, app or "")."""
    entries = {(int(s["port"]), str(s.get("proto") or "").lower(), s.get("app")) for lst in lists for s in lst}
    named = {(port, proto) for port, proto, app in entries if app is not None}
    services = [(port, proto, app) for port, proto, app in entries if app is not None or (port, proto) not in named]
    services.sort(key=lambda s: (s[0], s[1], s[2] or ""))
    return [{"port": p, "proto": pr, "app": a} for p, pr, a in services]


@dataclass
class EveLogger:
    """Streams eve.json events for one analysis and writes the normalised, enriched rows.

    A device is an internal IP that sent traffic or answered a flow, so broadcast addresses and
    unanswered scan targets do not become phantom devices.
    """

    analysis_id: int
    nets: list[IPNetwork]
    oui_csv: str
    classtypes: dict[str, str]
    own_tx: bool = True                    # False: the caller owns BEGIN/COMMIT around feed+finish (live tick)
    n_events: int = 0
    n_alerts: int = 0
    n_bad_lines: int = 0
    n_ignored: int = 0
    own_ips: frozenset[str] = frozenset()
    own_host: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset())  # NetSeer's own (IPs, MACs), always applied; unlike own_ips it does not depend on the ignore_own_traffic setting
    own_scan: tuple[frozenset[str], float, float | None] | None = None  # NetSeer's IPs, scan start epoch, scan end epoch incl. slack or None = still running
    _alerts: list[tuple] = field(default_factory=list)
    _hosts: dict[str, _Host] = field(default_factory=dict)
    _mac_hostname: dict[str, str] = field(default_factory=dict)
    _mac_ip: dict[str, str] = field(default_factory=dict)
    _packets: dict[str, list[int]] = field(default_factory=dict)
    _traffic: dict[int, list[int]] = field(default_factory=dict)
    _externals: dict[str, _External] = field(default_factory=dict)
    _dns_names: dict[str, str] = field(default_factory=dict)     # IP → name, from DNS answers
    _mdns_names: dict[str, str] = field(default_factory=dict)    # IP → name, from mDNS responses
    _web_named: set[str] = field(default_factory=set)            # external IPs named by HTTP/TLS, which DNS never replaces
    _protos: dict[tuple[str, str, str], list[int]] = field(default_factory=dict)   # (ip, kind, name) → [flows, packets, bytes]
    _scan: dict[tuple[str, str, str, str], list] = field(default_factory=dict)   # (src, dest, proto, minute) → [first start, probed ports, alert raised]
    evidence: NetEvidence = field(default_factory=NetEvidence)   # subnet/VLAN evidence and map links (A17)

    def _internal(self, ip: str | None) -> bool:
        return is_internal(ip, self.nets)

    def feed(self, conn: sqlite3.Connection, line: str) -> None:
        """Process one eve.json line."""
        line = line.strip()
        if not line:
            return
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            self.n_bad_lines += 1
            return
        etype = event.get("event_type")
        if etype == "stats":
            return
        self.n_events += 1
        if etype == "alert" and is_own_traffic(event, self.own_ips):
            self.n_ignored += 1                  # before host/external tracking, so it adds no alert counts
            return
        ts = to_utc(event.get("timestamp"))
        if etype == "alert" and self.own_scan is not None and is_own_traffic(event, self.own_scan[0]) \
                and self._in_own_scan(ts):
            self.n_ignored += 1                  # NetSeer's own scan traffic within its window
            return
        if etype == "flow":
            # Flows flushed at the end of a pcap carry an unrelated `timestamp`; their own start/end are reliable.
            flow = event.get("flow") or {}
            times = [to_utc(flow.get("start")), to_utc(flow.get("end"))]
        else:
            times = [ts]
        self._track_hosts(event, times)
        self._profile(event, etype)
        self._track_externals(event, etype, times)
        self.evidence.observe(event, etype, self._internal, times)
        if etype == "alert":
            self._alerts.append(self._alert_row(event, ts, line))
            if len(self._alerts) >= ALERT_BATCH:
                self._flush_alerts(conn)
        elif etype == "flow":
            self._flow(event)
        elif etype == "dhcp":
            self._dhcp(event.get("dhcp") or {})
        elif etype == "mdns":
            self._mdns(event)

    def _alert_row(self, event: dict[str, Any], ts: str | None, raw: str) -> tuple:
        alert = event.get("alert") or {}
        meta = alert.get("metadata") or {}
        category = alert.get("category")
        classtype = self.classtypes.get(category or "")
        if (alert.get("signature") or "").startswith("ET SCAN"):
            classtype = "attempted-recon"     # ET files many scans under bad-unknown/misc; the raw JSON keeps the rule's
        return (
            self.analysis_id, ts, event.get("flow_id"), event.get("src_ip"), event.get("src_port"),
            event.get("dest_ip"), event.get("dest_port"), event.get("proto"), event.get("app_proto"),
            alert.get("signature_id"), alert.get("signature"), category, classtype,
            alert.get("severity"), _first(meta, "signature_severity"), _joined(meta, "mitre_tactic_id"),
            _joined(meta, "mitre_technique_id"), direction(event.get("src_ip"), event.get("dest_ip"), self.nets), raw,
        )

    def _host(self, ip: str | None) -> _Host | None:
        if not is_internal(ip, self.nets):
            return None
        return self._hosts.setdefault(ip, _Host())

    def _track_hosts(self, event: dict[str, Any], times: list[str | None]) -> None:
        ether = event.get("ether") or {}
        src_macs = ether.get("src_macs") or ([ether["src_mac"]] if ether.get("src_mac") else [])
        dest_macs = ether.get("dest_macs") or ([ether["dest_mac"]] if ether.get("dest_mac") else [])
        for ip, macs, is_src in ((event.get("src_ip"), src_macs, True), (event.get("dest_ip"), dest_macs, False)):
            host = self._host(ip)
            if host is None:
                continue
            for ts in times:
                host.seen(ts)
            if is_src:
                host.active = True
            for mac in macs:
                if is_unicast(mac):
                    host.macs[mac.lower()] += 1

    def _profile(self, event: dict[str, Any], etype: str | None) -> None:
        """Accumulate the software profile fields an http/tls/ssh event carries about its hosts."""
        client = self._host(event.get("src_ip"))
        server = self._host(event.get("dest_ip"))
        if etype == "http":
            if client is not None:
                client.add("user_agents", (event.get("http") or {}).get("http_user_agent"))
        elif etype == "tls":
            tls = event.get("tls") or {}
            if client is not None:
                client.add("ja3", (tls.get("ja3") or {}).get("hash"))
                client.add("ja4", tls.get("ja4"))
            if server is not None:
                server.add("tls_subject", tls.get("subject"))
                server.add("tls_issuer", tls.get("issuerdn"))
        elif etype == "ssh":
            ssh = event.get("ssh") or {}
            if client is not None:
                client.add("ssh_client", (ssh.get("client") or {}).get("software_version"))
            if server is not None:
                server.add("ssh_server", (ssh.get("server") or {}).get("software_version"))

    def _track_externals(self, event: dict[str, Any], etype: str | None, times: list[str | None]) -> None:
        src, dest = event.get("src_ip"), event.get("dest_ip")
        if etype == "dns":
            for answer in (event.get("dns") or {}).get("answers") or []:
                rrname = _valid_name(answer.get("rrname"))
                if answer.get("rrtype") in ("A", "AAAA") and answer.get("rdata") and rrname:
                    self._dns_names[answer["rdata"]] = rrname
        for ip, other, is_src in ((src, dest, True), (dest, src, False)):
            if not is_external(ip, self.nets):
                continue
            ext = self._externals.setdefault(ip, _External())
            for ts in times:
                ext.seen(ts)
            internal_peer = is_internal(other, self.nets)
            if internal_peer and len(ext.peers) < EXTERNAL_LIST_CAP:
                ext.peers.add(other)
            if etype == "alert":
                ext.n_alerts += 1
            elif etype == "flow":
                flow = event.get("flow") or {}
                ext.n_flows += 1
                ext.bytes += int(flow.get("bytes_toserver") or 0) + int(flow.get("bytes_toclient") or 0)
                if internal_peer:
                    ext.inbound |= is_src
                    ext.outbound |= not is_src
                if not is_src and event.get("dest_port") is not None and len(ext.ports) < EXTERNAL_LIST_CAP:
                    ext.ports.add(int(event["dest_port"]))
            elif not is_src:
                name = _valid_name((event.get("http") or {}).get("hostname")) or _valid_name((event.get("tls") or {}).get("sni"))
                if name:
                    ext.names[name] += 1
                    self._web_named.add(ip)

    def _flow(self, event: dict[str, Any]) -> None:
        flow = event.get("flow") or {}
        start = to_utc(flow.get("start"))
        packets = int(flow.get("pkts_toserver") or 0) + int(flow.get("pkts_toclient") or 0)
        nbytes = int(flow.get("bytes_toserver") or 0) + int(flow.get("bytes_toclient") or 0)
        if (event.get("proto") in ("TCP", "UDP") and event.get("dest_port") is not None and start
                and self._internal(event.get("src_ip"))):
            probe = self._scan.setdefault(
                (event.get("src_ip"), event.get("dest_ip"), event.get("proto"), start[:16]), [start, set(), False])
            probe[0] = min(probe[0], start)
            probe[1].add(int(event["dest_port"]))
        if start:
            end = to_utc(flow.get("end")) or start
            for minute, p, b in spread_minutes(start, end, packets, nbytes):
                bucket = self._packets.setdefault(minute, [0] * 2)
                bucket[0] += p
                bucket[1] += b
            src, dest = event.get("src_ip"), event.get("dest_ip")
            # Split by packet direction, not by who opened the flow: leg 1 is src->dest, leg 2 is dest->src.
            for frm, to, p, b in ((src, dest, int(flow.get("pkts_toserver") or 0), int(flow.get("bytes_toserver") or 0)),
                                  (dest, src, int(flow.get("pkts_toclient") or 0), int(flow.get("bytes_toclient") or 0))):
                if not (p or b):
                    continue
                kind = (_on_lan(frm, self.nets), _on_lan(to, self.nets))
                idx = 0 if kind == (True, True) else 2 if kind == (True, False) else 4 if kind == (False, True) else None
                if idx is None:
                    continue
                for second, sp, sb in spread_seconds(start, end, p, b):
                    bucket = self._traffic.setdefault(second, [0] * 6)
                    bucket[idx] += sp
                    bucket[idx + 1] += sb
        self._proto(event, packets, nbytes)
        server = self._host(event.get("dest_ip"))
        if server is None:
            return
        proto = (event.get("proto") or "").lower()
        answered = int(flow.get("pkts_toclient") or 0) > 0
        if answered:
            server.active = True
        tc_flags = int((event.get("tcp") or {}).get("tcp_flags_tc") or "0", 16)
        offered = (proto == "tcp" and tc_flags & 0x12 == 0x12) or (proto == "udp" and answered)
        if offered and event.get("dest_port") is not None:
            server.services.add((int(event["dest_port"]), proto, event.get("app_proto")))

    def _dhcp(self, dhcp: dict[str, Any]) -> None:
        mac = (dhcp.get("client_mac") or "").lower()
        if not mac or mac == "00:00:00:00:00:00":
            return
        hostname = _valid_name(dhcp.get("hostname"))
        if hostname:
            self._mac_hostname[mac] = hostname
        for key in ("assigned_ip", "client_ip"):
            ip = dhcp.get(key)
            if ip and ip not in NULL_IPS:
                for old in [m for m, held in self._mac_ip.items() if held == ip and m != mac]:
                    del self._mac_ip[old]      # the address moved: its earlier holder must not name the new one
                self._mac_ip[mac] = ip

    def _proto(self, event: dict[str, Any], packets: int, nbytes: int) -> None:
        """Accumulate transport, app and destination-port counts (whole network + per internal device)."""
        proto = (event.get("proto") or "unknown").upper()
        app = event.get("app_proto")
        app = "unknown" if not app or app == "failed" else app
        src, dest = event.get("src_ip"), event.get("dest_ip")
        keys: list[tuple[str, str, str]] = []
        if _on_lan(src, self.nets) or _on_lan(dest, self.nets):
            keys += [("", "proto", proto), ("", "app", app)]
            if event.get("dest_port") is not None:
                keys.append(("", "port", f"{proto} {event['dest_port']}"))
        for ip in {ip for ip in (src, dest) if is_internal(ip, self.nets)}:
            keys += [(ip, "proto", proto), (ip, "app", app)]
        for key in keys:
            row = self._protos.setdefault(key, [0, 0, 0])
            row[0] += 1
            row[1] += packets
            row[2] += nbytes

    def _mdns(self, event: dict[str, Any]) -> None:
        mdns = event.get("mdns") or {}
        if mdns.get("type") != "response":
            return
        src = event.get("src_ip")
        host = self._host(src)
        if host is None:
            return
        for rec in (mdns.get("answers") or []) + (mdns.get("additionals") or []) + (mdns.get("authorities") or []):
            a = rec.get("a") or rec.get("aaaa")
            if a:
                name = _mdns_name(rec.get("rrname"))
                if name:
                    self._mdns_names[a] = name
                    self._mdns_names.setdefault(src, name)
            srv = rec.get("srv")
            if isinstance(srv, dict):
                name = _mdns_name(srv.get("name"))
                if name:
                    self._mdns_names.setdefault(src, name)
                port = srv.get("port")
                if port is not None:
                    rrname = rec.get("rrname") or ""
                    service = next((label[1:] for label in rrname.split(".") if label.startswith("_")), "mdns") or "mdns"
                    proto = "tcp" if "._tcp." in rrname else "udp"
                    host.services.add((int(port), proto, service))

    def _flush_alerts(self, conn: sqlite3.Connection) -> None:
        if not self._alerts:
            return
        if self.own_tx:
            conn.execute("BEGIN")
        conn.executemany(
            "INSERT INTO alerts(analysis_id, ts, flow_id, src_ip, src_port, dest_ip, dest_port, proto, app_proto, "
            "sid, signature, category, classtype, priority, sig_severity, mitre_tactic, mitre_technique, direction, "
            "raw_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            self._alerts,
        )
        if self.own_tx:
            conn.execute("COMMIT")
        self.n_alerts += len(self._alerts)
        self._alerts.clear()

    def _hostname_for(self, ip: str, mac: str | None) -> str | None:
        # A known MAC decides, so another capture reusing NetSeer's IP is not named; IP only without a MAC (SLL).
        if (mac.lower() in self.own_host[1]) if mac else (canonical_ip(ip) in self.own_host[0]):
            return OWN_HOSTNAME
        if mac and mac in self._mac_hostname:
            return self._mac_hostname[mac]
        for dhcp_mac, dhcp_ip in self._mac_ip.items():
            if dhcp_ip == ip and dhcp_mac in self._mac_hostname:
                return self._mac_hostname[dhcp_mac]
        return self._mdns_names.get(ip)

    def _in_own_scan(self, ts: str | None) -> bool:
        """True when `ts` falls inside NetSeer's discovery scan window."""
        if self.own_scan is None or not ts:
            return False
        try:
            t = datetime.fromisoformat(ts).timestamp()
        except ValueError:
            return False
        start, end = self.own_scan[1], self.own_scan[2]
        return t >= start and (end is None or t <= end)

    def _scan_alerts(self) -> None:
        """NetSeer's port-scan check: one alert per (source, host, transport, minute).

        An internal source reaching >= SCAN_MIN_PORTS distinct ports, or >= SCAN_MIN_SENSITIVE
        sensitive ports, on one host within the same clock minute over one transport raises one
        alert. Suricata has no port-scan tracker, and ET SCAN rules mostly need $EXTERNAL_NET →
        $HOME_NET. Live mode carries `_scan` from tick to tick, so its title counts the ports
        seen when the limit was reached. shortcut: a scan slower than SCAN_MIN_PORTS ports per
        minute is missed; add a longer window if that matters.
        """
        for (src, dest, proto, _minute), probe in self._scan.items():
            first, ports, raised = probe
            if raised:
                continue
            sensitive = len(ports & SENSITIVE_PORTS)
            if len(ports) < SCAN_MIN_PORTS and sensitive < SCAN_MIN_SENSITIVE:
                continue
            if canonical_ip(src) in self.own_ips:
                continue
            if self.own_scan is not None and canonical_ip(src) in self.own_scan[0] and self._in_own_scan(first):
                continue
            event = {"timestamp": first, "event_type": "alert", "src_ip": src, "dest_ip": dest, "proto": proto,
                     "alert": {"signature_id": SCAN_SID, "signature": f"NETSEER Port scan: {len(ports)} ports probed",
                               "category": "Attempted Information Leak", "severity": 3,
                               "metadata": {"mitre_tactic_id": ["TA0007"], "mitre_technique_id": ["T1046"]}},
                     "netseer": {"ports": sorted(ports)[:100]}}
            self._alerts.append(self._alert_row(event, first, json.dumps(event)))
            probe[2] = True

    def finish(self, conn: sqlite3.Connection) -> None:
        """Write remaining alerts, devices and packet statistics, and update the analysis counters."""
        self._scan_alerts()
        self._flush_alerts(conn)
        if self.own_tx:
            conn.execute("BEGIN IMMEDIATE")   # reads before it writes: a plain BEGIN fails at once if a page commits in between
        try:
            self._write_rows(conn)
            if self.own_tx:
                conn.execute("COMMIT")
        except Exception:
            if self.own_tx:
                conn.execute("ROLLBACK")   # never leave it open: the caller's failure record would be rolled back with it
            raise

    def _write_rows(self, conn: sqlite3.Connection) -> None:
        """Devices, statistics, external hosts, links, names and counters (inside finish's transaction)."""
        for ip, host in self._hosts.items():
            if not host.active:
                continue
            mac = host.macs.most_common(1)[0][0] if host.macs else None
            self._upsert_device(conn, ip, host, mac)
        for minute, bucket in self._packets.items():
            packets, nbytes = bucket
            conn.execute(
                "INSERT INTO packet_stats(analysis_id, minute, packets, bytes) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(analysis_id, minute) DO UPDATE SET packets = packets + excluded.packets, "
                "bytes = bytes + excluded.bytes",
                (self.analysis_id, minute, packets, nbytes),
            )
        for second, bucket in self._traffic.items():
            ii_p, ii_b, ie_p, ie_b, ei_p, ei_b = bucket
            conn.execute(
                "INSERT INTO traffic_stats(analysis_id, second, ii_packets, ii_bytes, ie_packets, ie_bytes, "
                "ei_packets, ei_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(analysis_id, second) DO UPDATE SET ii_packets = ii_packets + excluded.ii_packets, "
                "ii_bytes = ii_bytes + excluded.ii_bytes, ie_packets = ie_packets + excluded.ie_packets, "
                "ie_bytes = ie_bytes + excluded.ie_bytes, ei_packets = ei_packets + excluded.ei_packets, "
                "ei_bytes = ei_bytes + excluded.ei_bytes",
                (self.analysis_id, second, ii_p, ii_b, ie_p, ie_b, ei_p, ei_b),
            )
        for (ip, kind, name), (flows, packets, nbytes) in self._protos.items():
            conn.execute(
                "INSERT INTO proto_stats(analysis_id, ip, kind, name, flows, packets, bytes) VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(analysis_id, ip, kind, name) DO UPDATE SET flows = flows + excluded.flows, "
                "packets = packets + excluded.packets, bytes = bytes + excluded.bytes",
                (self.analysis_id, ip, kind, name, flows, packets, nbytes),
            )
        for ip, ext in self._externals.items():
            hostname = ext.names.most_common(1)[0][0] if ext.names else None
            existing = conn.execute(
                "SELECT direction, ports_json, peers_json FROM external_hosts WHERE analysis_id = ? AND ip = ?",
                (self.analysis_id, ip),
            ).fetchone()
            old_direction, old_ports, old_peers = existing or (None, None, None)
            old_ports, old_peers = json.loads(old_ports or "[]"), json.loads(old_peers or "[]")
            ports = (old_ports + sorted(ext.ports - set(old_ports)))[:EXTERNAL_LIST_CAP]
            peers = (old_peers + sorted(ext.peers - set(old_peers), key=ipaddress.ip_address))[:EXTERNAL_LIST_CAP]
            inbound = ext.inbound or old_direction in ("inbound", "both")
            outbound = ext.outbound or old_direction in ("outbound", "both")
            direction_ = "both" if inbound and outbound else "inbound" if inbound else \
                "outbound" if outbound else None
            conn.execute(
                "INSERT INTO external_hosts(analysis_id, ip, hostname, direction, first_seen, last_seen, n_flows, "
                "n_alerts, bytes, ports_json, peers_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(analysis_id, ip) DO UPDATE SET hostname = COALESCE(excluded.hostname, hostname), "
                "direction = COALESCE(excluded.direction, direction), n_flows = n_flows + excluded.n_flows, "
                "n_alerts = n_alerts + excluded.n_alerts, bytes = bytes + excluded.bytes, "
                "ports_json = excluded.ports_json, peers_json = excluded.peers_json, "
                "first_seen = MIN(COALESCE(first_seen, excluded.first_seen), COALESCE(excluded.first_seen, first_seen)), "
                "last_seen = MAX(COALESCE(last_seen, excluded.last_seen), COALESCE(excluded.last_seen, last_seen))",
                (self.analysis_id, ip, hostname, direction_, ext.first_seen, ext.last_seen, ext.n_flows, ext.n_alerts,
                 ext.bytes, json.dumps(sorted(ports)), json.dumps(sorted(peers, key=ipaddress.ip_address))),
            )
        # A name may arrive after its device was stored: name the stored devices from the names known so far.
        for ip, mac, hostname in conn.execute(
                "SELECT ip, mac, hostname FROM devices WHERE analysis_id = ?", (self.analysis_id,)).fetchall():
            name = self._hostname_for(ip, mac)
            if name is not None and name != hostname:
                conn.execute("UPDATE devices SET hostname = ? WHERE analysis_id = ? AND ip = ?",
                             (name, self.analysis_id, ip))
        # Name externals from the DNS answers seen so far: over a remembered name, never over an HTTP/TLS name.
        for ip, hostname in conn.execute(
                "SELECT ip, hostname FROM external_hosts WHERE analysis_id = ?", (self.analysis_id,)).fetchall():
            name = self._dns_names.get(ip)
            if name is not None and name != hostname and ip not in self._web_named:
                conn.execute("UPDATE external_hosts SET hostname = ? WHERE analysis_id = ? AND ip = ?",
                             (name, self.analysis_id, ip))
        self.evidence.write_links(conn, self.analysis_id)
        # Global IP → name memory: learn this analysis's names, then fill the names it lacks from earlier analyses.
        for table in ("devices", "external_hosts"):
            conn.execute(f"INSERT INTO ip_names(ip, name, updated_at) SELECT ip, hostname, datetime('now') FROM {table} "
                         "WHERE analysis_id = ? AND hostname IS NOT NULL ON CONFLICT(ip) DO UPDATE SET "
                         "name = excluded.name, updated_at = excluded.updated_at", (self.analysis_id,))
            conn.execute(f"UPDATE {table} SET hostname = (SELECT name FROM ip_names n WHERE n.ip = {table}.ip) "
                         "WHERE analysis_id = ? AND hostname IS NULL", (self.analysis_id,))
        conn.execute(
            "UPDATE analyses SET n_events = n_events + ?, n_alerts = n_alerts + ? WHERE id = ?",
            (self.n_events, self.n_alerts, self.analysis_id),
        )

    def _upsert_device(self, conn: sqlite3.Connection, ip: str, host: _Host, mac: str | None) -> None:
        existing = conn.execute(
            "SELECT services_json, profile_json FROM devices WHERE analysis_id = ? AND ip = ?", (self.analysis_id, ip)
        ).fetchone()
        stored = json.loads(existing[0] or "[]") if existing else []
        services_json = json.dumps(merge_services(
            stored, [{"port": p, "proto": pr, "app": a} for p, pr, a in host.services]))
        profile: dict[str, set[str]] = {k: set(v) for k, v in json.loads(existing[1] or "{}").items()} if existing else {}
        for key, values in host.profile.items():
            profile.setdefault(key, set()).update(values)
        profile_json = json.dumps({k: sorted(v)[:PROFILE_MAX] for k, v in sorted(profile.items())}) if profile else None
        conn.execute(
            "INSERT INTO devices(analysis_id, ip, mac, vendor, hostname, services_json, profile_json, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(analysis_id, ip) DO UPDATE SET mac = COALESCE(excluded.mac, mac), "
            "vendor = COALESCE(excluded.vendor, vendor), hostname = COALESCE(excluded.hostname, hostname), "
            "services_json = excluded.services_json, profile_json = excluded.profile_json, "
            "first_seen = MIN(COALESCE(first_seen, excluded.first_seen), COALESCE(excluded.first_seen, first_seen)), "
            "last_seen = MAX(COALESCE(last_seen, excluded.last_seen), COALESCE(excluded.last_seen, last_seen))",
            (self.analysis_id, ip, mac, vendor_for(mac, self.oui_csv), self._hostname_for(ip, mac),
             services_json, profile_json, host.first_seen, host.last_seen),
        )


def process_eve_file(conn: sqlite3.Connection, analysis_id: int, eve_path: Path, lan_cidrs: Iterable[str],
                     oui_csv: str, classification_file: str,
                     on_progress: Callable[[float], None] | None = None,
                     own_ips: frozenset[str] = frozenset(),
                     own_host: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset()),
                     own_scan: tuple[frozenset[str], float, float | None] | None = None) -> EveLogger:
    """Run ACP 1–2 over a whole eve.json file (offline mode) and return the logger with its counters.

    `on_progress(fraction)` is called every PROGRESS_EVERY lines and once at the end.
    """
    log = EveLogger(analysis_id, parse_networks(lan_cidrs), oui_csv, load_classtypes(classification_file),
                    own_ips=own_ips, own_host=own_host, own_scan=own_scan)
    total = Path(eve_path).stat().st_size or 1
    with open(eve_path, "rb") as fh:
        for n, raw in enumerate(fh, 1):
            log.feed(conn, raw.decode("utf-8", errors="replace"))
            if on_progress and n % PROGRESS_EVERY == 0:
                on_progress(fh.tell() / total)
    log.finish(conn)
    if on_progress:
        on_progress(1.0)
    return log
