"""Evidence package and Prompt Maker (CONCEPTS A7, brief §7).

Every fact the model may use gets an ID: `E#` for what NetSeer observed and scored, `K#` for retrieved knowledge.
`unknowns` says what is missing. The Prompt Maker intents only change the instruction, never the evidence.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from netseer.ai import confidence, rag
from netseer.ai.schemas import ExplainOutput
from netseer.ai.verifier import VERIFIER_VERSION
from netseer.src.engine import ti
from netseer.src.engine.constants import MITRE_TACTICS
from netseer.src.engine.contextor import is_ssdp_discovery_alert

MAX_HOSTS = 5
MAX_GROUPS = 5
KNOWLEDGE_CHARS = 250          # per K# item; keeps the prompt inside num_ctx 4096
PROMPT_CHARS = 8500            # num_ctx 4096 less 900 reply tokens, about 3 characters per token

INTENTS = {
    "explain_simple": ("Explain simply",
                       "Explain this case to someone with no security background. Short sentences, no jargon."),
    "what_to_do": ("What should I do now?",
                   "Focus on recommended_actions: up to 3 concrete, safe steps in order, each with its reason."),
    "is_serious": ("Is this serious?",
                   "Answer whether this needs attention now. Restate the band and explain what drives it."),
    "technical": ("Explain technically",
                  "Explain for an IT technician: signatures, ports, ATT&CK techniques and the scoring factors."),
}

SYSTEM_PROMPT = """You explain network security alerts to people who are not security experts.

Use only the evidence in the user's message. Copy IP addresses, ports, numbers, dates and rule names exactly. \
An alert shows what a sensor matched; it does not prove that a device was infected or that an attack worked.

Write in plain, complete sentences. Fill the JSON fields like this:
- summary: one sentence saying what was seen and on which device.
- what_happened: two sentences. The first gives the total number of alerts in the case, copied from the first \
fact. The second gives the source IP, destination IP, port and full rule name of the largest alert group. \
Always include the total and the rule name.
- why_it_matters: one sentence, in your own words, on what this kind of alert can mean for the owner. \
Do not repeat the score here.
- risk_explanation: one sentence that starts "NetSeer rates this case {band} because" and gives the reason \
from the band fact.
- uncertainty: one sentence on the most important thing that is not known.
- recommended_actions: up to 3 different safe steps, checks first. "action" is the step. "reason" is a sentence \
saying why it helps.
- claims: up to 3 facts from the evidence that support the explanation.
- refs: the IDs, such as E1 or K2, that support that item. Write IDs only in refs.{ssdp_rule}"""

SSDP_RULE = ("\n\nThis case consists of SSDP discovery: suggest read-only checks such as confirming that the "
             "destination offers SSDP/UPnP.")


def _ts(value: str | None) -> str:
    return (value or "unknown")[:19].replace("T", " ")


def _host_fact(conn: sqlite3.Connection, analysis_id: int, ip: str, role: str) -> str:
    dev = conn.execute("SELECT type, vendor, hostname, mac FROM devices WHERE analysis_id = ? AND ip = ?",
                       (analysis_id, ip)).fetchone()
    if dev is not None:
        extra = ", ".join(f"{k} {dev[k]}" for k in ("hostname", "vendor") if dev[k])
        return f"{role} {ip} is an internal device of type {dev['type'] or 'unknown'}" + (f" ({extra})" if extra else "")
    ext = conn.execute("SELECT hostname FROM external_hosts WHERE analysis_id = ? AND ip = ?", (analysis_id, ip)).fetchone()
    name = f" (name {ext['hostname']})" if ext is not None and ext["hostname"] else ""
    return f"{role} {ip} is outside the LAN{name}"


def _record_text(item: dict) -> str:
    """One typed operational observation as a natural-language 'record' fact."""
    endpoints = item["endpoints"]
    if item["type"] == "flow":
        data = item["data"]
        reverse = data["direction"] == "reverse"
        src_ip, src_port = (endpoints["destination_ip"], endpoints["destination_port"]) if reverse \
            else (endpoints["source_ip"], endpoints["source_port"])
        dst_ip, dst_port = (endpoints["source_ip"], endpoints["source_port"]) if reverse \
            else (endpoints["destination_ip"], endpoints["destination_port"])
        return (f"Network record: {endpoints['protocol']} flow between alert source {src_ip} port {src_port} "
                f"and alert destination {dst_ip} port {dst_port}, {_ts(data['start'])} to {_ts(data['end'])} UTC, "
                f"{data['packets_from_alert_source']} packets from the alert source and "
                f"{data['packets_from_alert_destination']} from the alert destination.")
    if item["type"] == "http":
        return (f"Network record: HTTP status {item['data']['status']} on the alert's connection between "
                f"{endpoints['source_ip']} port {endpoints['source_port']} and "
                f"{endpoints['destination_ip']} port {endpoints['destination_port']} at "
                f"{_ts(item['timestamp'])} UTC.")
    return (f"Network record: DNS response code {item['data']['rcode']} on the alert's connection between "
            f"{endpoints['source_ip']} port {endpoints['source_port']} and "
            f"{endpoints['destination_ip']} port {endpoints['destination_port']} at "
            f"{_ts(item['timestamp'])} UTC.")


def _operational_unknowns(operational: dict, listed: list[dict]) -> list[str]:
    """The record-dependent unknowns for the currently listed records."""
    unknowns: list[str] = []
    n = len(listed)
    if operational.get("capped"):
        unknowns.append(f"More related network records exist than the {n} listed.")
    listed_groups = {c["group_id"] for it in listed for c in it.get("contributing", [])}
    anchors = operational.get("anchors", [])
    k = sum(1 for a in anchors if a["group_id"] not in listed_groups)
    if k > 0:
        unknowns.append(f"No related flow, DNS or HTTP record is listed for {k} of the {len(anchors)} "
                        "alert groups checked.")
    return unknowns


class _Package:
    def __init__(self) -> None:
        self.facts: list[dict] = []
        self.knowledge: list[dict] = []
        self.unknowns: list[str] = []

    def fact(self, text: str, kind: str) -> str:
        fid = f"E{len(self.facts) + 1}"
        self.facts.append({"id": fid, "kind": kind, "text": text})
        return fid

    def know(self, items: list[dict]) -> None:
        for it in items:
            text = it["text"] if len(it["text"]) <= KNOWLEDGE_CHARS else it["text"][:KNOWLEDGE_CHARS] + " …"
            self.knowledge.append({"id": f"K{len(self.knowledge) + 1}", "kind": it["kind"], "key": it["key"],
                                   "title": it["title"], "text": text, "url": it.get("url"),
                                   "method": it["method"], "rank": it["rank"], "bm25": it.get("bm25"),
                                   "source": it["source"]})

    def done(self, band: str | None, **head) -> dict:
        if not rag.kb_ready():
            self.unknowns.append("The knowledge base is not built, so no background knowledge (K#) is included.")
        result = {**head, "facts": self.facts, "knowledge": self.knowledge, "unknowns": self.unknowns}
        if band is not None:
            result["band"] = band
        return result


def build_evidence(conn: sqlite3.Connection, case_id: int, intent: str = "explain_simple",
                   method: str = "both", operational: dict | None = None) -> dict:
    """The evidence package of one case."""
    inc = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if inc is None:
        raise KeyError(case_id)
    ev = json.loads(inc["evidence_json"] or "{}")
    factors = json.loads(inc["factors_json"] or "{}")
    p = _Package()
    p.fact(f"Case \"{inc['title']}\": {inc['n_alerts']} alerts in {ev.get('groups', 0)} alert group{'s' if ev.get('groups', 0) != 1 else ''} "
           f"from {_ts(inc['first_seen'])} to {_ts(inc['last_seen'])} UTC.", "overview")
    deciding = factors.get("deciding_alert") or {}
    if inc["band"] == "Note":
        p.fact("NetSeer's band for this case is Note: no alert in it has a scored priority.", "band")
    elif deciding:
        p.fact(f"NetSeer's band for this case is {inc['band']}: its highest alert severity "
               f"(score {factors.get('score')} of 100), from alert SID {deciding['sid']} \"{deciding['signature']}\", "
               f"Suricata priority {deciding['priority']}.", "band")
    else:
        p.fact(f"NetSeer's band for this case is {inc['band']}.", "band")
    for flag in ev.get("multi_tactic", []):
        names = ", ".join(MITRE_TACTICS.get(t, t) for t in flag.get("tactics", []))
        p.fact(f"Multi-tactic flag on host {flag['host']}: tactics {names}, {len(flag.get('sids', []))} rules in a "
               f"window from {_ts(flag.get('first_seen'))} to {_ts(flag.get('last_seen'))} UTC. "
               f"This flag raises the device's risk; it does not prove compromise.", "factor")
    ips = [(ip, "Source") for ip in json.loads(inc["src_ips_json"] or "[]")] + \
          [(ip, "Destination") for ip in json.loads(inc["dest_ips_json"] or "[]")]
    case_ips = {ip for ip, _ in ips}
    unattributed = [r["ip"] for r in conn.execute(
        "SELECT ip FROM devices WHERE analysis_id = ? AND attributed = 0 ORDER BY ip", (inc["analysis_id"],))
        if r["ip"] in case_ips]
    if unattributed:
        p.unknowns.append(f"Device type of {', '.join(unattributed)} not confirmed by the administrator.")
    for ip, role in ips[:MAX_HOSTS]:
        text = _host_fact(conn, inc["analysis_id"], ip, role)
        p.fact(text, "host")
        if "type unknown" in text:
            p.unknowns.append(f"The owner has not said what kind of device {ip} is.")
    if len(ips) > MAX_HOSTS:
        p.unknowns.append(f"{len(ips) - MAX_HOSTS} more hosts are involved but not listed.")
    groups = conn.execute(
        "SELECT g.* FROM case_groups ig JOIN alert_groups g ON g.id = ig.group_id WHERE ig.case_id = ? "
        "ORDER BY g.count DESC, g.first_seen LIMIT ?", (case_id, MAX_GROUPS)).fetchall()
    ssdp_only = (len(groups) == 1
                 and is_ssdp_discovery_alert(groups[0]["sid"], groups[0]["proto"], groups[0]["dest_port"]))
    for g in groups:
        p.fact(f"Alert group: SID {g['sid']} \"{g['signature']}\" ({g['classtype'] or 'no classtype'}), "
               f"{g['src_ip']} -> {g['dest_ip']} port {g['dest_port'] if g['dest_port'] is not None else 'unknown'}"
               f"/{g['proto'] or '?'}, {g['count']} alerts from {_ts(g['first_seen'])} to {_ts(g['last_seen'])} UTC.",
               "group")
    if ssdp_only:
        p.fact("Suricata matched an SSDP discovery request pattern. The match alone does not establish "
               "attack intent or service impact.", "observation")
    if ev.get("groups", 0) > len(groups):
        p.unknowns.append(f"{ev['groups'] - len(groups)} smaller alert groups are not listed.")
    if ev.get("tactics"):
        p.fact("ATT&CK tactics named by the rules: " + ", ".join(f"{t['id']} {t['name']}" for t in ev["tactics"])
               + (f"; techniques: {', '.join(ev['techniques'])}." if ev.get("techniques") else "."), "attack")
    reputation = ti.cached(conn, [ip for ip, _ in ips])
    for ip, by_source in reputation.items():
        for source, res in by_source.items():
            if source == "abuseipdb":
                p.fact(f"Threat intelligence: AbuseIPDB's abuse confidence for {ip} is {res['score']:.0%}.", "ti")
            elif res.get("engines"):
                p.fact(f"Threat intelligence: {res['malicious']} of {res['engines']} VirusTotal engines rate {ip} "
                       f"malicious.", "ti")
            else:
                p.unknowns.append(f"VirusTotal has no engine results for {ip}.")
    success = {c: n for c, n in (ev.get("classtypes") or {}).items() if c.startswith("successful-")}
    if success:
        p.fact("Suricata's rules classed " + ", ".join(f"{n} alerts as {c}" for c, n in success.items())
               + ": traffic typical of a successful attack. This is a strong sign, not proof.", "success")
    else:
        p.unknowns.append("Whether any attempt succeeded: network alerts alone do not show it.")
    sids = [s["sid"] for s in ev.get("signatures", [])]
    if ssdp_only:
        # Keyed SID retrieval would reintroduce its DoS class and playbooks.
        bundle = rag.retrieve_bundle([], text="SSDP", method=method)
    else:
        bundle = rag.retrieve_bundle(sids, list(ev.get("classtypes") or {}), ev.get("techniques", []),
                                     " ".join([inc["title"], *(s["signature"] for s in ev.get("signatures", [])[:3])]),
                                     method=method)
    p.know(bundle["items"])
    conf = confidence.score(bundle["items"], intent, bundle["missing_sids"])
    for gap in conf["gaps"]:
        p.unknowns.append(f"Evidence gap: {gap}")
    lines: dict[str, int] = {}
    if operational is not None:
        state = operational.get("state")
        if state == "missing":
            p.unknowns.append("The capture's stored network records are not available, so no related flow, "
                              "DNS or HTTP records are included.")
        elif state == "unread":
            p.unknowns.append("Related flow, DNS and HTTP records are looked up when the explanation is generated.")
        elif state == "read":
            items = list(operational.get("items", []))
            base = len(p.facts)
            for item in items:
                p.fact(_record_text(item), "record")
            dropped = 0
            while dropped < len(items):
                listed = items[:len(items) - dropped]
                tmp = {"facts": list(p.facts), "unknowns": list(p.unknowns) + _operational_unknowns(operational, listed),
                       "knowledge": p.knowledge, "scope": "case", "band": inc["band"]}
                system, user = messages(tmp, intent)
                if len(system) + len(user) <= PROMPT_CHARS:
                    break
                p.facts.pop()          # drop the last record fact
                dropped += 1
            listed = items[:len(items) - dropped]
            p.unknowns.extend(_operational_unknowns(operational, listed))
            if dropped:
                p.unknowns.append(f"{dropped} related network record{'s' if dropped != 1 else ''} "
                                  "left out to keep the prompt within its size limit.")
            lines = {f"E{base + i + 1}": it["line"] for i, it in enumerate(listed)}
    result = p.done(inc["band"], retrieval={"method": bundle["method"], "kb_version": bundle["kb_version"],
                                           "score": conf["score"], "reasons": conf["reasons"]},
                    scope="case", case_id=case_id, analysis_id=inc["analysis_id"], success_signal=bool(success))
    if operational is not None:
        result["operational"] = {**operational, "lines": lines}
    if ssdp_only:
        result["ssdp_discovery_only"] = True
    return result


def evidence_hash(evidence: dict) -> str:
    """Stable hash of an evidence package (the interpretation cache key)."""
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()[:16]


def _system(evidence: dict) -> str:
    """The system prompt for this case's evidence package."""
    return SYSTEM_PROMPT.format(band=evidence["band"],
                                ssdp_rule=SSDP_RULE if evidence.get("ssdp_discovery_only") else "")


def cache_key(evidence: dict, intent: str, model: str) -> str:
    """The interpretation cache key: evidence, system prompt, intent template, model and verifier version."""
    system = _system(evidence)
    return hashlib.sha256(json.dumps(
        {"evidence": evidence, "system": system, "intent": INTENTS[intent], "model": model,
         "verifier": VERIFIER_VERSION}, sort_keys=True).encode()).hexdigest()[:16]


def messages(evidence: dict, intent: str) -> tuple[str, str]:
    """(system prompt, user prompt) for one intent: evidence first, task last."""
    # one line per value: evidence can hold attacker-controlled strings, and a line break must not forge "[E9]"
    def one(text: str) -> str:
        return " ".join(str(text).split())

    parts = ["EVIDENCE (facts about this case)\n"
             + "\n".join(f"[{f['id']}] {one(f['text'])}" for f in evidence["facts"])]
    if evidence["unknowns"]:
        parts.append("NOT KNOWN\n" + "\n".join(f"- {one(u)}" for u in evidence["unknowns"]))
    if evidence["knowledge"]:
        parts.append("BACKGROUND (general advice, not facts about this case)\n" + "\n".join(
            f"[{k['id']}] {one(k['kind'])} {one(k['key'])}, {one(k['title'])}: {one(k['text'])}"
            for k in evidence["knowledge"]))
    parts.append(f"Task: {INTENTS[intent][1]}\nReply with the JSON object only.")
    return _system(evidence), "\n\n".join(parts)


def output_schema(evidence: dict | None = None, limited: bool = True) -> dict:
    """The JSON schema the backend must follow.

    Length and ref limits are kept in this schema only, not in pydantic, so stored and cloud replies still parse;
    `limited` returns those limits (Ollama, and json_object clouds where the schema is only prompt text),
    else the plain schema (strict cloud).
    """
    schema = ExplainOutput.model_json_schema()
    if evidence is None or not limited:
        return schema
    props = schema["properties"]
    props["summary"]["maxLength"] = 240
    for field, limit in (("what_happened", 450), ("why_it_matters", 350), ("risk_explanation", 350),
                         ("uncertainty", 300)):
        props[field]["maxLength"] = limit
    defs = schema["$defs"]
    defs["Action"]["properties"]["action"]["maxLength"] = 220
    defs["Action"]["properties"]["reason"]["maxLength"] = 260
    defs["Cited"]["properties"]["text"]["maxLength"] = 260
    props["recommended_actions"]["maxItems"] = 3
    props["claims"]["maxItems"] = 3
    ids = [item["id"] for item in evidence["facts"] + evidence["knowledge"]]
    defs["Action"]["properties"]["refs"]["items"] = {"type": "string", "enum": ids}
    defs["Cited"]["properties"]["refs"]["items"] = {"type": "string", "enum": ids}
    return schema
