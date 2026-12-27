"""Evidence package and Prompt Maker (CONCEPTS A7, brief §7).

Every fact the model may use gets an ID: `E#` for what NetSeer observed and scored, `K#` for retrieved knowledge.
`unknowns` says what is missing. The Prompt Maker intents only change the instruction, never the evidence.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from netseer.ai import confidence, rag
from netseer.ai.schemas import ExplainOutput, SummaryOutput
from netseer.ai.summary import SSDP_CLASS, analysis_summary
from netseer.ai.verifier import VERIFIER_VERSION
from netseer.src.engine import ti
from netseer.src.engine.constants import MITRE_TACTICS
from netseer.src.engine.contextor import SSDP_DISCOVERY_TITLE, is_ssdp_discovery_alert

MAX_HOSTS = 5
MAX_GROUPS = 5
MAX_CLASSES = 12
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
    "summarise_analysis": ("Summarise this analysis",
                           "Explain the whole analysis in plain language, about 150 words or fewer in total.\n"
                           "- summary: the main takeaway in one short sentence.\n"
                           "- what_happened: what the three alert classes with the most cases usually mean across the "
                           "network, one short sentence each. Do not name a device or a case here.\n"
                           "- why_it_matters: one sentence on what the activity in top case 1 could mean for the "
                           "office, if it is listed. Say what the activity is.\n"
                           "- risk_explanation: one sentence; treat each band as a rating of the cases in it, "
                           "never an overall analysis risk rating.\n"
                           "- uncertainty: one sentence on what these alerts cannot show.\n"
                           "- claims: up to 3 facts with their evidence IDs. Write IDs only in \"refs\", never in the text.\n"
                           "Use E# for observations and K# for background. Do not claim success or compromise "
                           "without an E# fact."),
}

_SYSTEM_PROMPT = """You explain network security alerts to non-experts for NetSeer.
Rules:
- Use ONLY the facts in the evidence package. Do not invent IP addresses, ports, numbers, dates or names.
- Every claim and every recommended action must cite the IDs it relies on (E# or K#) in "refs".
- Never say a device was compromised, hacked, infected or that an attack succeeded unless an E# fact says so.
- Attribute sensor labels to the sensor. Use separate E# observations to establish attack intent or service impact.
- {scope_rule}
- Put what is not known in "uncertainty" (see "unknowns").
- {risk_rule}
- Plain language, about {max_words} words or fewer in total.
Reply with JSON only, matching the schema."""

SSDP_RULE = ("This case consists of SSDP discovery: suggest read-only checks such as confirming that the "
             "destination offers SSDP/UPnP.\n- ")
SYSTEM_PROMPT = _SYSTEM_PROMPT.format(
    scope_rule='{ssdp_rule}Keep every "reason", claim and text field to one short sentence. Do not copy facts '
               'or list IDs in the text; put IDs only in "refs". Give at most 3 different actions.',
    risk_rule='In "risk_explanation", restate NetSeer\'s band exactly as given ({band}); do not re-score it.',
    max_words=250,
)
ANALYSIS_SYSTEM_PROMPT = _SYSTEM_PROMPT.format(
    scope_rule="Do not recommend actions or give instructions; NetSeer lists the checks itself. The reader is the "
               "IT administrator of a small office, who may not be a security specialist.",
    risk_rule='In "risk_explanation", report the case-band breakdown. Keep each band tied to its cases.',
    max_words=200,
)


def _ts(value: str | None) -> str:
    return (value or "unknown")[:19].replace("T", " ")


def _count(n: int, singular: str) -> str:
    """n as "1 thing" or "2 things"."""
    return f"{n} {singular}" if n == 1 else f"{n} {singular}s"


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


def build_analysis_evidence(conn: sqlite3.Connection, analysis_id: int, intent: str = "summarise_analysis",
                            method: str = "both") -> dict:
    """The evidence package of a whole analysis ("Summarise this analysis"): band, class, device and case facts."""
    a = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if a is None:
        raise KeyError(analysis_id)
    s = analysis_summary(conn, analysis_id)
    counts = s["counts"]
    p = _Package()
    p.fact(f"Analysis \"{a['name']}\": {_count(s['events'], 'event')}, {_count(counts['alerts'], 'alert')}, "
           f"{_count(counts['cases'], 'case')}, {_count(counts['devices'], 'internal device')}, "
           f"{s['traffic']} of traffic.", "overview")
    p.fact("Bands of the cases: " + (", ".join(f"{b} {n}" for b, n in s["bands"]) if s["bands"] else "none."),
           "band")
    for c in s["classes"][:MAX_CLASSES]:
        text = (f"Alert class {c['name']}: {_count(c['cases'], 'case')}, {_count(c['alerts'], 'alert')}, "
                f"highest band {c['band']}, {_count(c['devices'], 'internal device')}.")
        if c["meaning"]:
            text += f" {c['meaning']}"
        p.fact(text, "class")
    for d in s["devices"][:3]:
        host = d.get("hostname")
        detail = f"{d['type'] or 'unknown'}" + (f", {host}" if host else "")
        # no case title here: the model credited one device's case to another
        p.fact(f"Device {d['ip']} ({detail}): risk {100 * d['risk']:.0f}%, highest case band {d['band']}.", "device")
    for n, r in enumerate(s["top_cases"], 1):
        is_ssdp = r["title"] == SSDP_DISCOVERY_TITLE
        p.fact(f"Top case {n}: \"{r['title']}\": band {r['band']}, score {r['score']:.0f} of 100, "
               f"{r['n_alerts']} alerts from {_ts(r['first_seen'])} to {_ts(r['last_seen'])} UTC."
               + (" The raw signature describes an SSDP discovery pattern, not the actor's intent or any "
                  "impact on a service." if is_ssdp else ""), "case")
    if len(s["classes"]) > MAX_CLASSES:
        p.unknowns.append(f"{len(s['classes']) - MAX_CLASSES} smaller alert classes are not listed.")
    if s["more"] or any(b == "Note" for b, _ in s["bands"]):
        p.unknowns.append("Cases other than the listed ones are only counted in their alert class.")
    p.unknowns.append("Whether any attempt succeeded: network alerts alone do not show it.")
    sids: list[int] = []
    for r in s["top_cases"]:
        if r["title"] == SSDP_DISCOVERY_TITLE:
            continue
        ev = json.loads(r["evidence_json"] or "{}")
        if ev.get("signatures"):
            sids.append(ev["signatures"][0]["sid"])
    class_names = [c["name"] for c in s["classes"] if c["name"] != SSDP_CLASS][:3]
    bundle = rag.retrieve_bundle(sids, class_names, method=method)
    p.know(bundle["items"])
    conf = confidence.score(bundle["items"], intent, bundle["missing_sids"])
    for gap in conf["gaps"]:
        p.unknowns.append(f"Evidence gap: {gap}")
    return p.done(None,
                  retrieval={"method": bundle["method"], "kb_version": bundle["kb_version"],
                             "score": conf["score"], "reasons": conf["reasons"]},
                  scope="analysis", analysis_id=analysis_id, n_cases=counts["cases"],
                  success_signal=False)


def evidence_hash(evidence: dict) -> str:
    """Stable hash of an evidence package (the interpretation cache key)."""
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()[:16]


def _system(evidence: dict) -> str:
    """The system prompt for this evidence package's scope."""
    if evidence["scope"] == "analysis":
        return ANALYSIS_SYSTEM_PROMPT
    return SYSTEM_PROMPT.format(band=evidence["band"],
                                ssdp_rule=SSDP_RULE if evidence.get("ssdp_discovery_only") else "")


def cache_key(evidence: dict, intent: str, model: str) -> str:
    """The interpretation cache key: evidence, system prompt, intent template, model and verifier version."""
    system = _system(evidence)
    return hashlib.sha256(json.dumps(
        {"evidence": evidence, "system": system, "intent": INTENTS[intent], "model": model,
         "verifier": VERIFIER_VERSION}, sort_keys=True).encode()).hexdigest()[:16]


def messages(evidence: dict, intent: str) -> tuple[str, str]:
    """(system prompt, user prompt) for one intent."""
    instruction = INTENTS[intent][1]
    package = {"facts": evidence["facts"], "unknowns": evidence["unknowns"],
               "knowledge": [{k: item[k] for k in ("id", "kind", "key", "title", "text")}
                             for item in evidence["knowledge"]]}
    system = _system(evidence)
    return system, f"{instruction}\n\nEvidence package:\n{json.dumps(package, ensure_ascii=False)}"


def output_schema(evidence: dict | None = None, limited: bool = True) -> dict:
    """The JSON schema the backend must follow.

    For an analysis summary, actions are dropped and the prose fields keep no length limits. For a case, length
    and ref limits are kept in this schema only, not in pydantic, so stored and cloud replies still parse; `limited`
    returns those limits (Ollama), else the plain schema (strict cloud).
    """
    if evidence is not None and evidence["scope"] == "analysis":
        schema = SummaryOutput.model_json_schema()
        schema["properties"].pop("recommended_actions", None)
        required = schema.get("required", [])
        if "recommended_actions" in required:
            required.remove("recommended_actions")
        schema["$defs"].pop("Action", None)
        return schema
    schema = ExplainOutput.model_json_schema()
    if evidence is None or not limited:
        return schema
    props = schema["properties"]
    props["summary"]["maxLength"] = 120
    for field in ("what_happened", "why_it_matters", "risk_explanation", "uncertainty"):
        props[field]["maxLength"] = 200
    defs = schema["$defs"]
    defs["Action"]["properties"]["action"]["maxLength"] = 100
    defs["Action"]["properties"]["reason"]["maxLength"] = 160
    defs["Cited"]["properties"]["text"]["maxLength"] = 160
    props["recommended_actions"]["maxItems"] = 3
    props["claims"]["maxItems"] = 3
    ids = [item["id"] for item in evidence["facts"] + evidence["knowledge"]]
    defs["Action"]["properties"]["refs"]["items"] = {"type": "string", "enum": ids}
    defs["Cited"]["properties"]["refs"]["items"] = {"type": "string", "enum": ids}
    return schema
