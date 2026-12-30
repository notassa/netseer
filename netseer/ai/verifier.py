"""Hallucination check (CONCEPTS A8): checks 1–5 on one model reply, against its evidence package.

1 schema (pydantic), 2 citations, 3 entities (IPs, ports, SIDs, CVEs, ATT&CK IDs, counts, timestamps),
4 overclaim (compromise or success asserted without evidence), 5 risk consistency (the band restated unchanged).
Faithfulness is not checked here: it is a planned human-reviewer measure (CONCEPTS A8).
"""

from __future__ import annotations

import json
import re

from pydantic import ValidationError

from netseer.ai.schemas import TEXT_FIELDS, ExplainOutput

VERIFIER_VERSION = "6"  # bump when checks change

IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT = re.compile(r"\bports?\s+(\d{1,5})\b", re.I)
SID = re.compile(r"\bSID\s*:?\s*(\d{4,10})\b", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
ATTACK_ID = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|TA\d{4}|M\d{4})\b")
# not a count: the end of an address, or the number in "priority 3 alert", "SID 11 alert", "port 22 alert", "group 7 alert"
COUNT = re.compile(r"(?<![\d.,])(?<!priority )(?<!SID )(?<!port )(?<!group )(\d+(?:,\d{3})*)\s+"
                   r"(alert groups?|alerts?|hosts?|devices?|signatures?|groups?|attempts?|cases?|events?)\b", re.I)
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
TIME = re.compile(r"\b\d{2}:\d{2}(?::\d{2})?\b")
CLOCK = re.compile(r"(?<![\w:])([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?![\w:])")   # not part of a MAC or IPv6 address
# the HH:MM that ends a time window: "03:03 to 03:07 UTC", "between 03:03 and 03:07"
_START = r"\b\d{2}:\d{2}(?::\d{2})?(?:\s+UTC)?\s*"
WINDOW_END = re.compile(rf"(?:{_START}(?:\bto\b|\buntil\b|[-–])|\bbetween\s+(?:\d{{4}}-\d{{2}}-\d{{2}}\s+)?{_START}\band\b)"
                        r"\s*(?:\d{4}-\d{2}-\d{2}\s+)?(\d{2}:\d{2})\b(?!:\d)", re.I)
REF = re.compile(r"\b[EK]\d+\b")
BANDS = ("critical", "high", "medium", "low", "note")
# not a band: "a high level of abuse activity", and "a high-risk multi-tactic flag" (the flag raises the device's risk)
BAND_SAID = re.compile(r"\b(critical|high|medium|low|note)\b(?=[\s-]+(?:risk(?!\s+multi-tactic)|band|severity|priority|"
                       r"level(?!\s+of\s+(?!risk|severity|priority))))|"
                       r"\b(?:band|risk level|rated|rating)\s*(?:is|of|:|as)?\s*(critical|high|medium|low|note)\b", re.I)
BELOW_BAND = re.compile(r"\b(?:below|under)\s+(?:the\s+)?threshold\s+(?:for|of)\s+(?:an?\s+|the\s+)?"
                        r"(critical|high|medium|low|note)\b", re.I)
OVERCLAIM = re.compile(r"\b(?:was|were|has been|have been|is|are|got)\s+(?:compromised|hacked|breached|infected|"
                       r"taken over)\b|\b(?:attack|exploit|login|intrusion|attempt)s?\s+(?:was|were)\s+successful\b|"
                       r"\bsuccessfully\s+(?:attacked|exploited|compromised|logged in|breached)\b|\b(?:gained|got|took)\s+"
                       r"(?:access|control)\b|\b(?:stole|(?<!from being )exfiltrated)\b|\bsucceeded\b", re.I)
ASSUMED = re.compile(r"\b(?:rather than|instead of)\s+assum(?:e|ing)\b[^,.;]*", re.I)   # advice not to assume it
HEDGE = re.compile(r"\b(?:may|might|could|possibl[ey]|perhaps|not|no|never|unknown|unclear|whether|if|unless|"
                   r"cannot|can't|isn't|wasn't|without)\b", re.I)
SSDP_SIGNATURE = re.compile(r"""["'“”]\s*ET DOS Possible SSDP Amplification Scan in Progress\s*["'“”]""", re.I)
SSDP_CLAIM = re.compile(r"\b(?:attempt(?:s|ed|ing)?|scan(?:s|ned|ning)?|ddos|dos|overload(?:s|ed|ing)?|"
                        r"attack(?:ed|ing)|flood(?:ed|ing)|"
                        r"denial[- ]of[- ]service)\b", re.I)
SSDP_ACTION = re.compile(r"\b(?:block(?:ing)?|isolat(?:e|ing)|disabl(?:e|ing))\b", re.I)
SSDP_NEGATION = re.compile(r"\b(?:not|no|never|cannot|can't|isn't|wasn't|without|avoid|don't)\b", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+")


def parse(raw: str, model: type[ExplainOutput] = ExplainOutput) -> tuple[ExplainOutput | None, str | None]:
    """Check 1: the reply as `model`, or (None, why it failed)."""
    try:
        return model.model_validate_json(raw), None
    except ValidationError as exc:
        return None, f"the reply does not match the schema ({exc.error_count()} errors)"


def _texts(out: ExplainOutput) -> list[str]:
    return [getattr(out, f) for f in TEXT_FIELDS] + [c.text for c in out.claims] + \
           [s for a in out.recommended_actions for s in (a.action, a.reason)]


def _numbers(text: str) -> set[str]:
    return {n.replace(",", "") for n in re.findall(r"\d[\d,]*(?:\.\d+)?", text)}


def _counts(text: str) -> set[tuple[str, str]]:
    """(number, noun without its plural s) of every count in the text."""
    return {(n.replace(",", ""), noun.lower().rstrip("s")) for n, noun in COUNT.findall(text)}


def _next_minutes(text: str) -> set[str]:
    """Every HH:MM:SS in the text that is not a full minute, rounded up to the next HH:MM."""
    ups = [(int(h) * 60 + int(m) + 1) % 1440 for h, m, s in CLOCK.findall(text) if s != "00"]
    return {f"{up // 60:02d}:{up % 60:02d}" for up in ups}


def verify(out: ExplainOutput, evidence: dict) -> dict:
    """Checks 2–5; returns {passed, flags[{check, text, detail}]}. Each flag names the sentence to highlight."""
    flags: list[dict] = []
    evidence = {k: v for k, v in evidence.items() if k != "operational"}   # line numbers/hash digits are not citable
    ids = {f["id"] for f in evidence["facts"]} | {k["id"] for k in evidence["knowledge"]}
    corpus = json.dumps(evidence, ensure_ascii=False)
    numbers = _numbers(corpus)
    counts = _counts(corpus)
    next_minutes = _next_minutes("\n".join(f["text"] for f in evidence["facts"]))

    def flag(check: str, text: str, detail: str) -> None:
        if not any(f["check"] == check and f["text"] == text for f in flags):
            flags.append({"check": check, "text": text, "detail": detail})

    # 2 citations
    for item, text in [(c, c.text) for c in out.claims] + [(a, a.action) for a in out.recommended_actions]:
        if not item.refs:
            flag("citation", text, "cites no evidence")
        for ref in item.refs:
            if ref not in ids:
                flag("citation", text, f"cites {ref}, which does not exist")
    facts_by_id = {f["id"]: f["text"] for f in evidence["facts"]}
    know_by_id = {k["id"]: k["text"] for k in evidence["knowledge"]}
    for item, text in [(c, c.text) for c in out.claims] + [(a, a.action) for a in out.recommended_actions]:
        cited_ips = {ip for ref in item.refs if ref in facts_by_id for ip in IP.findall(facts_by_id[ref])}
        if not cited_ips:
            continue
        k_ips = {ip for ref in item.refs if ref in know_by_id for ip in IP.findall(know_by_id[ref])}
        for ip in IP.findall(text):
            if ip in corpus and ip not in cited_ips and ip not in k_ips:
                flag("citation", text, f"names {ip}, but the cited evidence is about {', '.join(sorted(cited_ips))}")
    for text in _texts(out):
        for ref in REF.findall(text):
            if ref not in ids:
                flag("citation", text, f"mentions {ref}, which does not exist")

    # 3 entities, 4 overclaim, per sentence
    for text in _texts(out):
        for sentence in SENTENCE.split(text):
            found = [(ip, "IP address") for ip in IP.findall(sentence) if ip not in corpus]
            found += [(p, "port") for p in PORT.findall(sentence) if p not in numbers]
            found += [(s, "SID") for s in SID.findall(sentence) if s not in numbers]
            found += [(c, "CVE") for c in CVE.findall(sentence) if c.upper() not in corpus.upper()]
            found += [(t, "ATT&CK ID") for t in ATTACK_ID.findall(sentence) if t not in corpus]
            # alert counts must match an alert count: any other number in the evidence is not enough
            found += [(n, "alert count" if noun.startswith("alert") else "count") for n, noun in sorted(_counts(sentence))
                      if ((n, noun) not in counts if noun.startswith("alert") else n not in numbers)]
            found += [(d, "date") for d in DATE.findall(sentence) if d not in corpus]
            # a window to check may end at the next full minute: 03:06:59 in the evidence allows "03:03 to 03:07"
            window_ends = next_minutes.intersection(WINDOW_END.findall(sentence))
            found += [(t, "time") for t in TIME.findall(sentence) if t not in corpus and t not in window_ends]
            for value, kind in found:
                flag("entity", sentence, f"{kind} {value} is not in the evidence")
            if not evidence.get("success_signal") and OVERCLAIM.search(ASSUMED.sub("", sentence)) \
                    and not HEDGE.search(sentence):
                flag("overclaim", sentence, "asserts compromise or success that the evidence does not show")
            if evidence.get("ssdp_discovery_only"):
                guarded = SSDP_SIGNATURE.sub("", sentence)
                claim = SSDP_CLAIM.search(guarded) and not HEDGE.search(guarded)
                action = SSDP_ACTION.search(guarded) and not SSDP_NEGATION.search(guarded)
                if claim or action:
                    detail = ("suggests a disruptive response to SSDP discovery alone" if action else
                              "asserts attack intent or impact that the SSDP discovery evidence does not show")
                    flag("overclaim", sentence, detail)

    # 5 risk consistency (cases only: an analysis summary has no single band)
    if evidence.get("scope") == "case":
        band = evidence["band"].lower()
        prose = [getattr(out, f) for f in TEXT_FIELDS] + [c.text for c in out.claims]   # not actions: "low-risk step"

        def below(m: re.Match) -> str:   # "below the threshold for High" is true of any lower band
            return "" if BANDS.index(m.group(1).lower()) < BANDS.index(band) else m.group(0)

        said: dict[str, str] = {}   # band -> the first text that states it
        for t in prose:
            for m in BAND_SAID.finditer(BELOW_BAND.sub(below, t)):
                said.setdefault((m.group(1) or m.group(2)).lower(), t)
        for other in sorted(said.keys() - {band}):
            flag("band", said[other],
                 f"states {other.title()} but NetSeer's band is {evidence['band']}")
        if not re.search(rf"\b{band}\b", out.risk_explanation, re.I):
            flag("band", out.risk_explanation, f"does not restate NetSeer's band ({evidence['band']})")
    return {"passed": not flags, "flags": flags}
