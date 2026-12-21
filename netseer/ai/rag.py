"""Retrieval for the evidence package (CONCEPTS A6).

Deterministic first: SID → rule → ATT&CK technique/tactic → mitigations and classtype, by key. Then FTS5/BM25 over the
playbooks with the classtypes, techniques and signature words as the query. No embeddings.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from netseer.ai.kb.build_kb import KB_PATH

MAX_RULES = 3
MAX_TECHNIQUES = 3
MAX_MITIGATIONS = 1          # per technique
MAX_PLAYBOOKS = 2
MAX_CLASSTYPES = 2
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]+")
_SOURCE = {"rule": "kb_rules", "technique": "kb_attack", "mitigation": "kb_attack",
           "classtype": "kb_classtype", "playbook": "kb_playbooks"}


def kb_ready(kb_path: Path = KB_PATH) -> bool:
    """True when the knowledge base has been built."""
    return kb_path.exists()


def _query(words: Iterable[str]) -> str:
    """An FTS5 OR-query of quoted tokens (quoting keeps '-' and '.' from being read as operators)."""
    tokens = dict.fromkeys(t.lower() for w in words for t in _TOKEN.findall(w or "") if len(t) > 2)
    return " OR ".join(f'"{t}"' for t in tokens)


def retrieve_bundle(sids: Iterable[int], classtypes: Iterable[str] = (), techniques: Iterable[str] = (),
                    text: str = "", method: str = "both", kb_path: Path = KB_PATH) -> dict:
    """Knowledge for a case as a bundle: {method, kb_version, items, missing_sids} (CONCEPTS A6).

    `method` is "exact" (keyed lookup only), "bm25" (playbooks only) or "both" (exact then BM25, the app default).
    Each item carries method, rank (1-based within its method), raw bm25 (playbooks only, None otherwise) and source.
    """
    if method not in ("exact", "bm25", "both"):
        raise ValueError(f"Unknown retrieval method {method!r}.")
    bundle: dict = {"method": method, "kb_version": None, "items": [], "missing_sids": []}
    if not kb_ready(kb_path):
        return bundle
    bundle["kb_version"] = datetime.fromtimestamp(kb_path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
    conn = sqlite3.connect(f"file:{kb_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    items: list[dict] = []
    seen: set[tuple[str, str]] = set()
    ranks = {"exact": 0, "bm25": 0}

    def add(kind: str, key: str, title: str, body: str, url: str | None = None, bm25: float | None = None) -> None:
        if (kind, key) in seen:
            return
        seen.add((kind, key))
        meth = "bm25" if kind == "playbook" else "exact"
        ranks[meth] += 1
        items.append({"kind": kind, "key": key, "title": title, "text": body, "url": url,
                      "method": meth, "rank": ranks[meth], "bm25": bm25, "source": _SOURCE[kind]})

    try:
        techs = list(dict.fromkeys(techniques))
        classes = list(dict.fromkeys(c for c in classtypes if c))
        if method in ("exact", "both"):
            missing: list[int] = []
            for sid in list(dict.fromkeys(sids))[:MAX_RULES]:
                rule = conn.execute("SELECT * FROM kb_rules WHERE sid = ?", (sid,)).fetchone()
                if rule is None:
                    missing.append(sid)
                    continue
                extra = [f"CVE: {rule['cves']}" if rule["cves"] else "", f"target: {rule['attack_target']}"
                         if rule["attack_target"] else "", f"ATT&CK: {rule['techniques']}" if rule["techniques"] else ""]
                add("rule", str(sid), rule["msg"], "; ".join(e for e in extra if e) or "no extra metadata")
                techs += [t for t in (rule["techniques"] or "").split(",") if t]
                classes += [rule["classtype"]] if rule["classtype"] else []
            bundle["missing_sids"] = missing
            for tid in list(dict.fromkeys(techs))[:MAX_TECHNIQUES]:
                tech = conn.execute("SELECT * FROM kb_attack WHERE id = ?", (tid,)).fetchone()
                if tech is None:
                    continue
                add("technique", tid, tech["name"], tech["description"], tech["url"])
                for m in conn.execute("SELECT a.* FROM kb_mitigates k JOIN kb_attack a ON a.id = k.mitigation_id "
                                      "WHERE k.technique_id = ? ORDER BY a.id LIMIT ?", (tid, MAX_MITIGATIONS)):
                    add("mitigation", m["id"], m["name"], m["description"], m["url"])
            for name in list(dict.fromkeys(classes))[:MAX_CLASSTYPES]:
                ct = conn.execute("SELECT * FROM kb_classtype WHERE name = ?", (name,)).fetchone()
                if ct is not None:
                    add("classtype", name, ct["description"], ct["plain"])
        if method in ("bm25", "both"):
            query = _query([*classes, *techs, text])
            if query:
                for pb in conn.execute("SELECT id, title, body, bm25(kb_playbooks, 0, 2, 1, 5, 1) AS bm25 "
                                       "FROM kb_playbooks WHERE kb_playbooks MATCH ? ORDER BY bm25 LIMIT ?",
                                       (query, MAX_PLAYBOOKS)):
                    add("playbook", pb["id"], pb["title"], pb["body"], bm25=pb["bm25"])
    finally:
        conn.close()
    bundle["items"] = items
    return bundle


def retrieve(sids: Iterable[int], classtypes: Iterable[str] = (), techniques: Iterable[str] = (),
             text: str = "", kb_path: Path = KB_PATH) -> list[dict]:
    """Knowledge items for a case: {kind, key, title, text, url, method, rank, bm25, source}; [] without a KB."""
    return retrieve_bundle(sids, classtypes, techniques, text, "both", kb_path)["items"]
