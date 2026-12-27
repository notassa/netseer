"""Step 9: evidence package, verifier (4 crafted cases + a clean one), cached explanations and the AI page."""

from __future__ import annotations

import json

import pytest

from netseer.ai import explain, prompt_maker, verifier
from netseer.ai.llm_caller import OllamaBackend
from netseer.ai.schemas import ExplainOutput, SummaryOutput
from netseer.ai.summary import analysis_summary
from netseer.src.config import set_setting
from netseer.src.database import db
from netseer.src.engine.acp import run_acp
from netseer.tests.test_auth import admin_client, csrf  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture
from netseer.tests.test_scorer import WORKSTATION


@pytest.fixture()
def case(scored):  # noqa: F811
    client, conn = scored
    run_acp(conn, 1)
    inc = conn.execute("SELECT * FROM cases WHERE analysis_id = 1 ORDER BY score DESC").fetchone()
    return client, conn, inc


def clean_output(evidence: dict) -> dict:
    """A reply that only restates the evidence, with valid refs."""
    band = evidence["band"]
    group = next(f for f in evidence["facts"] if f["kind"] == "group")
    return {
        "summary": f"NetSeer rates this case {band} risk.",
        "what_happened": f"Alerts were raised [{group['id']}].",
        "why_it_matters": "A device may be targeted; there is no sign the attempt worked.",
        "risk_explanation": f"The band is {band}, as NetSeer scored it.",
        "uncertainty": "Whether any attempt succeeded is unknown.",
        "recommended_actions": [{"action": "Check the device's login log.", "reason": "To see if it worked.",
                                 "refs": [group["id"]]}],
        "claims": [{"text": f"The band is {band}.", "refs": ["E2"]}],
    }


def clean_summary(evidence: dict) -> dict:
    """A valid reply for an analysis summary that only restates the evidence."""
    overview = next(f for f in evidence["facts"] if f["kind"] == "overview")
    case = next((f for f in evidence["facts"] if f["kind"] == "case"), overview)
    return {
        "summary": "This analysis groups several cases worth reviewing.",
        "what_happened": f"Cases were found [{case['id']}].",
        "why_it_matters": f"Review the highest-ranked case first [{case['id']}].",
        "risk_explanation": "Each band rates the cases in it, as the breakdown shows.",
        "uncertainty": "Whether any attempt succeeded is unknown.",
        "claims": [{"text": "Cases were found.", "refs": [overview["id"]]}],
    }


def checks(evidence: dict, **changes) -> set[str]:
    out = clean_output(evidence) | changes
    return {f["check"] for f in verifier.verify(ExplainOutput.model_validate(out), evidence)["flags"]}


def test_evidence_package_has_ids_factors_hosts_and_unknowns(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert [f["id"] for f in ev["facts"]] == [f"E{i}" for i in range(1, len(ev["facts"]) + 1)]
    kinds = {f["kind"] for f in ev["facts"]}
    assert {"overview", "band", "factor", "host", "group"} <= kinds
    assert ev["band"] == inc["band"] and any("attempt succeeded" in u for u in ev["unknowns"])
    assert any(WORKSTATION in f["text"] for f in ev["facts"] if f["kind"] == "host")
    assert prompt_maker.evidence_hash(ev) == prompt_maker.evidence_hash(json.loads(json.dumps(ev)))
    system, user = prompt_maker.messages(ev, "explain_simple")
    assert inc["band"] in system and '"E1"' in user


def test_what_to_do_evidence_reports_confidence_and_gaps(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"], intent="what_to_do")
    assert ev["retrieval"]["score"] < 3
    assert any("Evidence gap:" in u for u in ev["unknowns"])
    system, user = prompt_maker.messages(ev, "what_to_do")
    assert "bm25" not in user


def test_unattributed_device_lists_an_unknown(case):
    _, conn, inc = case
    conn.execute("UPDATE devices SET attributed = 0 WHERE ip = ?", (WORKSTATION,))
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert any("not confirmed by the administrator" in u for u in ev["unknowns"])


def test_evidence_leaves_out_other_devices_and_empty_virustotal_results(case):
    _, conn, inc = case
    conn.execute("INSERT INTO devices(analysis_id, ip, type, attributed) VALUES (?, '10.0.0.77', 'unknown', 0)",
                 (inc["analysis_id"],))
    ip = json.loads(inc["src_ips_json"])[0]
    conn.execute("INSERT INTO ti_cache(indicator, source, result_json, fetched_at) VALUES (?, 'virustotal', ?, ?)",
                 (f"virustotal:{ip}", json.dumps({"score": None, "malicious": 0, "engines": 0}), db.utcnow()))
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert not any("10.0.0.77" in u for u in ev["unknowns"])
    assert f"VirusTotal has no engine results for {ip}." in ev["unknowns"]
    assert not any(f["kind"] == "ti" for f in ev["facts"])


def test_prompt_facts_for_flagged_and_note_cases(scored):
    _, conn = scored
    run_acp(conn, 1)
    flagged = conn.execute("SELECT id FROM cases WHERE rule = 'pair,multi-tactic'").fetchone()["id"]
    ev = prompt_maker.build_evidence(conn, flagged)
    band = next(f for f in ev["facts"] if f["kind"] == "band")
    assert band["text"] == ("NetSeer's band for this case is High: its highest alert severity (score 73 of 100), "
                            'from alert SID 11 "C2 beacon", Suricata priority 1.')
    assert any(f["kind"] == "factor" and "does not prove compromise" in f["text"] for f in ev["facts"])
    note = conn.execute("SELECT id FROM cases WHERE band = 'Note'").fetchone()["id"]
    evn = prompt_maker.build_evidence(conn, note)
    assert next(f for f in evn["facts"] if f["kind"] == "band")["text"] == \
        "NetSeer's band for this case is Note: no alert in it has a scored priority."


def test_clean_output_passes(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert checks(ev) == set()


def test_fake_ip_is_flagged(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert checks(ev, what_happened="The attacker 203.0.113.250 scanned port 31337.") == {"entity"}


def test_wrong_band_is_flagged(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    wrong = "Low" if inc["band"] != "Low" else "High"
    assert checks(ev, risk_explanation=f"This is {wrong} risk.") == {"band"}


def test_missing_ref_is_flagged(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert checks(ev, claims=[{"text": "See the rule.", "refs": ["K99"]}]) == {"citation"}
    out = clean_output(ev) | {"claims": [{"text": "Alerts were raised.", "refs": []}]}
    assert verifier.parse(json.dumps(out))[0] is None           # no ref at all fails check 1 (schema)


def test_overclaim_is_flagged_but_hedged_wording_is_not(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert checks(ev, summary="The server was compromised.") == {"overclaim"}
    assert checks(ev, summary="The server may have been compromised.") == set()


def test_ssdp_guard_flags_claims_only_when_marked(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    marked = ev | {"ssdp_discovery_only": True}
    assert checks(marked) == set()
    for text in ("Someone tried to overload a system so it stops working.",
                 "The alerts show an attempt.",
                 "The evidence shows attempts only.",
                 "This is a DDoS scan."):
        assert checks(marked, summary=text) == {"overclaim"}
        assert checks(ev, summary=text) != {"overclaim"}


def test_ssdp_guard_flags_blocking_actions_even_if_conditional(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"]) | {"ssdp_discovery_only": True}
    group = next(f for f in ev["facts"] if f["kind"] == "group")
    for action in ("Block the source IP.", "If traffic continues, isolate the host.", "Disable SSDP on the device."):
        out = {"recommended_actions": [{"action": action, "reason": "Test.", "refs": [group["id"]]}]}
        assert checks(ev, **out) == {"overclaim"}


def test_ssdp_guard_accepts_cautious_wording_and_quoted_signature(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"]) | {"ssdp_discovery_only": True}
    assert checks(ev, summary="The SSDP discovery pattern does not establish intent.") == set()
    quoted = 'The signature is "ET DOS Possible SSDP Amplification Scan in Progress".'
    assert checks(ev, what_happened=quoted) == set()


def test_ssdp_discovery_package_uses_observation_and_read_only_guidance(scored):
    _, conn = scored
    conn.execute("DELETE FROM alerts WHERE id != (SELECT MIN(id) FROM alerts)")
    conn.execute("UPDATE alerts SET sid=2019102, proto='UDP', dest_port=1900, classtype='attempted-dos', "
                 "signature='ET DOS Possible SSDP Amplification Scan in Progress'")
    run_acp(conn, 1)
    case_id = conn.execute("SELECT id FROM cases WHERE analysis_id=1").fetchone()["id"]
    evidence = prompt_maker.build_evidence(conn, case_id)
    assert evidence["ssdp_discovery_only"]
    assert any("SID 2019102" in f["text"] for f in evidence["facts"] if f["kind"] == "group")
    assert "read-only checks" in prompt_maker.messages(evidence, "explain_simple")[0]
    assert all(k["kind"] != "classtype" for k in evidence["knowledge"])
    summary = prompt_maker.build_analysis_evidence(conn, 1)
    assert any("an SSDP discovery pattern" in f["text"] for f in summary["facts"] if f["kind"] == "case")
    assert [c["name"] for c in analysis_summary(conn, 1)["classes"]] == ["SSDP discovery"]


def test_normal_case_prompt_has_no_ssdp_rule_or_leftover_placeholder(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    system, _ = prompt_maker.messages(ev, "explain_simple")
    assert "SSDP" not in system and "{" not in system


def test_output_schema_limits_case_and_keeps_analysis_plain(case):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    schema = prompt_maker.output_schema(ev)
    props = schema["properties"]
    defs = schema["$defs"]
    assert props["summary"]["maxLength"] == 120
    for field in ("what_happened", "why_it_matters", "risk_explanation", "uncertainty"):
        assert props[field]["maxLength"] == 200
    assert defs["Action"]["properties"]["action"]["maxLength"] == 100
    assert defs["Action"]["properties"]["reason"]["maxLength"] == 160
    assert defs["Cited"]["properties"]["text"]["maxLength"] == 160
    assert props["recommended_actions"]["maxItems"] == 3 and props["claims"]["maxItems"] == 3
    ids = [item["id"] for item in ev["facts"] + ev["knowledge"]]
    assert defs["Action"]["properties"]["refs"]["items"] == {"type": "string", "enum": ids}
    assert defs["Cited"]["properties"]["refs"]["items"] == {"type": "string", "enum": ids}
    analysis = explain.evidence_for(conn, 1, "summarise_analysis")
    for limited in (True, False):
        s = prompt_maker.output_schema(analysis, limited=limited)
        assert "recommended_actions" not in s["properties"]
        assert "Action" not in s["$defs"]


class StubBackend:
    model = "stub"

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def chat(self, system, user, schema, stop=None):
        self.calls += 1
        return self.replies.pop(0)


def test_generate_retries_once_verifies_and_caches(case, monkeypatch):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    stub = StubBackend(["not json", json.dumps(clean_output(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    first = explain.generate(conn, inc["id"], "explain_simple", stub)
    assert stub.calls == 2
    row = conn.execute("SELECT * FROM interpretations WHERE id = ?", (first,)).fetchone()
    assert json.loads(row["verification_json"]) == {"passed": True, "flags": [], "schema_retry": True}
    assert explain.generate(conn, inc["id"], "explain_simple", stub) == first and stub.calls == 2   # cached
    assert explain.status(conn, inc["id"], "explain_simple") == {"state": "done", "interpretation": first}
    conn.execute("UPDATE devices SET type = 'guest' WHERE ip = ?", (WORKSTATION,))      # new evidence → not cached
    assert explain.status(conn, inc["id"], "explain_simple") == {"state": "none"}


def test_generate_passes_limited_schema_to_ollama_and_plain_schema_otherwise(case, monkeypatch):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    schemas = []

    def chat(self, system, user, schema, stop=None):
        schemas.append(schema)
        return json.dumps(clean_output(ev))

    monkeypatch.setattr(OllamaBackend, "chat", chat)
    backend = OllamaBackend("m", url="http://localhost:11434")
    explain.generate(conn, inc["id"], "explain_simple", backend)
    assert schemas == [prompt_maker.output_schema(ev)]

    class RecordingBackend(StubBackend):
        def __init__(self, replies):
            super().__init__(replies)
            self.schemas = []

        def chat(self, system, user, schema, stop=None):
            self.schemas.append(schema)
            return super().chat(system, user, schema, stop=stop)

    stub = RecordingBackend([json.dumps(clean_output(ev))])
    explain.generate(conn, inc["id"], "what_to_do", stub)
    assert stub.schemas == [prompt_maker.output_schema()]


def test_cache_key_includes_model_and_system_prompt(case, monkeypatch):
    _, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    stub_a = StubBackend([json.dumps(clean_output(ev))])
    stub_a.model = "a"
    first = explain.generate(conn, inc["id"], "explain_simple", stub_a)
    assert stub_a.calls == 1
    assert explain.generate(conn, inc["id"], "explain_simple", stub_a) == first and stub_a.calls == 1
    stub_b = StubBackend([json.dumps(clean_output(ev))])
    stub_b.model = "b"
    second = explain.generate(conn, inc["id"], "explain_simple", stub_b)
    assert stub_b.calls == 1 and second != first
    stub_changed = StubBackend([json.dumps(clean_output(ev))])
    stub_changed.model = "a"
    monkeypatch.setattr(prompt_maker, "SYSTEM_PROMPT", prompt_maker.SYSTEM_PROMPT + "\nChanged.")
    third = explain.generate(conn, inc["id"], "explain_simple", stub_changed)
    assert stub_changed.calls == 1 and third not in (first, second)


def test_status_without_a_cloud_key_is_none_not_an_error(case):
    _, conn, inc = case
    set_setting(conn, "llm_backend", "cloud")
    assert explain.status(conn, inc["id"], "explain_simple") == {"state": "none"}


def test_analysis_summary_evidence(case):
    _, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    assert ev["scope"] == "analysis" and ev["analysis_id"] == 1 and ev["n_cases"] >= 1
    assert "case_id" not in ev and "band" not in ev
    assert ev["facts"][1]["text"].startswith("Bands of the cases")
    assert sum(f["kind"] == "case" for f in ev["facts"]) >= 1


def test_analysis_facts_list_every_class_and_prompt_stays_under_limit(case):
    _, conn, _ = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'classes', 'offline', 'done', 'x')")

    def add(title, classtype, band, score, i):
        ev = json.dumps({"classtypes": {classtype: 1}, "internal_hosts": [], "signatures": []})
        conn.execute(
            "INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, first_seen, last_seen, "
            "n_alerts, band, score, evidence_json) VALUES (2, ?, 'single', ?, '[]', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00', 1, ?, ?, ?)",
            (title, json.dumps([f"10.0.0.{i}"]), band, score, ev))

    add("a", "trojan-activity", "High", 90, 1)
    add("b", "attempted-dos", "High", 80, 2)
    add("c", "attempted-recon", "Medium", 70, 3)
    add("d", "trojan-activity", "Low", 60, 4)
    ev = prompt_maker.build_analysis_evidence(conn, 2)
    classes = [f["text"] for f in ev["facts"] if f["kind"] == "class"]
    for name in ("trojan-activity", "attempted-dos", "attempted-recon"):
        assert any(text.startswith(f"Alert class {name}:") for text in classes)

    for i in range(5, 17):                                    # 15 classes total: the prompt must stay in limit
        add(f"case{i}", f"class-{i}", "Low", 50, i)
    ev = prompt_maker.build_analysis_evidence(conn, 2)
    system, user = prompt_maker.messages(ev, "summarise_analysis")
    assert len(system) + len(user) <= prompt_maker.PROMPT_CHARS


def test_summary_reply_without_actions_parses_for_analysis_only(case):
    _, conn, _ = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    raw = json.dumps(clean_summary(ev))
    assert verifier.parse(raw, SummaryOutput)[0] is not None
    assert verifier.parse(raw, ExplainOutput)[0] is None


def test_ai_page_shows_explanation_with_badge_and_flags(case, monkeypatch):
    client, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    stub = StubBackend([json.dumps(clean_output(ev) | {"summary": "The server was compromised."})])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    explain.generate(conn, inc["id"], "explain_simple", stub)
    page = client.get(f"/ai?case={inc['id']}&intent=explain_simple")
    assert page.status_code == 200
    assert "1 flagged" in page.text and 'class="flagged"' in page.text and "E2" in page.text
    r = client.post(f"/api/cases/{inc['id']}/explain", data={"intent": "nope", "csrf_token": csrf(client, "/ai")})
    assert r.status_code == 400
    assert client.get(f"/api/cases/{inc['id']}/explain?intent=explain_simple").json()["state"] == "done"


def test_ai_page_shows_prompt_for_the_selected_intent(case):
    client, conn, inc = case
    before = conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0]
    page = client.get(f"/ai?case={inc['id']}&intent=what_to_do")
    assert page.status_code == 200
    assert 'id="prompt-text"' in page.text
    assert "Focus on recommended_actions" in page.text
    assert "Evidence package:" in page.text
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == before


def test_saved_explanations_stay_listed_and_open_after_the_evidence_changes(case):
    client, conn, inc = case
    ev = prompt_maker.build_evidence(conn, inc["id"])
    first = explain.generate(conn, inc["id"], "explain_simple", StubBackend([json.dumps(clean_output(ev))]))
    explain.generate(conn, inc["id"], "what_to_do", StubBackend([json.dumps(clean_output(ev))]))
    page = client.get("/ai").text
    assert "Saved explanations" in page and page.count('href="/ai?interpretation=') == 2
    conn.execute("UPDATE devices SET type = 'guest' WHERE ip = ?", (WORKSTATION,))     # evidence changes
    old = client.get(f"/ai?interpretation={first}")
    assert old.status_code == 200 and "evidence has changed since" in old.text and "Verified" in old.text
    assert client.get("/ai?interpretation=999").status_code == 404


def test_running_explanation_reports_an_estimated_percent(case, monkeypatch):
    _, conn, inc = case
    inc_id = inc["id"]
    conn.executemany("INSERT INTO interpretations(case_id, intent, model, evidence_hash, created_at, latency_s) "
                     "VALUES (?, 'explain_simple', 'm', ?, 'x', 100)", [(inc_id, f"h{i}") for i in range(3)])
    monkeypatch.setitem(explain.JOBS, (inc_id, "explain_simple"), {"state": "running", "started": explain.time.monotonic() - 50})
    s = explain.status(conn, inc_id, "explain_simple")
    assert s["state"] == "running" and s["percent"] == 50 and "started" not in s
    explain.JOBS[(inc_id, "explain_simple")]["started"] -= 500                       # far past the estimate: held at 95
    assert explain.status(conn, inc_id, "explain_simple")["percent"] == 95


def test_a_running_explanation_can_be_stopped(case, monkeypatch):
    import threading
    client, conn, inc = case
    entered = threading.Event()

    class SlowBackend:                          # streams until stopped, like Ollama
        model = "slow"

        def chat(self, system, user, schema, stop=None):
            entered.set()
            stop.wait(10)
            raise explain.Stopped("Stopped.")
    monkeypatch.setattr(explain, "backend_for", lambda conn: SlowBackend())
    explain.start(client.app.state.db_path, inc["id"], "explain_simple")
    assert entered.wait(5)
    r = client.post(f"/api/cases/{inc['id']}/explain/stop",
                    data={"intent": "explain_simple", "csrf_token": csrf(client, "/ai")})
    assert r.json() == {"stopped": True}
    for _ in range(100):
        if explain.status(conn, inc["id"], "explain_simple")["state"] == "none":
            break
        explain.time.sleep(0.05)
    assert explain.status(conn, inc["id"], "explain_simple") == {"state": "none"}
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'explanation_stopped'").fetchone()[0] == 1


def test_clear_saved_explanations_of_the_selected_analysis(case):
    client, conn, inc = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'other', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts) "
                 "VALUES (999, 2, 't', 'single', '[]', '[]', 1)")
    conn.executemany("INSERT INTO interpretations(case_id, intent, model, evidence_hash, created_at) "
                     "VALUES (?, 'explain_simple', 'm', 'h', 'x')", [(inc["id"],), (inc["id"],), (999,)])
    r = client.post("/ai/history/clear", data={"csrf_token": csrf(client, "/settings")})
    assert r.status_code == 303
    assert [r[0] for r in conn.execute("SELECT case_id FROM interpretations")] == [999]   # other analysis kept


def test_summary_button_shows_above_the_case_picker(case):
    client, conn, inc = case
    page = client.get(f"/ai?case={inc['id']}&intent=explain_simple")
    assert page.status_code == 200
    html = page.text
    assert 'action="/ai/summary"' in html
    assert "Generate Overall Summary" in html
    assert html.index("Generate Overall Summary") < html.index('id="ai-case"')
    assert 'type="submit" disabled' not in html          # enabled for the selected analysis
    assert '&intent=summarise_analysis"' not in html     # no longer a visible per-case intent link


def test_summary_post_starts_and_redirects(case, monkeypatch):
    client, conn, inc = case
    started = []
    monkeypatch.setattr(explain, "start", lambda db_path, subject_id, intent, data_dir=None: started.append((subject_id, intent)))
    assert client.post("/ai/summary").status_code == 400
    assert started == []
    r = client.post("/ai/summary", data={"csrf_token": csrf(client, "/ai")})
    assert r.status_code == 303
    assert r.headers["location"] == "/ai?intent=summarise_analysis"
    assert started == [(1, "summarise_analysis")]


def test_summary_uses_selected_analysis_not_the_viewed_case(case, monkeypatch):
    client, conn, inc = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'empty', 'offline', 'done', 'x')")
    client.cookies.set("netseer_analysis", "2")          # selected analysis has no cases
    page = client.get(f"/ai?case={inc['id']}&intent=explain_simple")
    assert page.status_code == 200
    assert "Generate Overall Summary" in page.text and "This analysis has no cases yet." in page.text
    assert 'type="submit" disabled' in page.text
    started = []
    monkeypatch.setattr(explain, "start", lambda db_path, subject_id, intent, data_dir=None: started.append((subject_id, intent)))
    r = client.post("/ai/summary", data={"csrf_token": csrf(client, "/ai")})
    assert r.status_code == 303 and r.headers["location"] == "/ai" and started == []


def test_summary_post_with_no_selected_analysis_redirects(case, monkeypatch):
    client, conn, inc = case
    client.cookies.delete("netseer_analysis")
    started = []
    monkeypatch.setattr(explain, "start", lambda db_path, subject_id, intent, data_dir=None: started.append((subject_id, intent)))
    r = client.post("/ai/summary", data={"csrf_token": csrf(client, "/ai")})
    assert r.status_code == 303 and r.headers["location"] == "/ai" and started == []


def test_cached_summary_reopens_via_history(case, monkeypatch):
    client, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    assert stub.calls == 1
    started = []
    monkeypatch.setattr(explain, "start", lambda db_path, subject_id, intent, data_dir=None: started.append((subject_id, intent)))
    r = client.post("/ai/summary", data={"csrf_token": csrf(client, "/ai")})
    assert r.status_code == 303 and started == []         # cached summary reused, no new job
    assert r.headers["location"] == "/ai?intent=summarise_analysis"
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200 and "Verified" in page.text
    assert f'href="/ai?interpretation={sid}"' in client.get("/ai").text
    assert client.get(f"/ai?interpretation={sid}").status_code == 200


def test_all_note_analysis_has_no_case_examples(case):
    _, conn, _ = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'notes', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band) "
                 "VALUES (700, 2, 'note case', 'single', '[]', '[]', 1, 'Note')")
    ev = prompt_maker.build_analysis_evidence(conn, 2)
    assert ev["scope"] == "analysis" and ev["analysis_id"] == 2 and ev["n_cases"] == 1
    assert "case_id" not in ev and "band" not in ev
    assert sum(f["kind"] == "case" for f in ev["facts"]) == 0     # no Note examples
    assert ev["facts"][0]["text"].startswith('Analysis "notes"')
    assert any("only counted in their alert class" in u for u in ev["unknowns"])


def test_migration_moves_legacy_summaries_to_analysis(tmp_path):
    """A legacy interpretations table moves summarise_analysis rows to their case's analysis and clears case_id."""
    path = tmp_path / "legacy.db"
    conn = db.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE analyses (id INTEGER PRIMARY KEY, name TEXT, mode TEXT, status TEXT, created_at TEXT);
            CREATE TABLE cases (id INTEGER PRIMARY KEY, analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
                title TEXT, rule TEXT, src_ips_json TEXT, dest_ips_json TEXT, n_alerts INTEGER);
            CREATE TABLE interpretations (
                id INTEGER PRIMARY KEY,
                case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                intent TEXT NOT NULL,
                model TEXT NOT NULL,
                evidence_hash TEXT NOT NULL,
                output_json TEXT,
                verification_json TEXT,
                created_at TEXT NOT NULL,
                latency_s REAL);
            CREATE INDEX idx_interpretations_case ON interpretations(case_id, intent, evidence_hash);
            INSERT INTO analyses (id, name, mode, status, created_at) VALUES (1, 'a', 'offline', 'done', 'x');
            INSERT INTO cases (id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts)
                VALUES (10, 1, 'c', 'single', '[]', '[]', 1);
            INSERT INTO interpretations (id, case_id, intent, model, evidence_hash, output_json, verification_json,
                created_at, latency_s)
                VALUES (1, 10, 'summarise_analysis', 'm', 'h1', '{"x":1}', '{"passed":true}', '2026-01-01T00:00:00+00:00', 1.5),
                       (2, 10, 'explain_simple', 'm', 'h2', '{"x":2}', '{"passed":false}', '2026-01-01T00:00:00+00:00', 2.5);
            """
        )
        db._migrate(conn)
        s = conn.execute("SELECT * FROM interpretations WHERE id = 1").fetchone()
        assert s["analysis_id"] == 1 and s["case_id"] is None          # moved to the analysis, case cleared
        assert s["intent"] == "summarise_analysis" and s["model"] == "m" and s["evidence_hash"] == "h1"
        assert json.loads(s["output_json"]) == {"x": 1} and json.loads(s["verification_json"]) == {"passed": True}
        assert s["created_at"] == "2026-01-01T00:00:00+00:00" and s["latency_s"] == 1.5
        o = conn.execute("SELECT * FROM interpretations WHERE id = 2").fetchone()
        assert o["case_id"] == 10 and o["analysis_id"] is None          # ordinary case row untouched
        db._migrate(conn)                                               # repeated init: no second rebuild
        assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == 2
        fk = conn.execute("PRAGMA foreign_key_list(interpretations)").fetchall()
        assert any(r["table"] == "cases" and r["from"] == "case_id" for r in fk)
        assert any(r["table"] == "analyses" and r["from"] == "analysis_id" for r in fk)
    finally:
        conn.close()


def test_summary_survives_case_deletion_but_not_analysis_deletion(case, monkeypatch):
    client, conn, _ = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    row = conn.execute("SELECT case_id, analysis_id FROM interpretations WHERE id = ?", (sid,)).fetchone()
    assert row["analysis_id"] == 1 and row["case_id"] is None
    conn.execute("DELETE FROM cases WHERE analysis_id = 1")
    assert conn.execute("SELECT COUNT(*) FROM interpretations WHERE id = ?", (sid,)).fetchone()[0] == 1
    reopened = client.get(f"/ai?interpretation={sid}")
    assert reopened.status_code == 200 and "Claims and their evidence" in reopened.text
    conn.execute("DELETE FROM analyses WHERE id = 1")                   # deleting the analysis cascades it
    assert conn.execute("SELECT COUNT(*) FROM interpretations WHERE id = ?", (sid,)).fetchone()[0] == 0


def test_summary_history_is_isolated_per_analysis(case, monkeypatch):
    client, conn, inc = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'other', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts) "
                 "VALUES (999, 2, 't', 'single', '[]', '[]', 1)")
    ev1 = explain.evidence_for(conn, 1, "summarise_analysis")
    ev2 = explain.evidence_for(conn, 2, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev1)), json.dumps(clean_summary(ev2))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid1 = explain.generate(conn, 1, "summarise_analysis", stub)
    sid2 = explain.generate(conn, 2, "summarise_analysis", stub)
    assert sid1 != sid2
    page = client.get("/ai").text                                      # selected analysis 1
    assert f'href="/ai?interpretation={sid1}"' in page
    assert f'href="/ai?interpretation={sid2}"' not in page


def test_summary_view_shows_analysis_and_own_section(case, monkeypatch):
    client, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    page = client.get("/ai?intent=summarise_analysis").text
    assert "Summary of the whole analysis" in page
    assert "with IT" not in page
    assert "send IT" not in page
    assert "Generate Overall Summary" in page
    assert f'href="/ai?interpretation={sid}"' in page                 # dedicated saved section link
    saved = client.get("/ai").text
    assert "Overall Summary" in saved                                 # its own heading group
    # the summary group has no Case column: the case table only appears for case rows
    assert "<th>Case</th>" not in saved


def test_summary_generate_stores_analysis_ownership_and_prompt(case, monkeypatch):
    _, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    row = conn.execute("SELECT case_id, analysis_id, intent FROM interpretations WHERE id = ?", (sid,)).fetchone()
    assert row["analysis_id"] == 1 and row["case_id"] is None and row["intent"] == "summarise_analysis"
    assert explain.generate(conn, 1, "summarise_analysis", stub) == sid and stub.calls == 1   # cached by analysis
    system, user = prompt_maker.messages(ev, "summarise_analysis")
    assert "recommended_actions" not in user
    assert "escalate" not in user
    assert "Do not recommend actions" in system


def test_first_check_panel_shows_without_generation(case):
    client, conn, inc = case
    before = conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0]
    page = client.get(f"/ai?case={inc['id']}&intent=explain_simple")
    assert page.status_code == 200
    assert "First check" in page.text
    assert f'href="/cases/{inc["id"]}#raw-alerts"' in page.text
    assert conn.execute("SELECT COUNT(*) FROM interpretations").fetchone()[0] == before   # GET never generates


def test_first_check_panel_summary_and_collapsed_evidence(case, monkeypatch):
    client, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    explain.generate(conn, 1, "summarise_analysis", stub)
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "Do first" in page.text
    assert f'href="/cases/{inc["id"]}#raw-alerts"' in page.text
    assert '<details data-pause-live>' in page.text
    assert page.text.index("<summary>Model explanation and evidence") < page.text.index("<summary>Evidence package")


def test_first_check_panel_note_only_shows_alerts_review(case):
    client, conn, _ = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'notes', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band) "
                 "VALUES (700, 2, 'note case', 'single', '[]', '[]', 1, 'Note')")
    client.cookies.set("netseer_analysis", "2")
    page = client.get("/ai?intent=summarise_analysis")
    assert page.status_code == 200
    assert "Do first" in page.text
    assert "Nothing urgent was found" in page.text                        # Note-only fallback
    assert 'href="/cases/700"' not in page.text                           # no Note case linked from the panel


def test_first_check_panel_scopes_to_summary_analysis(case, monkeypatch):
    client, conn, inc = case
    ev = explain.evidence_for(conn, 1, "summarise_analysis")
    stub = StubBackend([json.dumps(clean_summary(ev))])
    monkeypatch.setattr(explain, "backend_for", lambda conn: stub)
    sid = explain.generate(conn, 1, "summarise_analysis", stub)
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'other', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band) "
                 "VALUES (999, 2, 'other case', 'single', '[]', '[]', 1, 'High')")
    client.cookies.set("netseer_analysis", "2")
    page = client.get(f"/ai?interpretation={sid}")
    assert page.status_code == 200
    assert f'href="/cases/{inc["id"]}#raw-alerts"' in page.text
    assert 'href="/cases/999#raw-alerts"' not in page.text
