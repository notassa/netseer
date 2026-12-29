"""Step 10: optional TI and cloud LLM, both off without keys; keys are stored encrypted."""

from __future__ import annotations

import json
import re

import httpx
import pytest

from netseer.ai import llm_caller, prompt_maker
from netseer.src import keystore
from netseer.src.config import set_setting
from netseer.src.database import db
from netseer.src.engine import ti
from netseer.src.engine.acp import run_acp
from netseer.tests.test_auth import admin_client, csrf  # noqa: F401 - fixture
from netseer.tests.test_contextor import conn  # noqa: F401 - fixture
from netseer.tests.test_cases import scored  # noqa: F401 - fixture

EXT = "198.51.100.66"          # the note-case source (a documentation address, so _public is patched)


@pytest.fixture(autouse=True)
def key_file(tmp_path, monkeypatch):
    monkeypatch.setattr(keystore, "KEY_FILE", tmp_path / "netseer.key")


def test_no_keys_means_no_ti(scored):  # noqa: F811
    client, conn = scored
    run_acp(conn, 1)
    assert not ti.enabled(conn) and ti.enrich(conn, 1) == 0
    assert client.get("/settings").status_code == 200 and client.get("/ai").status_code == 200
    assert isinstance(llm_caller.backend_for(conn), llm_caller.OllamaBackend)


def test_ti_result_reaches_the_evidence_and_does_not_rescore(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    run_acp(conn, 1)
    before = conn.execute("SELECT score FROM cases WHERE src_ips_json LIKE ?", (f"%{EXT}%",)).fetchone()["score"]
    keystore.set_key(conn, "abuseipdb", "secret-abuse-key")
    calls = []
    monkeypatch.setattr(ti, "_public", lambda ip: ip == EXT)
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append((source, ip, key)) or {"score": 0.9})
    assert ti.enrich(conn, 1) == 1 and calls == [("abuseipdb", EXT, "secret-abuse-key")]
    assert ti.enrich(conn, 1) == 0                                    # cached until Detonate
    inc = conn.execute("SELECT * FROM cases WHERE src_ips_json LIKE ?", (f"%{EXT}%",)).fetchone()
    assert inc["score"] == before                                    # TI no longer re-scores
    ev = prompt_maker.build_evidence(conn, inc["id"])
    assert any(f["kind"] == "ti" and "abuse confidence" in f["text"] and "90%" in f["text"] for f in ev["facts"])


@pytest.mark.parametrize("stats, result", [({"malicious": 5, "harmless": 80}, {"malicious": 5, "engines": 85}),
                                           ({}, {"malicious": 0, "engines": 0})])
def test_virustotal_keeps_only_malicious_and_engines(monkeypatch, stats, result):
    body = {"data": {"attributes": {"last_analysis_stats": stats}}}
    resp = httpx.Response(200, json=body, request=httpx.Request("GET", "https://x"))
    monkeypatch.setattr(httpx, "get", lambda *a, **k: resp)
    assert ti.fetch("virustotal", EXT, "k") == result


def test_abuseipdb_keeps_its_confidence_score(monkeypatch):
    body = {"data": {"abuseConfidenceScore": 90, "totalReports": 5, "countryCode": "US"}}
    resp = httpx.Response(200, json=body, request=httpx.Request("GET", "https://x"))
    monkeypatch.setattr(httpx, "get", lambda *a, **k: resp)
    out = ti.fetch("abuseipdb", EXT, "k")
    assert out["score"] == pytest.approx(0.9)


def test_keys_are_encrypted_and_write_only(scored):  # noqa: F811
    client, conn = scored
    r = client.post("/settings/ai", data={"csrf_token": csrf(client, "/settings"), "llm_backend": "cloud",
                                          "llm_model": "llama3.2:3b", "cloud_provider": "openai",
                                          "cloud_model": "", "key_virustotal": "vt-secret"})
    assert r.status_code == 303
    row = conn.execute("SELECT ciphertext FROM api_keys WHERE name = 'virustotal'").fetchone()
    assert row and "vt-secret" not in row[0] and keystore.get_key(conn, "virustotal") == "vt-secret"
    page = client.get("/settings?tab=ai").text
    assert "vt-secret" not in page and "paste a key to enable" in page
    assert json.loads(conn.execute("SELECT value FROM settings WHERE key = 'llm_backend'").fetchone()[0]) == "ollama"


def test_cloud_backend_posts_openai_style(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    for key, value in (("llm_backend", "cloud"), ("cloud_model", "small-model")):
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
    keystore.set_key(conn, "openai", "sk-test")
    sent = {}

    def post(url, json, timeout, headers):  # noqa: A002 - mirrors httpx.post
        sent.update(url=url, body=json, headers=headers)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]}, request=httpx.Request("POST", url))
    monkeypatch.setattr(llm_caller.httpx, "post", post)
    backend = llm_caller.backend_for(conn)
    assert isinstance(backend, llm_caller.CloudBackend) and backend.chat("s", "u", {"type": "object"}) == "{}"
    assert sent["url"] == "https://api.openai.com/v1/chat/completions"
    assert sent["headers"]["Authorization"] == "Bearer sk-test" and sent["body"]["model"] == "small-model"
    assert sent["body"]["response_format"]["type"] == "json_schema"


def test_settings_tabs_show_their_own_content_and_saves_return_to_their_tab(scored):  # noqa: F811
    client, _ = scored
    marks = {"general": "NetSeer configuration", "accounts": "Create the user account",
             "ai": "AI backend and API keys", "maintenance": "Danger zone"}
    for tab, mark in marks.items():
        page = client.get(f"/settings?tab={tab}").text
        assert mark in page and 'id="page-tabs"' in page and '<details class="card section"' not in page
        assert all(other not in page for t, other in marks.items() if t != tab)
    assert client.get("/settings?tab=nope").text == client.get("/settings").text
    assert "/settings/ai/models" in client.get("/settings?tab=ai").text   # the model-list script is on the page
    general = client.get("/settings?tab=general").text
    assert 'id="tab-theme"' in general and 'id="config-form"' in general
    r = client.post("/settings/ai", data={"csrf_token": csrf(client, "/settings"), "llm_backend": "ollama",
                                          "llm_model": "llama3.2:3b", "cloud_provider": "openai", "cloud_model": ""})
    assert r.headers["location"] == "/settings?tab=ai"


def test_general_tab_holds_devices_and_display_inside_the_config_form(scored):  # noqa: F811
    client, _ = scored
    page = client.get("/settings?tab=general").text
    form = page[page.index('id="config-form"'):page.index("</form>", page.index('id="config-form"'))]
    assert 'name="data_unit"' in form and 'name="mac_lookup_online"' in form
    assert "<h3>Devices</h3>" in form and "<h3>Display</h3>" in form
    assert 'id="tab-display"' not in page and "form=\"config-form\"" not in page


def test_ai_tab_groups_keys_and_wraps_backend_fields(scored):  # noqa: F811
    client, conn = scored
    page = client.get("/settings?tab=ai").text
    assert 'id="ai-local-fields"' in page and 'id="ai-cloud-fields"' in page
    assert " hidden" not in page[page.index('id="ai-local-fields"'):page.index('id="ai-cloud-fields"') + 40]
    cloud_h, ti_h = page.index("<h3>Cloud LLM</h3>"), page.index("<h3>Threat intelligence</h3>")
    assert cloud_h < ti_h
    for name in keystore.KEY_NAMES:
        assert page.count(f'name="key_{name}"') == 1
        pos = page.index(f'name="key_{name}"')
        assert (cloud_h < pos < ti_h) == (name in llm_caller.PROVIDERS)
        assert (pos > ti_h) == (name not in llm_caller.PROVIDERS)
    r = client.post("/settings/ai", data={"csrf_token": csrf(client, "/settings"), "llm_backend": "ollama",
                                          "llm_model": "llama3.2:3b", "cloud_provider": "deepseek",
                                          "cloud_model": "deepseek-flash"})
    assert r.status_code == 303
    saved = {k: json.loads(v) for k, v in conn.execute(
        "SELECT key, value FROM settings WHERE key IN ('cloud_provider', 'cloud_model')")}
    assert saved == {"cloud_provider": "deepseek", "cloud_model": "deepseek-flash"}


def test_accounts_tab_has_sessions_card_and_reset_order_only_with_two_accounts(scored):  # noqa: F811
    client, _ = scored
    one = client.get("/settings?tab=accounts").text
    assert 'id="tab-sessions"' in one and 'data-reset-sort="accounts-table"' not in one
    pw = "violet harbour lantern morning"
    client.post("/settings/users", data={"csrf_token": csrf(client, "/settings?tab=accounts"), "username": "viewer",
                                         "password": pw, "confirm": pw})
    assert 'data-reset-sort="accounts-table"' in client.get("/settings?tab=accounts").text


def test_cloud_without_model_or_key_flashes_an_error_and_stays_local(scored):  # noqa: F811
    client, conn = scored
    r = client.post("/settings/ai", data={"csrf_token": csrf(client, "/settings"), "llm_backend": "cloud",
                                          "llm_model": "llama3.2:3b", "cloud_provider": "openai", "cloud_model": ""})
    assert r.headers["location"] == "/settings?tab=ai"
    page = client.get("/settings?tab=ai").text
    assert "Saved, but NetSeer stays on the local LLM" in page and "AI settings saved." not in page
    assert json.loads(conn.execute("SELECT value FROM settings WHERE key = 'llm_backend'").fetchone()[0]) == "ollama"


def test_deepseek_backend_uses_json_object(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    for key, value in (("llm_backend", "cloud"), ("cloud_provider", "deepseek"), ("cloud_model", "deepseek-flash")):
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
    keystore.set_key(conn, "deepseek", "sk-test")
    sent = {}

    def post(url, json, timeout, headers):  # noqa: A002 - mirrors httpx.post
        sent.update(url=url, body=json, headers=headers)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]}, request=httpx.Request("POST", url))
    monkeypatch.setattr(llm_caller.httpx, "post", post)
    backend = llm_caller.backend_for(conn)
    assert backend.chat("s", "u", {"type": "object"}) == "{}"
    assert sent["url"] == "https://api.deepseek.com/chat/completions"
    assert sent["body"]["response_format"] == {"type": "json_object"}
    assert "JSON schema of the reply" in sent["body"]["messages"][0]["content"]
    assert "temperature" in sent["body"]


def test_claude_backend_uses_strict_json_schema_and_no_temperature(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    for key, value in (("llm_backend", "cloud"), ("cloud_provider", "claude"), ("cloud_model", "claude-haiku-5-5")):
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
    keystore.set_key(conn, "claude", "sk-test")
    sent = {}

    def post(url, json, timeout, headers):  # noqa: A002 - mirrors httpx.post
        sent.update(url=url, body=json, headers=headers)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]}, request=httpx.Request("POST", url))
    monkeypatch.setattr(llm_caller.httpx, "post", post)
    backend = llm_caller.backend_for(conn)
    assert backend.chat("s", "u", {"type": "object"}) == "{}"
    assert sent["url"] == "https://api.anthropic.com/v1/chat/completions"
    assert sent["body"]["response_format"]["type"] == "json_schema"
    assert sent["body"]["response_format"]["json_schema"]["strict"] is True
    assert "temperature" not in sent["body"]


def test_cloud_http_error_redacts_the_key(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    for key, value in (("llm_backend", "cloud"), ("cloud_model", "small-model")):
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
    keystore.set_key(conn, "openai", "sk-secret-xyz")

    def post(url, json, timeout, headers):  # noqa: A002 - mirrors httpx.post
        return httpx.Response(400, text="bad request: sk-secret-xyz leaked", request=httpx.Request("POST", url))
    monkeypatch.setattr(llm_caller.httpx, "post", post)
    backend = llm_caller.backend_for(conn)
    with pytest.raises(llm_caller.LLMError) as exc:
        backend.chat("s", "u", {"type": "object"})
    assert "HTTP 400" in str(exc.value) and "sk-secret-xyz" not in str(exc.value)


def test_keys_per_provider_are_encrypted_and_never_leaked(scored, monkeypatch):  # noqa: F811
    client, conn = scored
    r = client.post("/settings/ai", data={"csrf_token": csrf(client, "/settings"), "llm_backend": "cloud",
                                          "llm_model": "llama3.2:3b", "cloud_provider": "deepseek",
                                          "cloud_model": "deepseek-flash", "key_deepseek": "sk-secret-xyz"})
    assert r.status_code == 303
    row = conn.execute("SELECT ciphertext FROM api_keys WHERE name = 'deepseek'").fetchone()
    assert row and "sk-secret-xyz" not in row[0] and keystore.get_key(conn, "deepseek") == "sk-secret-xyz"
    assert "sk-secret-xyz" not in client.get("/settings?tab=ai").text
    monkeypatch.setattr(llm_caller.httpx, "get", lambda *a, **k: (_ for _ in ()).throw(httpx.HTTPError("x")))
    r = client.get("/settings/ai/models", params={"provider": "deepseek"})
    assert r.status_code == 200
    assert r.json() == {"models": ["deepseek-flash", "deepseek-v4-pro"], "source": "built-in"}
    for detail in (row[0] for row in conn.execute("SELECT detail FROM audit_log")):
        assert "sk-secret-xyz" not in detail


def test_cloud_keys_are_not_shared_across_providers(scored):  # noqa: F811
    _, conn = scored
    for key, value in (("llm_backend", "cloud"), ("cloud_provider", "deepseek"), ("cloud_model", "deepseek-flash")):
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
    keystore.set_key(conn, "openai", "sk-openai")
    with pytest.raises(llm_caller.LLMError):
        llm_caller.backend_for(conn)


def test_migrate_drops_legacy_cloud_key_and_url(tmp_path):
    db_path = tmp_path / "legacy.db"
    db.init_db(db_path)
    conn = db.connect(db_path)
    conn.execute("INSERT INTO api_keys(name, ciphertext) VALUES ('cloud_llm', 'x')")
    conn.execute("INSERT INTO settings(key, value) VALUES ('cloud_url', ?)", (json.dumps("https://x"),))
    conn.close()
    db.init_db(db_path)
    conn = db.connect(db_path)
    assert conn.execute("SELECT 1 FROM api_keys WHERE name = 'cloud_llm'").fetchone() is None
    assert conn.execute("SELECT 1 FROM settings WHERE key = 'cloud_url'").fetchone() is None
    conn.close()


def test_ti_results_are_kept_until_detonate(scored, monkeypatch):  # noqa: F811
    _, conn = scored
    run_acp(conn, 1)
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: ip == EXT)
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append(ip) or {"score": 0.5})
    ti.enrich(conn, 1)
    conn.execute("UPDATE ti_cache SET fetched_at = '2000-01-01T00:00:00+00:00'")       # very old
    assert ti.enrich(conn, 1) == 0 and calls == [EXT]


def test_cached_ips_do_not_use_the_20_ip_cap(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    ips = [f"203.0.113.{i}" for i in range(21)]
    conn.execute("INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, score) "
                 "VALUES (1, 't', 'r', '[]', ?, 1, 0)", (json.dumps(ips),))
    for ip in ips[:20]:                                    # the first 20 are already cached
        conn.execute("INSERT INTO ti_cache(indicator, source, result_json, fetched_at) "
                     "VALUES (?, 'abuseipdb', ?, 'x')", (f"abuseipdb:{ip}", json.dumps({"score": 0.0})))
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append(ip) or {"score": 0.5})
    assert ti.enrich(conn, 1) == 1 and calls == [ips[20]]  # reaches the 21st IP


def test_virustotal_rate_limit_waits_between_calls_even_on_failure(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "virustotal", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    ips = ["203.0.113.1", "203.0.113.2"]
    conn.execute("INSERT INTO cases(analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, score) "
                 "VALUES (1, 't', 'r', '[]', ?, 1, 0)", (json.dumps(ips),))
    calls, sleeps = [], []
    def fetch(source, ip, key):
        calls.append((source, ip))
        if ip == ips[0]:
            raise httpx.HTTPError("boom")
        return {"score": 0.5}
    monkeypatch.setattr(ti, "fetch", fetch)
    assert ti.enrich(conn, 1, sleep=sleeps.append) == 1
    assert calls == [("virustotal", ips[0]), ("virustotal", ips[1])]
    assert sleeps == [ti.VT_GAP_S]                          # none before the first VT call, one before the second


def test_lookup_one_cache_hit_makes_no_fetch(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    conn.execute("INSERT INTO ti_cache(indicator, source, result_json, fetched_at) "
                 "VALUES (?, 'abuseipdb', ?, 'x')", (f"abuseipdb:{EXT}", json.dumps({"score": 0.7})))
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append(ip) or {"score": 0.0})
    out = ti.lookup_one(conn, EXT)
    assert calls == [] and out["results"] == {"abuseipdb": {"score": 0.7}}


def test_lookup_one_miss_fetches_and_stores(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append((source, ip)) or {"score": 0.4})
    out = ti.lookup_one(conn, EXT)
    assert calls == [("abuseipdb", EXT)] and out["results"]["abuseipdb"] == {"score": 0.4}
    row = conn.execute("SELECT result_json FROM ti_cache WHERE indicator = ?", (f"abuseipdb:{EXT}",)).fetchone()
    assert row and json.loads(row[0]) == {"score": 0.4}


def test_lookup_one_private_ip_does_not_fetch(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: False)
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append(ip) or {"score": 0.0})
    out = ti.lookup_one(conn, "10.0.0.1")
    assert calls == [] and out["public"] is False and out["results"] == {}


def test_lookup_one_no_keys_is_off(conn, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    calls = []
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: calls.append(ip) or {"score": 0.0})
    out = ti.lookup_one(conn, EXT)
    assert out["off"] is True and calls == []


def test_lookup_one_vt_gap_waits_between_calls(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "virustotal", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    monkeypatch.setattr(ti, "_vt_last", float("-inf"))
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: {"score": 0.5})
    sleeps = []
    ticks = iter([100.0, 100.0, 103.0, 103.0])
    ti.lookup_one(conn, "203.0.113.1", sleep=sleeps.append, clock=ticks.__next__)
    ti.lookup_one(conn, "203.0.113.2", sleep=sleeps.append, clock=ticks.__next__)
    assert sleeps == [12.0]                                 # 15 - (103.0 - 100.0), none before the first


def test_lookup_one_fetch_error_records_and_skips(conn, monkeypatch):  # noqa: F811
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: (_ for _ in ()).throw(httpx.HTTPError("boom")))
    out = ti.lookup_one(conn, EXT)
    assert out["errors"] == {"abuseipdb": "boom"} and out["results"] == {}
    assert conn.execute("SELECT 1 FROM ti_cache").fetchone() is None
    row = conn.execute("SELECT detail FROM audit_log WHERE action = 'ti_failed'").fetchone()
    assert row and row[0] == f"abuseipdb {EXT}: boom"


def test_ti_endpoint_returns_json(scored, monkeypatch):  # noqa: F811
    client, conn = scored
    keystore.set_key(conn, "abuseipdb", "k")
    monkeypatch.setattr(ti, "_public", lambda ip: True)
    monkeypatch.setattr(ti, "fetch", lambda source, ip, key: {"score": 0.6})
    headers = {"X-CSRF-Token": csrf(client, "/devices")}
    r = client.post("/api/ti/198.51.100.66", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["ip"] == "198.51.100.66" and body["results"]["abuseipdb"]["score"] == 0.6


def test_ti_endpoint_rejects_bad_ip(scored):  # noqa: F811
    client, _ = scored
    headers = {"X-CSRF-Token": csrf(client, "/devices")}
    assert client.post("/api/ti/not-an-ip", headers=headers).status_code == 400


def test_ti_endpoint_needs_csrf(scored):  # noqa: F811
    client, _ = scored
    assert client.post("/api/ti/198.51.100.66").status_code == 400


def test_settings_unsaved_changes_dialog_is_admin_only(admin_client):  # noqa: F811
    from netseer.tests.test_auth import USER_PW, login
    assert 'id="unsaved-dialog"' in admin_client.get("/settings").text
    token = csrf(admin_client, "/settings")
    admin_client.post("/settings/users", data={"csrf_token": token, "username": "viewer",
                                               "password": USER_PW, "confirm": USER_PW})
    admin_client.post("/logout", data={"csrf_token": token})
    assert login(admin_client, "viewer", USER_PW).status_code == 303
    assert 'id="unsaved-dialog"' not in admin_client.get("/settings").text


def _tags(monkeypatch, payload):
    """Stub Ollama's /api/tags with `payload`, or raise it when it is an exception."""
    def get(url, **kw):
        assert url.endswith("/api/tags")
        if isinstance(payload, Exception):
            raise payload
        return type("R", (), {"raise_for_status": lambda s: None, "json": lambda s: payload})()
    monkeypatch.setattr(llm_caller.httpx, "get", get)


def test_list_local_models_keeps_text_models_only(monkeypatch):
    _tags(monkeypatch, {"models": [{"name": "b:1", "capabilities": ["completion"]}, {"name": "a:old"},
                                   {"name": "embed", "capabilities": ["embedding"]}]})
    assert llm_caller.list_local_models() == ["a:old", "b:1"]
    _tags(monkeypatch, httpx.ConnectError("down"))
    assert llm_caller.list_local_models() is None


def _model_page(scored, monkeypatch, models, saved):
    client, conn = scored
    set_setting(conn, "llm_model", saved)
    monkeypatch.setattr(llm_caller, "list_local_models", lambda: models)
    page = client.get("/settings?tab=ai").text
    return page, page[page.index('<select id="ai-model"'):]


def test_local_model_dropdown_lists_installed_models(scored, monkeypatch):  # noqa: F811
    full, page = _model_page(scored, monkeypatch, ["a:1", "b:2"], "b:2")
    assert "AI &amp; TI" in full
    assert '<option value="a:1">' in page and '<option value="b:2" selected>' in page
    assert "Installed Ollama models" in page


def test_local_model_dropdown_keeps_a_saved_model_that_is_not_installed(scored, monkeypatch):  # noqa: F811
    _, page = _model_page(scored, monkeypatch, ["a:1"], "gone:9")
    assert '<option value="gone:9" selected>gone:9 (not installed)</option>' in page


def test_local_model_dropdown_when_ollama_is_unreachable(scored, monkeypatch):  # noqa: F811
    _, page = _model_page(scored, monkeypatch, None, "a:1")
    assert '<option value="a:1" selected>a:1</option>' in page and "not installed" not in page
    assert "Ollama is not reachable" in page
