"""Home page: the code-computed summary cards (found table, do-first steps, devices at risk)."""

from __future__ import annotations

import json
import re

from netseer.ai.summary import analysis_summary
from netseer.src.engine.acp import run_acp
from netseer.src.engine.scorer import MODEL_VERSION
from netseer.tests.test_ai import case  # noqa: F401 - fixture
from netseer.tests.test_auth import admin_client  # noqa: F401 - case depends on it
from netseer.tests.test_cases import scored  # noqa: F401 - case depends on it
from netseer.tests.test_contextor import add_alert


def test_home_found_table_and_counts(case):
    client, conn, _ = case
    page = client.get("/")
    assert page.status_code == 200
    assert "What was found" in page.text
    assert "Every case is counted once, under its most common alert class." in page.text
    assert '<th>Alert class</th>' in page.text and '<th>Cases</th>' in page.text
    assert 'id="home-found" data-live' in page.text
    for label in ("Events", "Alerts", "Cases", "Devices"):
        assert label in page.text


def test_home_top_row_links_and_band_counts(case):
    client, conn, _ = case
    text = client.get("/").text
    stats = text.split('id="home-stats"', 1)[1].split('class="home-split', 1)[0]
    for href in ("/alerts?tab=alerts", "/cases", "/devices?tab=devices"):
        assert f'<a class="stat" href="{href}">' in stats
    cards = text.split('id="home-cases"', 1)[1].split('id="home-at-risk"', 1)[0]
    for band, n in conn.execute("SELECT band, COUNT(*) FROM cases WHERE analysis_id = 1 GROUP BY band").fetchall():
        after = cards.split(f'<a href="/cases?band={band}" style="text-decoration:none">', 1)[1].split("</a>", 1)[0]
        assert f'<span class="muted">{n}</span>' in after
        assert f'style="flex-grow:{n}" aria-label="{band}: {n} case' in cards    # bar segment links and carries the count
        assert f'href="/cases?band={band}" style="flex-grow:{n}"' in cards
    assert "/cases?band=" not in text.split('id="home-at-risk"', 1)[1].split('id="home-found"', 1)[0]


def test_home_stat_tiles_and_steps_inside_review_card(case):
    client, _, _ = case
    text = client.get("/").text
    stats = text.split('id="home-stats"', 1)[1].split('class="home-split', 1)[0]
    assert re.findall(r'<div class="label">([^<]+)</div>', stats) == ["Events", "Alerts", "Traffic", "Cases", "Devices"]
    links = re.findall(r'<a class="stat" href="([^"]+)">.*?<div class="label">([^<]+)</div>', stats)
    assert links == [("/alerts?tab=alerts", "Alerts"), ("/cases", "Cases"), ("/devices?tab=devices", "Devices")]
    # steps follow the live review block and sit outside it, so a live refresh cannot close them
    top = text.index('<div id="home-top-cases" data-live>')
    steps = text.index('<details id="home-steps"')
    between = text[top:steps]
    assert top < steps and between.count("<div") == between.count("</div>")


def _review_heading(text: str) -> str:
    return text.split('id="home-top-cases"', 1)[1].split("<h2>", 1)[1].split("</h2>", 1)[0]


def test_home_review_card_heading_plural_and_status_card(case):
    client, conn, _ = case
    add_alert(conn, 0, "203.0.113.10", "10.0.0.5", sid=41, priority=1, classtype="attempted-admin")
    add_alert(conn, 1, "203.0.113.11", "10.0.0.5", sid=42, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    text = client.get("/").text
    s = analysis_summary(conn, 1)
    assert s["review_total"] > 1
    assert "Do first" not in text and "share the top score" not in text
    assert 'id="home-cases" data-live' in text
    for status, n in s["status_counts"].items():
        assert f'<a class="stat" href="/cases?status={status}"><div class="value">{n}</div>' in text
    assert text.count("#raw-alerts") == s["review_total"]
    assert _review_heading(text) == f"{s['review_total']} {s['review_band']} Cases Need Review"


def test_home_review_heading_singular_and_none(case):
    client, conn, inc = case
    head = _review_heading(client.get("/").text)
    assert head.startswith("1 ") and head.endswith("Case Needs Review")
    conn.execute("INSERT INTO case_reviews(analysis_id, src_ips_json, dest_ips_json, first_seen, status, n_alerts, "
                 "updated_at) SELECT analysis_id, src_ips_json, dest_ips_json, first_seen, 'Closed', n_alerts, 'x' "
                 "FROM cases")
    text = client.get("/").text
    assert _review_heading(text) == "No Cases Need Review"
    assert "Every scored case is marked Reviewed or Closed" in text
    assert 'href="/cases?status=Closed"' in text


def test_home_review_more_link(case):
    client, conn, _ = case
    for i in range(12):
        add_alert(conn, i, f"203.0.113.{100 + i}", f"10.0.1.{i}", sid=50 + i, priority=1, classtype="attempted-admin")
    run_acp(conn, 1)
    s = analysis_summary(conn, 1)
    rest = s["review_total"] - 10
    assert rest >= 1
    text = client.get("/").text
    assert _review_heading(text) == f"{s['review_total']} {s['review_band']} Cases Need Review"
    word = "case needs" if rest == 1 else "cases need"
    assert f'href="/cases?band={s["review_band"]}">{rest} more {s["review_band"]} {word} review</a>' in text


def test_home_note_only_analysis_says_nothing_urgent(case):
    client, conn, _ = case
    conn.execute("INSERT INTO analyses(id, name, mode, status, created_at) VALUES (2, 'notes', 'offline', 'done', 'x')")
    conn.execute("INSERT INTO cases(id, analysis_id, title, rule, src_ips_json, dest_ips_json, n_alerts, band, "
                 "factors_json) VALUES (700, 2, 'note case', 'single', '[]', '[]', 1, 'Note', ?)",
                 (json.dumps({"model_version": MODEL_VERSION}),))
    client.cookies.set("netseer_analysis", "2")
    page = client.get("/")
    assert page.status_code == 200
    assert "Nothing urgent was found" in page.text
    assert "no case has a scored priority" in page.text


def test_home_case_title_with_script_is_escaped(case):
    client, conn, inc = case
    conn.execute("UPDATE cases SET title = ? WHERE id = ?", ("<script>alert(1)</script>", inc["id"]))
    page = client.get("/")
    assert page.status_code == 200
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text


def test_home_has_no_ai_text(case):
    client, conn, _ = case
    page = client.get("/")
    assert page.status_code == 200
    assert "AI:" not in page.text


def test_home_steps_are_closed_details_outside_live_blocks(case):
    client, conn, _ = case
    text = client.get("/").text
    opening = text.split('<details', 1)[1].split(">", 1)[0]
    assert 'id="home-steps"' in opening and "open" not in opening.replace('id="home-steps"', "")
    assert "hidden" not in opening and "How to review these cases" in text
    # the data-dependent step text is live; the details element itself is not inside a live block
    assert 'id="home-steps-body" data-live' in text
    assert "How to review" not in text.split('id="home-top-cases"', 1)[1].split('id="home-steps"', 1)[0]
    conn.execute("DELETE FROM cases")
    assert "hidden" in client.get("/").text.split('id="home-steps"', 1)[1].split(">", 1)[0]


def test_home_found_show_all_button_only_over_five_classes(case):
    client, conn, _ = case
    assert 'id="found-toggle"' not in client.get("/").text
    for i in range(7):
        add_alert(conn, i * 400, f"203.0.113.{i + 20}", f"10.0.0.{i + 20}", sid=100 + i, classtype=f"class-{i}")
    run_acp(conn, 1)
    text = client.get("/").text
    n = len(analysis_summary(conn, 1)["classes"])
    assert n > 5
    assert f"Show all {n} classes" in text and 'aria-expanded="false"' in text and 'aria-controls="found-rows"' in text
    assert text.count('class="found-extra"') == n - 5
    assert 'class="found-bar" aria-hidden="true"' in text


def test_home_without_analysis_lists_at_most_five_analyses(admin_client):
    from netseer.src.database import db
    conn = db.connect(admin_client.app.state.db_path)
    for i in range(7):
        conn.execute("INSERT INTO analyses(name, mode, status, created_at) VALUES (?, 'offline', 'done', 'x')",
                     (f"cap-{i}",))
    conn.commit()
    admin_client.cookies.clear()
    from netseer.tests.test_auth import login
    login(admin_client)
    text = admin_client.get("/").text
    assert text.count('class="list-plain home-analyses"') == 1
    assert text.split('class="list-plain home-analyses"', 1)[1].split("</ul>", 1)[0].count("<form") == 5
    block = text.split('class="list-plain home-analyses"', 1)[1].split("</ul>", 1)[0]
    assert 'name="next" value="/"' in block and "cap-6" in block and "cap-1" not in block
