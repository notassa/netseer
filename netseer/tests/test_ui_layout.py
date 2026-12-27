"""UI layout changes: log out in the topbar, severity chips, and the alert-class bar chart markup."""

import re

from netseer.tests.test_devices import analysed  # noqa: F401


def test_logout_form_in_topbar_not_sidebar(analysed):
    client, _ = analysed
    page = client.get("/alerts").text
    assert "sidebar-foot" not in page
    topbar = page.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
    assert 'action="/logout"' in topbar
    assert "Log out" in topbar


def test_severity_chips_in_alert_table(analysed):
    client, _ = analysed
    page = client.get("/alerts").text
    assert 'class="band high">High' in page
    assert 'class="band medium">Medium' in page
    assert 'class="band low">Low' in page


def test_severity_chip_macro():
    from netseer.src.api.deps import templates

    chip = templates.env.get_template("macros.html").module.severity_chip
    four = str(chip(4))
    assert 'class="band note"' in four and ">Info<" in four
    assert ">7<" in str(chip(7))
    assert "unknown" in str(chip(None))


def test_static_files_are_revalidated(analysed):
    client, _ = analysed
    assert client.get("/static/js/app.js").headers["cache-control"] == "no-cache"


def test_live_refresh_shown_only_for_running_live(analysed):
    client, conn = analysed
    page = client.get("/alerts").text
    assert 'id="live-refresh"' not in page
    assert all(m in page for m in ('id="alerts-count" data-live', 'id="alerts-rows" data-live',
                                   'id="alerts-top-devices" data-live', 'id="alerts-mix-data"'))

    conn.execute("UPDATE analyses SET mode='live', status='running' WHERE id=1")
    topbar = client.get("/alerts").text.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
    assert 'id="live-refresh"' in topbar
    assert 'data-interval="30"' in topbar

    conn.execute("UPDATE analyses SET status='waiting_interfaces', started_at='2026-01-01' WHERE id=1")
    assert 'id="live-refresh"' in client.get("/alerts").text          # link dropped while capturing
    conn.execute("UPDATE analyses SET started_at=NULL WHERE id=1")
    assert 'id="live-refresh"' not in client.get("/alerts").text      # not started yet

    conn.execute("UPDATE analyses SET status='stopped' WHERE id=1")
    page = client.get("/alerts").text
    assert 'id="live-refresh"' not in page


def test_alerts_overview_open_ahead_of_alert_table(analysed):
    client, _ = analysed
    page = client.get("/alerts").text
    assert re.search(r'<details id="alerts-overview"[^>]*\bopen\b', page)
    assert page.index('id="alerts-overview"') < page.index('id="alerts-table-heading"')
    assert 'href="#alerts-table-heading"' in page


def test_case_detail_live_regions(analysed):
    client, conn = analysed
    client.get("/cases")               # run the ACP so a case exists
    cid = conn.execute("SELECT id FROM cases WHERE analysis_id = 1 LIMIT 1").fetchone()["id"]
    page = client.get(f"/cases/{cid}").text
    for id_ in ("case-title", "case-summary", "case-tactics", "case-why", "case-pairs",
                "case-links", "case-groups", "case-raw", "case-raw-count", "how-body"):
        assert f'id="{id_}" data-live' in page
    assert 'id="case-timeline-data"' in page


def test_ai_live_regions(analysed):
    client, _ = analysed
    client.get("/cases")
    page = client.get("/ai").text
    for id_ in ("ai-case", "ai-case-head", "prompt-text", "ai-history", "ai-history-link", "first-check"):
        assert f'id="{id_}" data-live' in page
    assert 'id="ai-view"' in page


def test_ai_summary_live_region(analysed):
    client, _ = analysed
    client.get("/cases")
    page = client.get("/ai?intent=summarise_analysis").text
    assert 'id="overall-summary" data-live' in page
    assert 'id="ai-view"' in page


def test_loading_alerts_dialog_on_originating_page(analysed):
    client, _ = analysed
    dialog = client.get("/devices").text.split('id="loading-alerts-dialog"', 1)[1]
    assert 'aria-labelledby="loading-alerts-title"' in dialog
    assert 'id="loading-alerts-title">Loading alerts' in dialog
    assert 'id="loading-alerts-status"' in dialog
    assert 'method="dialog"' in dialog
    assert 'autofocus>Cancel<' in dialog


def test_delete_wait_dialog_on_network_page(analysed):
    client, _ = analysed
    page = client.get("/network").text
    assert page.count('id="deleting-dialog"') == 1
    assert 'aria-labelledby="deleting-title"' in page
    dialog = page.split('id="deleting-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "<button" not in dialog
    assert 'class="js-delete" data-title="Deleting session"' in page


def test_upload_form_accepts_a_dropped_file(analysed):
    client, _ = analysed
    page = client.get("/network").text
    form = page.split('id="upload-form"', 1)[1].split("</form>", 1)[0]
    assert 'id="upload-drop-error" role="alert" hidden' in form
    assert 'form.addEventListener("drop"' in page


def test_oversized_upload_popup(analysed):
    client, _ = analysed
    page = client.get("/network").text
    dialog = re.search(r'<dialog id="too-big-dialog".*?</dialog>', page, re.S).group()
    assert 'aria-labelledby="too-big-title"' in dialog and 'method="dialog"' in dialog
    assert "PCAP file exceeds the max allowed size (" in page
    assert '$("too-big-dialog").showModal()' in page
    assert "alert(`${f.name}" not in page
