"""UI layout changes: log out in the topbar, severity chips, and the alert-class bar chart markup."""

import re
from pathlib import Path

from netseer.tests.test_devices import analysed  # noqa: F401


def test_logout_form_in_topbar_not_sidebar(analysed):
    client, _ = analysed
    page = client.get("/alerts?tab=alerts").text
    assert "sidebar-foot" not in page
    topbar = page.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
    assert 'action="/logout"' in topbar
    assert "Log out" in topbar


def test_sidebar_rail_markup_and_no_stored_state(analysed):
    client, _ = analysed
    page = client.get("/alerts?tab=alerts").text
    assert 'class="rail"' in page
    assert page.count('aria-current="page"') == 2        # sidebar link + the open page tab
    assert 'id="sidebar-toggle" type="button" aria-expanded="false"' in page
    js = client.get("/static/js/app.js").text
    for text in (page, js):
        assert "netseer.sidebar" not in text and "sidebar-collapsed" not in text
    assert client.get("/static/vendor/fonts/ibm-plex-sans-latin-400.woff2").status_code == 200


def test_severity_chips_in_alert_table(analysed):
    client, _ = analysed
    page = client.get("/alerts?tab=alerts").text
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
    page = client.get("/alerts?tab=alerts").text
    assert 'id="live-refresh"' not in page
    assert all(m in page for m in ('id="alerts-count" data-live', 'id="alerts-rows" data-live', 'id="page-tabs" data-live'))
    ov = client.get("/alerts?tab=overview").text
    assert all(m in ov for m in ('id="alerts-top-devices" data-live', 'id="alerts-mix-data"'))

    conn.execute("UPDATE analyses SET mode='live', status='running' WHERE id=1")
    topbar = client.get("/alerts?tab=alerts").text.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
    assert 'id="live-refresh"' in topbar
    assert 'data-interval="30"' in topbar

    conn.execute("UPDATE analyses SET status='waiting_interfaces', started_at='2026-01-01' WHERE id=1")
    assert 'id="live-refresh"' in client.get("/alerts?tab=alerts").text          # link dropped while capturing
    conn.execute("UPDATE analyses SET started_at=NULL WHERE id=1")
    assert 'id="live-refresh"' not in client.get("/alerts?tab=alerts").text      # not started yet

    conn.execute("UPDATE analyses SET status='stopped' WHERE id=1")
    page = client.get("/alerts?tab=alerts").text
    assert 'id="live-refresh"' not in page


def test_alerts_tabs_replace_overview_disclosure(analysed):
    client, _ = analysed
    page = client.get("/alerts?tab=alerts").text
    assert 'id="alerts-overview"' not in page and "Jump to alert table" not in page
    assert '<nav class="tabs" id="page-tabs"' in page and 'href="/alerts?tab=alerts"' in page
    assert '<details class="filter-frame" open>' in page
    assert 'id="alerts-overview"' not in client.get("/alerts?tab=overview").text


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


def test_loading_page_dialog_on_every_page(analysed):
    client, _ = analysed
    for path in ("/", "/devices", "/cases", "/settings"):
        dialog = client.get(path).text.split('id="loading-page-dialog"', 1)[1]
        assert 'aria-labelledby="loading-page-title"' in dialog
        assert 'id="loading-page-title">Loading page' in dialog
        assert 'id="loading-page-status"' in dialog
        assert 'method="dialog"' in dialog
        assert 'autofocus>Cancel<' in dialog
    ai_html = Path(__file__).resolve().parents[2].joinpath("netseer/web/templates/ai.html").read_text()
    assert 'onchange="this.form.submit()"' not in ai_html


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


def test_analyses_table_id_size_and_process_time(analysed):
    client, conn = analysed
    add = ("INSERT INTO analyses (id, name, mode, status, created_at, started_at, stopped_at) "
           "VALUES (?, 'x', ?, ?, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?)")
    end = "2026-01-01T01:02:03+00:00"
    conn.execute(add, (901, "offline", "done", end))
    conn.execute(add, (902, "live", "stopped", end))
    conn.execute(add, (903, "offline", "running_suricata", None))
    conn.execute(add, (904, "offline", "failed", end))
    conn.execute("INSERT INTO analyses (id, name, mode, status, created_at, started_at, stopped_at) "
                 "VALUES (905, 'x', 'offline', 'queued', '2026-01-01T00:00:00+00:00', NULL, NULL)")
    conn.executemany("INSERT INTO analysis_files (analysis_id, filename, sha256, size) VALUES (901, ?, '', 1048576)",
                     [("a.pcap",), ("b.pcap",)])
    page = client.get("/network").text

    thead = re.search(r"<thead>.*?</thead>", page, re.S).group()
    assert re.findall(r"<th(?: [^>]*)?>(.*?)</th>", thead) == ["ID", "Name", "Mode", "Created (UTC)"]

    def cells(aid):
        row = re.search(rf'<tr class="clickable" data-id="{aid}".*?</tr>', page, re.S).group()
        return [" ".join(re.sub(r"<[^>]+>", " ", c).split()) for c in re.findall(r"<td.*?</td>", row, re.S)]

    assert len(cells(901)) == 4
    assert cells(901)[0] == "901"

    def modal(aid):
        start = page.index(f'id="analysis-modal-{aid}"')
        nxt = page.find('id="analysis-modal-', start + 1)
        if nxt == -1:
            nxt = page.find('id="deleting-dialog"', start)
        return page[start:nxt]

    def process_time(aid):
        m = re.search(r"<th>Process time</th><td(?:\s[^>]*)?>(.*?)</td>", modal(aid), re.S)
        return m.group(1)

    m901 = modal(901)
    assert "<td>901</td>" in m901
    assert "2 files" in m901
    assert "2.0 MB" in m901
    assert process_time(901) == "1:02:03"
    for aid in (902, 904, 905):
        assert process_time(aid) == "–"

    m903 = modal(903)
    assert re.match(r"^\d+:\d\d:\d\d$", process_time(903))
    assert re.search(r'<td class="js-process-time"[^>]*data-secs=', m903)
    assert "js-bar" in m903
    assert "js-stage" in m903
    td905 = re.search(r"<th>Process time</th>(<td(?:\s[^>]*)?>.*?</td>)", modal(905), re.S).group(1)
    assert "data-secs" not in td905

    assert client.get("/api/analyses/901/status").json()["process_secs"] == 3723
    assert client.get("/api/analyses/902/status").json()["process_secs"] is None
    s903 = client.get("/api/analyses/903/status").json()["process_secs"]
    assert isinstance(s903, int) and s903 > 0
    assert client.get("/api/analyses/905/status").json()["process_secs"] is None

    table = re.search(r'<table class="data sortable" id="analyses">.*?</table>', page, re.S).group()
    assert "js-bar" not in table
    assert "js-status" not in table
