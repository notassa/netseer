// NetSeer shared helpers (vanilla JS, no build step).
"use strict";

/** CSRF token of the current page (from the logout form, present on every signed-in page). */
function csrfToken() {
  const el = document.querySelector('input[name="csrf_token"]');
  return el ? el.value : "";
}

/** Escape text for safe insertion into HTML. */
function esc(value) {
  const d = document.createElement("div");
  d.textContent = value == null ? "" : String(value);
  return d.innerHTML;
}

/** Fetch JSON or throw with the server's message. */
async function getJSON(url) {
  const r = await fetch(url, { headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  return r.json();
}

// Pending page navigation: after 400 ms show a "Loading page" dialog so a slow same-origin
// GET can be cancelled with window.stop(). Native navigation is never prevented.
const PAGE_NAV_DELAY = 400;
let pageNavTimer = 0;
let pageNavPending = false;
let pageNavVersion = 0;
let pageNavRestore = null;

function armPendingPage(initiator) {
  const dialog = document.getElementById("loading-page-dialog");
  if (!dialog) return;
  // Upload running (network.html): the user may choose to stay, and Cancel's window.stop() would abort it.
  if (window.onbeforeunload) return;
  pageNavRestore = initiator || document.activeElement;
  pageNavPending = true;
  pageNavVersion++;
  clearTimeout(pageNavTimer);
  pageNavTimer = setTimeout(() => {
    if (pageNavPending && !dialog.open) dialog.showModal();
  }, PAGE_NAV_DELAY);
}

function cancelPendingPage() {
  if (!pageNavPending) return;
  pageNavPending = false;
  window.stop();
  const restore = pageNavRestore;
  pageNavRestore = null;
  clearTimeout(pageNavTimer);
  const dialog = document.getElementById("loading-page-dialog");
  if (dialog && dialog.open) dialog.close();
  if (restore && restore.isConnected) restore.focus({ preventScroll: true });
}

(function () {
  const dialog = document.getElementById("loading-page-dialog");
  if (!dialog) return;
  // Escape and the Cancel button both close the dialog; the close event aborts the navigation.
  dialog.addEventListener("close", cancelPendingPage);
  // Back/Forward cache: never restore a stale open dialog or a live timer.
  window.addEventListener("pagehide", () => {
    pageNavPending = false;
    pageNavRestore = null;
    clearTimeout(pageNavTimer);
    if (dialog.open) dialog.close();
  });

  const isPage = href => {
    try {
      const u = new URL(href, location.href);
      if (u.origin !== location.origin) return false;
      if (/\.(json|pdf)$/.test(u.pathname)) return false; // download ("Export eve.json", PDF report): page never unloads
      if (u.hash && u.pathname === location.pathname && u.search === location.search) return false; // same-page jump
      return true;
    } catch (e) { return false; }
  };

  // Normal left-clicks on same-origin page links (not fragment jumps, new-tab, downloads).
  document.addEventListener("click", e => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target.closest("a[href]");
    if (!a) return;
    const raw = a.getAttribute("href") || "";
    if (raw.startsWith("#")) return;              // same-page fragment jump
    if (a.target && a.target !== "_self") return; // targeted link (new tab/window)
    if (a.hasAttribute("download")) return;       // download
    if (isPage(a.href)) armPendingPage(a);
  });

  // GET form submissions (the filter forms); POSTs such as analysis select are untouched.
  document.addEventListener("submit", e => {
    const form = e.target.closest("form");
    if (!form || e.defaultPrevented) return;
    if ((form.method || "get").toLowerCase() !== "get") return;
    if (form.target && form.target !== "_self") return;
    const u = new URL(form.action || location.href, location.href);
    if (isPage(u.href)) armPendingPage(document.activeElement);
  });
})();

// Sidebar: the icon rail opens over the page; the button pins it open (html.menu-open). Nothing is stored.
(function () {
  const btn = document.getElementById("sidebar-toggle");
  if (!btn) return;
  const root = document.documentElement, side = btn.closest(".sidebar");
  const close = () => { root.classList.remove("menu-open"); btn.setAttribute("aria-expanded", "false"); };
  btn.addEventListener("click", () => btn.setAttribute("aria-expanded", String(root.classList.toggle("menu-open"))));
  document.addEventListener("click", e => { if (!side.contains(e.target)) close(); });
  document.addEventListener("keydown", e => {
    if (e.key !== "Escape") return;
    if (side.contains(document.activeElement)) document.activeElement.blur();
    close();
  });
})();

// Session countdown (10 minutes from sign-in); only the Extend button adds time.
(function () {
  const timer = document.getElementById("session-timer");
  if (!timer) return;
  const left = document.getElementById("session-left");
  // Count from the server's remaining seconds, so a wrong browser clock cannot cause early sign-outs.
  let expires = Date.now() + Number(timer.dataset.remaining) * 1000;
  const tick = () => {
    const secs = Math.max(0, Math.round((expires - Date.now()) / 1000));
    left.textContent = `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
    timer.classList.toggle("low", secs < 60);
    if (Date.now() > expires + 1500) { window.sessionExpired = true; location.href = "/login"; }
  };
  const set = data => { expires = Date.now() + data.remaining_s * 1000; tick(); };
  document.getElementById("session-extend").addEventListener("click", async () => {
    const r = await fetch("/api/session/extend", { method: "POST", headers: { "X-CSRF-Token": csrfToken() } });
    if (r.ok) set(await r.json()); else { window.sessionExpired = true; location.href = "/login"; }
  });
  // Another tab may have extended the session: re-read it when this tab comes back into view.
  document.addEventListener("visibilitychange", async () => {
    if (document.visibilityState !== "visible") return;
    const r = await fetch("/api/session", { headers: { Accept: "application/json" } });
    if (r.ok) set(await r.json()); else { window.sessionExpired = true; location.href = "/login"; }
  });
  tick();
  setInterval(tick, 1000);
})();

// Live refresh: update in place each interval while a live analysis runs; pause while the user is typing or a request is in flight.
(function () {
  const el = document.getElementById("live-refresh");
  if (!el) return;
  const interval = Number(el.dataset.interval) * 1000;
  const template = el.innerHTML;
  let deadline = Date.now() + interval;
  let paused = false;
  let running = false;
  const busy = () => document.querySelector(".modal-backdrop.open")
    || document.querySelector(".drawer.open, dialog[open], details[data-pause-live][open]")
    || document.activeElement && document.activeElement.matches("input, select, textarea")
    || window.getSelection().toString() !== ""
    || document.querySelector("#ai-progress:not([hidden])")
    || document.visibilityState === "hidden"
    || pageNavPending;
  const update = async () => {
    const navVersion = pageNavVersion;
    // A page navigation supersedes this refresh even when the user cancels it.
    const superseded = () => navVersion !== pageNavVersion;
    const reload = () => { if (!superseded() && !busy()) location.reload(); };
    running = true;
    let doc;
    try {
      const r = await fetch(location.href, { headers: { Accept: "text/html" } });
      if (r.status >= 500) return;             // one failed fetch must not reload: retry next interval
      if (!r.ok || r.redirected) return reload();
      doc = new DOMParser().parseFromString(await r.text(), "text/html");
    } catch (e) {
      return;                                  // fetch or text read failed: retry next interval
    } finally {
      running = false;
      deadline = Date.now() + interval;
    }
    if (superseded() || busy()) return;
    if (!doc.getElementById("live-refresh")) return reload();
    if (!document.querySelector("[data-live]:not(#live-flash)")) return reload();
    // A keyed row keeps a stable identity across live swaps (aria-label or a data-* id).
    const rowKey = tr => tr.getAttribute("aria-label") || tr.getAttribute("data-id")
      || tr.getAttribute("data-alert") || tr.getAttribute("data-network")
      || tr.getAttribute("data-device") || tr.getAttribute("data-external");
    document.querySelectorAll("[data-live][id]").forEach(el => {
      const fresh = doc.getElementById(el.id);
      if (!fresh || fresh.innerHTML === el.innerHTML) return;
      const focused = document.activeElement;
      const focusRow = focused && el.contains(focused) ? focused.closest("tr") : null;
      const key = focusRow ? rowKey(focusRow) : null;
      el.innerHTML = fresh.innerHTML;
      const table = el.closest("table");
      if (table) table.dispatchEvent(new Event("rows-swapped"));
      if (key) {
        const next = [...el.querySelectorAll("tr")].find(tr => rowKey(tr) === key);
        if (next) next.focus({ preventScroll: true });
      }
    });
    document.dispatchEvent(new CustomEvent("live:updated", { detail: { doc } }));
  };
  const tick = () => {
    if (busy()) {
      // Pause so the update never interrupts the user mid-typing or mid-request.
      if (!paused) { paused = true; el.textContent = "Update paused"; }
      return;
    }
    if (paused) { paused = false; el.innerHTML = template; deadline = Date.now() + interval; }
    const left = document.getElementById("live-refresh-left");
    const secs = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    left.textContent = secs;
    if (secs === 0 && !running) update();
  };
  tick();
  setInterval(tick, 1000);
})();

// Sortable tables: click a column head (th[data-key]) to sort, again to reverse; "Reset order" restores.
// Client mode sorts the rows in place (cell data-sort value, else text; digit runs compare as numbers, so IPs
// sort naturally). Server mode (data-server-sort, paginated tables) reloads with ?sort=&dir=.
(function () {
  const natural = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
  document.querySelectorAll("table.sortable").forEach(table => {
    const server = table.hasAttribute("data-server-sort");
    const tbody = table.tBodies[0], heads = [...table.tHead.rows[0].cells];
    let original = [...tbody.rows];
    // A tr.child-row (e.g. an analysis's Info) belongs to the row above it and moves with it.
    const children = row => { const out = []; let n = row.nextElementSibling;
                              while (n && n.classList.contains("child-row")) { out.push(n); n = n.nextElementSibling; }
                              return out; };
    const url = new URL(location.href);
    let key = server ? url.searchParams.get("sort") : null;
    let dir = server && url.searchParams.get("dir") === "desc" ? "desc" : "asc";
    const mark = () => heads.forEach(th => { th.dataset.dir = th.dataset.key && th.dataset.key === key ? dir : ""; });
    const value = (row, i) => { const c = row.cells[i]; return c ? (c.dataset.sort ?? c.textContent.trim()) : ""; };
    const order = () => {
      const i = heads.findIndex(th => th.dataset.key === key);
      if (i < 0) return;
      const rows = [...tbody.rows].filter(r => r.cells.length === heads.length);
      rows.sort((a, b) => (dir === "asc" ? 1 : -1) * natural(value(a, i), value(b, i)));
      tbody.append(...rows.flatMap(r => [r, ...children(r)]));
      mark();
      table.dispatchEvent(new Event("rows-changed"));
    };
    heads.forEach((th, i) => {
      if (!th.dataset.key) return;
      th.classList.add("sort-head");
      th.tabIndex = 0;
      th.title = "Sort by this column";
      const sort = () => {
        const nextDir = key === th.dataset.key && dir === "asc" ? "desc" : "asc";
        const nextKey = th.dataset.key;
        if (server) {
          // Build from the live URL each click so a cancelled sort leaves the key, direction and URL
          // untouched (the page reloads on success and re-reads them from the URL).
          const u = new URL(location.href);
          u.searchParams.set("sort", nextKey);
          u.searchParams.set("dir", nextDir);
          u.searchParams.delete("page");
          armPendingPage(th);
          location.href = u.href;
          return;
        }
        dir = nextDir;
        key = nextKey;
        order();
      };
      th.addEventListener("click", sort);
      th.addEventListener("keydown", e => { if (e.key === "Enter") sort(); });
    });
    table.addEventListener("rows-swapped", () => {
      if (server) { table.dispatchEvent(new Event("rows-changed")); return; }
      original = [...tbody.rows];
      if (key) order(); else { mark(); table.dispatchEvent(new Event("rows-changed")); }
    });
    document.querySelectorAll(`[data-reset-sort="${table.id}"]`).forEach(btn => btn.addEventListener("click", () => {
      if (server) {
        const u = new URL(location.href);
        u.searchParams.delete("sort");
        u.searchParams.delete("dir");
        if (u.href !== location.href) armPendingPage(btn);
        location.href = u.href;
        return;
      }
      key = null;
      tbody.append(...original);
      mark();
      table.dispatchEvent(new Event("rows-changed"));
    }));
    mark();
  });
})();

// Table rows that open a page (tr[data-href]); links inside the row keep working on their own.
// Delegated on document so rows replaced by a live update keep working.
document.addEventListener("click", e => {
  const row = e.target.closest("tr[data-href]");
  if (row && !e.target.closest("a, button, input, select")) { armPendingPage(row); location.href = row.dataset.href; }
});

// Long tables show their first 20 rows with "Show all" / "Hide". Server-paged tables (data-server-sort)
// page on the server instead (20 per page, ?all=1 for everything).
(function () {
  const LIMIT = 20;
  document.querySelectorAll("table.data").forEach(table => {
    const tbody = table.tBodies[0];
    if (!tbody || table.hasAttribute("data-server-sort")) return;
    let open = false;
    const bar = document.createElement("div");
    bar.className = "table-more";
    const info = document.createElement("span");
    info.className = "muted";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn small";
    bar.append(info, btn);
    (table.closest(".table-wrap") || table).after(bar);
    const apply = () => {
      const rows = [...tbody.rows].filter(r => !r.classList.contains("child-row"));
      bar.hidden = rows.length <= LIMIT;
      rows.forEach((r, i) => {
        r.hidden = !open && i >= LIMIT;
        for (let n = r.nextElementSibling; n && n.classList.contains("child-row"); n = n.nextElementSibling) n.hidden = r.hidden;
      });
      info.textContent = open ? `Showing all ${rows.length} rows` : `Showing ${LIMIT} of ${rows.length} rows`;
      btn.textContent = open ? "Hide" : "Show all";
    };
    btn.addEventListener("click", () => { open = !open; apply(); });
    table.addEventListener("rows-changed", apply);
    apply();
  });
})();

