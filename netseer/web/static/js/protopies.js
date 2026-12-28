// Protocol / App protocol / Destination port charts, one shared implementation:
// pies for one device (Devices pop-up), horizontal bars for the whole network (Network "Protocols" card).
"use strict";

/**
 * Render charts (transport protocol, app protocol, and destination port when the server
 * returns port rows) into `container`: pies when `ip` is a device, bars when `ip` is ''.
 * `analysisId` scopes the query; `ip` is '' for the whole network; `dataUnit` is "packet", "bit" or "byte".
 * Returns { destroy() } to tear the charts down.
 */
window.protoPies = function (container, analysisId, ip, dataUnit) {
  const css = getComputedStyle(document.documentElement);
  const COLOURS = [1, 7, 4, 6, 5, 2, 3, 8].map(n => css.getPropertyValue("--chart-" + n).trim());
  const charts = [];
  let destroyed = false;

  function fmt(v) {
    const a = Math.abs(v);
    if (dataUnit === "packet") return a.toLocaleString() + " pkt";
    const units = dataUnit === "bit" ? ["b", "kb", "Mb", "Gb"] : ["B", "KB", "MB", "GB"];
    if (a === 0) return "0 " + units[0];
    let x = a, i = 0;
    while (x >= 1000 && i < units.length - 1) { x /= 1000; i += 1; }
    const digits = x >= 100 ? 0 : (x >= 10 ? 1 : 2);
    return x.toFixed(digits) + " " + units[i];
  }

  const value = row => dataUnit === "packet" ? row.packets : row.bytes * (dataUnit === "bit" ? 8 : 1);

  // Keep the 7 largest slices; merge the rest into "Other" (the 8th colour).
  function slices(list) {
    const sorted = [...list].sort((a, b) => value(b) - value(a));
    if (sorted.length <= 7) {
      return sorted.map((r, i) => ({ name: r.name, value: value(r), flows: r.flows, color: COLOURS[i] }));
    }
    const top = sorted.slice(0, 7), rest = sorted.slice(7);
    const other = rest.reduce((acc, r) => ({ flows: acc.flows + r.flows, value: acc.value + value(r) }),
                              { flows: 0, value: 0 });
    return top.map((r, i) => ({ name: r.name, value: value(r), flows: r.flows, color: COLOURS[i] }))
      .concat({ name: "Other", value: other.value, flows: other.flows, color: COLOURS[7] });
  }

  // The server already ranks and folds the port rows (top 7 then "Other (N ports)"); keep that order.
  function portSlices(list) {
    return list.map((r, i) => ({ name: r.name, value: value(r), flows: r.flows, color: COLOURS[i] }));
  }

  function makeChart(canvas, data) {
    const total = data.reduce((s, r) => s + r.value, 0);
    return new Chart(canvas, {
      type: "pie",
      data: { labels: data.map(r => r.name),
              datasets: [{ data: data.map(r => r.value), backgroundColor: data.map(r => r.color) }] },
      options: { maintainAspectRatio: false,
                 plugins: { legend: { position: "right", labels: { generateLabels: chart =>
                              Chart.overrides.pie.plugins.legend.labels.generateLabels(chart).map(item => {
                                const v = data[item.index].value;
                                item.text += ` (${total ? (v / total * 100).toFixed(1) : "0.0"}%)`;
                                return item;
                              }) } },
                            tooltip: { callbacks: { label: ctx => {
                              const pct = total ? (ctx.parsed / total * 100).toFixed(1) : "0.0";
                              return ` ${ctx.label}: ${fmt(ctx.parsed)} (${pct}%) · ${data[ctx.dataIndex].flows} flows`;
                            } } } } },
    });
  }

  // Whole network: one horizontal bar per slice, labelled "name share%", in the theme accent colour.
  function makeBars(canvas, data) {
    const total = data.reduce((s, r) => s + r.value, 0);
    const pct = v => total ? (v / total * 100).toFixed(1) : "0.0";
    const short = (s, n) => s.length > n ? s.slice(0, n - 1) + "…" : s;
    const accent = getComputedStyle(document.documentElement).getPropertyValue("--accent").trim();
    return new Chart(canvas, {
      type: "bar",
      data: { labels: data.map(r => `${r.name} ${pct(r.value)}%`),
              datasets: [{ data: data.map(r => r.value), backgroundColor: accent }] },
      options: { indexAxis: "y", maintainAspectRatio: false,
                 plugins: { legend: { display: false },
                            tooltip: { callbacks: {
                              title: items => items.length ? items[0].label : "",
                              label: ctx => ` ${fmt(ctx.parsed.x)} (${pct(ctx.parsed.x)}%) · ${data[ctx.dataIndex].flows} flows`,
                            } } },
                 scales: { x: { beginAtZero: true, ticks: { maxTicksLimit: 4, callback: v => fmt(v) } },
                           y: { ticks: { autoSkip: false, callback: function (v) {
                             const i = Number(v);
                             return `${short(data[i].name, 20)} ${pct(data[i].value)}%`;
                           } } } } },
    });
  }

  function render(proto, app, port) {
    const grid = document.createElement("div");
    grid.className = "grid";
    container.replaceChildren(grid);   // attach first so Chart.js can size the canvases
    const pies = [["Protocol", proto, slices], ["App protocol", app, slices]];
    if (port && port.length) pies.push(["Destination port", port, portSlices]);
    const draw = ip === "" ? makeBars : makeChart;
    for (const [title, list, toSlices] of pies) {
      const part = document.createElement("div");
      const h = document.createElement("h3");
      h.textContent = title;
      const box = document.createElement("div");
      box.className = "chart-box";
      const canvas = document.createElement("canvas");
      box.appendChild(canvas);
      part.append(h, box);
      grid.appendChild(part);
      charts.push(draw(canvas, toSlices(list)));
    }
  }

  getJSON(`/api/analyses/${analysisId}/protocols?ip=${encodeURIComponent(ip)}`).then(res => {
    if (destroyed) return;
    if (!res.proto.length && !res.app.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No protocol data. Re-analyse this analysis to see it.";
      container.replaceChildren(p);
      return;
    }
    render(res.proto, res.app, res.port);
    if (ip === "" && !res.port.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Re-analyse this session to see the destination port chart.";
      container.appendChild(p);
    }
  }).catch(e => {
    if (destroyed) return;
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Could not load protocols: ${e.message}`;
    container.replaceChildren(p);
  });

  return { destroy() { destroyed = true; charts.forEach(c => c.destroy()); } };
};
