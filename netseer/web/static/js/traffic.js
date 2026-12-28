// Traffic Volume chart (Home + Network), one shared implementation.
"use strict";

/**
 * Render the Traffic Volume chart into #traffic-chart. No-op when the canvas is absent.
 * `traffic` is the /api/analyses/<id>/traffic series; `dataUnit` is "packet", "bit" or "byte".
 */
window.trafficChart = function (traffic, dataUnit, analysisId) {
  const canvas = document.getElementById("traffic-chart");
  if (!canvas) return;
  const unitWord = dataUnit === "packet" ? "packets" : (dataUnit === "bit" ? "bits" : "bytes");
  let seconds = traffic.seconds;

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

  const value = p => {
    const key = dataUnit === "packet" ? "packets" : "bytes";
    const mult = dataUnit === "bit" ? 8 : 1;
    return { ii: p["ii_" + key] * mult, ie: p["ie_" + key] * mult, ei: p["ei_" + key] * mult };
  };

  const binLabel = s => s < 60 ? s + " s" : (Math.round(s / 60 * 100) / 100) + " min";

  const css = getComputedStyle(document.documentElement);
  const [INGRESS, EGRESS, INTERNAL] = [7, 1, 4].map(n => css.getPropertyValue("--chart-" + n).trim());
  const datasets = () => [
    { label: "INT>INT", data: traffic.points.map(p => value(p).ii), borderColor: INTERNAL,
      backgroundColor: INTERNAL, fill: false, tension: 0.2, pointRadius: traffic.points.length <= 60 ? 3 : 0 },
    { label: "INT>EXT", data: traffic.points.map(p => value(p).ie), borderColor: EGRESS,
      backgroundColor: EGRESS, fill: false, tension: 0.2, pointRadius: traffic.points.length <= 60 ? 3 : 0 },
    { label: "EXT>INT", data: traffic.points.map(p => value(p).ei), borderColor: INGRESS,
      backgroundColor: INGRESS, fill: false, tension: 0.2, pointRadius: traffic.points.length <= 60 ? 3 : 0 },
  ];

  // Home only: alerts per bin on the same time axis, from the same payload (`alerts=1`).
  const alertsCanvas = document.getElementById("alerts-time-chart");
  // Same y-axis width and x padding on both charts, so equal times sit directly above each other.
  const alignY = alertsCanvas ? { afterFit: s => { s.width = 90; } } : {};

  const xScale = () => ({ offset: !!alertsCanvas, title: { display: true, align: "start", text: `Time (UTC), ${binLabel(seconds)} bins` },
                          ticks: { maxRotation: 0, autoSkipPadding: 24, callback(v) {   // full date stays in the tooltip
                            const t = this.getLabelForValue(v), all = this.chart.data.labels;
                            const time = seconds % 60 === 0 ? t.slice(11, 16) : t.slice(11);
                            return all[this.min].slice(0, 10) === all[this.max].slice(0, 10)
                              ? time : `${t.slice(5, 10)} ${time}`;
                          } } });

  const chart = new Chart(canvas, {
    type: "line",
    data: { labels: traffic.points.map(p => p.t), datasets: datasets() },
    options: { maintainAspectRatio: false,
               layout: { padding: { bottom: 20 } },
               interaction: { mode: "index", intersect: false },
               plugins: { legend: { display: true, align: "start" },
                          tooltip: { callbacks: { label: c => ` ${c.dataset.label}: ${fmt(c.parsed.y)}` } } },
               scales: { x: xScale(),
                          y: { ...alignY, stacked: true, beginAtZero: true, title: { display: true, text: `${unitWord} per ${binLabel(seconds)}` },
                              ticks: { precision: 0, callback: fmt } } } },
  });
  const view = chartScroll(chart);

  const alertsQuery = alertsCanvas ? "alerts=1" : "";
  const alertData = () => [{ label: "Alerts", data: traffic.points.map(p => p.alerts || 0),
                             backgroundColor: css.getPropertyValue("--band-high").trim() }];
  let alertChart = null, alertView = null;
  if (alertsCanvas) {
    alertChart = new Chart(alertsCanvas, {
      type: "bar",
      data: { labels: traffic.points.map(p => p.t), datasets: alertData() },
      options: { maintainAspectRatio: false,
                 layout: { padding: { bottom: 20 } },
                 interaction: { mode: "index", intersect: false },
                 plugins: { legend: { display: false } },
                 scales: { x: xScale(),
                           y: { ...alignY, beginAtZero: true, title: { display: true, text: `alerts per ${binLabel(seconds)}` },
                                ticks: { precision: 0 } } } },
    });
    alertView = chartScroll(alertChart);
    // Keep the two scrollers in step; a set to an equal value fires no event, so there is no loop.
    const scrollers = [canvas, alertsCanvas].map(c => c.parentElement.parentElement.parentElement);
    scrollers.forEach((el, i) => el.addEventListener("scroll", () => {
      const other = scrollers[1 - i];
      if (other.scrollLeft !== el.scrollLeft) other.scrollLeft = el.scrollLeft;
    }));
  }

  const binNote = document.getElementById("traffic-bin-note");
  let requestId = 0;
  let settings;

  const applyFresh = fresh => {
    const reopened = fresh.seconds !== seconds;
    seconds = fresh.seconds;
    traffic.points = fresh.points;
    chart.data.labels = fresh.points.map(p => p.t);
    chart.data.datasets = datasets();
    chart.options.scales.x.title.text = `Time (UTC), ${binLabel(seconds)} bins`;
    chart.options.scales.y.title.text = `${unitWord} per ${binLabel(seconds)}`;
    binNote.textContent = fresh.raised ? `Raised to ${fresh.seconds} s to keep the chart readable.` : "";
    view.refresh(reopened);
    if (alertChart) {
      alertChart.data.labels = chart.data.labels;
      alertChart.data.datasets = alertData();
      alertChart.options.scales.x.title.text = chart.options.scales.x.title.text;
      alertChart.options.scales.y.title.text = `alerts per ${binLabel(seconds)}`;
      alertView.refresh(reopened);
    }
  };

  const fetchTraffic = url => {
    const id = ++requestId;
    getJSON(url).then(fresh => {
      if (id === requestId) { applyFresh(fresh); settings.setCurrent(fresh.seconds); }
    }).catch(() => { /* leave the chart unchanged on error */ });
  };

  document.addEventListener("live:updated", () => fetchTraffic(`/api/analyses/${analysisId}/traffic?seconds=${seconds}&${alertsQuery}`));

  settings = binSettings(canvas.closest(".chart-box"), {
    current: traffic.seconds,
    unit: "s",
    unitMin: 5,
    onApply: s => fetchTraffic(`/api/analyses/${analysisId}/traffic?seconds=${s}&${alertsQuery}`),
    onReset: () => fetchTraffic(`/api/analyses/${analysisId}/traffic?${alertsQuery}`),
  });
};
