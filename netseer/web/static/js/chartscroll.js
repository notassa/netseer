// Time charts: keep the y-axis visible while scrolling sideways. The canvas stays
// at card width; the scrollbar moves the visible x window over a wide inner spacer.
"use strict";

/**
 * Turn `chart` into a horizontally scrollable time chart. The scrollbar moves the
 * visible x window (a sticky .chart-view) over a wide .chart-inner spacer, and only
 * the visible bins are shown on the x scale. Returns `{ refresh(reopen) }`.
 */
window.chartScroll = function (chart) {
  const view = chart.canvas.parentElement, inner = view.parentElement, scroller = inner.parentElement;
  const PX_PER_BIN = 8;
  const live = document.getElementById("live-refresh") !== null;
  let follow = live;

  const show = () => {
    const n = chart.data.labels.length;
    const visible = Math.max(1, Math.floor(scroller.clientWidth / PX_PER_BIN));
    const x = chart.options.scales.x;
    if (n <= visible) {
      delete x.min;
      delete x.max;
    } else {
      const first = Math.min(n - visible, Math.round(scroller.scrollLeft / PX_PER_BIN));
      x.min = first;
      x.max = first + visible - 1;
    }
    chart.update("none");
  };

  const refresh = reopen => {
    if (scroller.clientWidth === 0) return;
    if (reopen) follow = live;
    const n = chart.data.labels.length;
    inner.style.width = n * PX_PER_BIN > scroller.clientWidth ? n * PX_PER_BIN + "px" : "";
    view.style.width = scroller.clientWidth + "px";
    if (follow) scroller.scrollLeft = scroller.scrollWidth;
    else if (reopen) scroller.scrollLeft = 0;
    show();
  };

  scroller.addEventListener("scroll", () => {
    follow = live && scroller.scrollLeft + scroller.clientWidth >= scroller.scrollWidth - PX_PER_BIN;
    show();
  });

  new ResizeObserver(() => refresh(false)).observe(scroller);
  refresh(true);

  return { refresh };
};
