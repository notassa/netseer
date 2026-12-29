# NetSeer card sizing and page layout standards

Put the main task within easy reach on each page. Let short cards fit their content. Limit the height of charts and preview tables where their size pushes useful controls down. Use the page as the primary vertical scroll surface.

## Card and table standards

| Component | Default |
| --- | --- |
| Card shell | Use 16 px padding and a 16 px gap between cards. Align adjacent cards at the top. Let summaries, empty states, forms, and prose size to their content. |
| Line charts and protocol charts | Use a chart area between 180 and 240 px using `clamp(180px, 30dvh, 240px)`. Give legends their own space and let controls wrap. Keep chart panning. Give long category labels enough width to read. |
| Preview tables | Allow a bounded scroll region when the table is secondary and users need to browse it in place. Set `max-height: clamp(200px, 38dvh, 320px)` for Network Analyses. Keep the card heading and actions outside the scroll region, and keep column headers visible during scrolling. Tables shorter than the cap fit their content. |
| Primary tables | Keep filters, result counts and paging controls next to the table. Use existing pagination where available. For any primary list that still expands with Show all, prefer paging in a separate change. Keep horizontal overflow inside the table frame. |
| Map | Start with a 320–440 px height at desktop widths and 240–320 px on narrow screens. Keep Fit and Reset visible. Provide an explicit expand control if the compact map makes labels or links hard to use. |
| Forms and long content | Leave inputs, errors, explanatory text and AI output in the page flow. Use collapsible secondary sections such as the existing Prompt and Evidence package. In dialogs, give long content one scrolling body and keep close and action controls reachable. |

At 140 px wide, even the four Analyses columns would require horizontal scrolling. A 140 px height leaves little space for rows with wrapped names. Keep the card width responsive and apply the preview height to the table frame.

## Shared style
- **Source:** the tokens at the top of `netseer/web/static/css/app.css`, one set per theme. Use tokens, not hex values, in templates.
- **Type:** IBM Plex Sans; IBM Plex Mono through `.mono`, `code` or `pre` for addresses and raw data. Both are served from `static/vendor/fonts/`.
- **Severity chips:** High and Critical are solid, Medium pale amber, Low an outline, Info grey. They differ in lightness as well as hue and always carry the word.
- **Tables:** sentence-case heads and one line between rows. **Buttons:** 36 px high, small 30 px, 44 px on touch screens. One primary button per task.
- **Sidebar:** 60 px column; the open menu (208 px) covers the page and never moves it.

## Page priorities

| Page | Layout and first action |
| --- | --- |
| Home | Counts as one row of five tiles, with PDF export in the title row. Then two columns: **Cases Need Review** and Alerts over time above Traffic Volume (times lined up) on the left; **Cases**, the highest-risk devices and What was found on the right. Each part links to the page with the detail. Colour never carries a value without its number or name. |
| Network | Keep Traffic Source and Analyses side by side when both are usable. Let the source form fit its content and bound only the Analyses table. Stack on narrow screens. Put Protocols (bars) and Traffic Volume below them. |
| Alerts | Two tabs. Overview opens first and holds the charts; Alerts has the filters open above the paginated table, and any link with a filter opens it. Every page shows a cancellable dialog for slow in-app navigation. |
| Cases and case detail | Keep case filters and results near the top, with a preview of the selected case beside the table on wide screens and Findings in its own tab. In a case, show the band and What was seen first, then First check and Timeline above the evidence tables, with the AI explanation, score and review status in a side column. Provide section links to Timeline, Why this score, Alert groups and Raw alerts. Keep detailed evidence available. |
| Devices | Four tabs: Map (opens first), Devices, Networks, External sources. Old section links open their tab. The attribution pop-up opens by itself only on the Devices tab; its button is on every tab. Keep services on one line and server-side paging for External sources. |
| AI | Keep the selected case and question tabs first, then the open explanation on the left with First check on the right. One primary button at a time. Let the result grow with its content. Put claims, evidence and prompt in one closed section below, with saved explanations easy to jump to. |
| Information | Keep the current tabs. Let System and Usage fit their content. Keep paging for activity and process logs. |
| Evaluation | Two tabs: Saved explanations first, then Controlled comparison (one-line result per model, then scores, band and case-by-case tables). How to read this stays collapsed below both. Keep the note visible that keyword completeness is an automatic text check, not factual accuracy. Let every table fit its content. |
| Settings | Four tabs: General, Accounts, AI & TI, Maintenance. Two columns on General and AI & TI, stacked on narrow screens. The configuration stays one form, with its save button at the end. Detonate is always the last card on Maintenance. Warn about unsaved changes only when a value really differs from the saved one. |
| Sign-in and setup | Let the form fit its content. Allow page scroll on short screens and keep the fields and submit action reachable with the keyboard open. |

## Narrow screens and acceptance

- Use one card per row when adjacent content cannot fit at its readable width. Compact the sidebar before it consumes table space, and keep the analysis selector visible. Let page controls wrap without global horizontal overflow.
- Use keyboard-focusable, named scroll regions where a table or chart scrolls independently. Keep focus visible, allow keyboard scrolling, and preserve row actions with Enter or Space where supported. Keep controls at least 44 px tall in touch layouts.
- Check desktop at 1366 × 768 and mobile at 390 × 844 in both themes. When an overview puts the primary table below the first viewport, keep a jump link near the overview or heading. On mobile, prioritize useful reading width and access to the primary action.
- Test empty, short, and long lists. Use long names and live progress messages. Verify sorting, paging, row pop-ups, chart controls, keyboard focus, and dark-theme header contrast. During live updates, preserve the current scroll position and focus wherever the updated row remains present.
