# NetSeer card sizing and page layout proposal

Put the main task within easy reach on each page. Let short cards fit their content. Limit the height of charts and preview tables where their size pushes useful controls down. Use the page as the primary vertical scroll surface.

## Current layout measurements

Playwright measured the `unsw` analysis in Chromium on a cleaned database copy. Section positions are measured from the top of the page.

| Measurement | 1366 × 768 | 390 × 844 |
| --- | ---: | ---: |
| Network Analyses card height | 810 px | 894 px |
| Alert table heading position | 1,019 px | 1,907 px |
| Internal devices heading position | 1,421 px | 1,860 px |
| Raw alerts heading position on one case | 3,912 px | 6,741 px |

On desktop, Traffic Source also measures 810 px because the grid stretches it alongside Analyses. On Home, the summary and chart use 239 px and 320 px before the risk and case cards. At both widths the audited pages fit horizontally, but the primary tables on Alerts and Devices start below the initial viewport.

## Card and table standards

| Component | Proposed default |
| --- | --- |
| Card shell | Use 16 px padding and a 16 px gap between cards. Align adjacent cards at the top. Let summaries, empty states, forms, and prose size to their content. |
| Line charts and protocol charts | Start with a chart area between 180 and 240 px using `clamp(180px, 30dvh, 240px)`. Give legends their own space and let controls wrap. Keep existing chart panning. Give long category labels enough width to read. |
| Preview tables | Allow a bounded scroll region when the table is secondary and users need to browse it in place. Start with `max-height: clamp(200px, 38dvh, 320px)` for Network Analyses. Keep the card heading and actions outside the scroll region, and keep column headers visible during scrolling. Short tables fit their rows. |
| Primary tables | Keep filters, result counts and paging controls next to the table. Use existing pagination where available. For any primary list that still expands with Show all, prefer paging in a separate change. Keep horizontal overflow inside the table frame. |
| Map | Start with a 320–440 px height at desktop widths and 240–320 px on narrow screens. Keep Fit and Reset visible. Provide an explicit expand control if the compact map makes labels or links hard to use. |
| Forms and long content | Leave inputs, errors, explanatory text and AI output in the page flow. Use collapsible secondary sections such as the existing Prompt and Evidence package. In dialogs, give long content one scrolling body and keep close and action controls reachable. |

At 140 px wide, the five Analyses columns would require horizontal scrolling. A 140 px height leaves little space for rows with wrapped names and status messages. Keep the card width responsive and apply the preview height to the table frame.

## Page priorities

| Page | Layout and first action |
| --- | --- |
| Home | Keep analysis counts and PDF export first. Bring the first risk and case rows into the initial desktop view by tightening the summary or placing triage before Traffic Volume if the compact chart still displaces it. |
| Network | Keep Traffic Source and Analyses side by side when both are usable. Let the source form fit its content and bound only the Analyses table. Stack on narrow screens. Keep Protocols and Traffic Volume below. |
| Alerts | Place the alert table and filters ahead of the chart and ranking overview. Group the overview behind an accessible disclosure so chart-heavy sessions do not push the first alert offscreen. Keep the current server-side pagination. |
| Cases and case detail | Keep case filters and results near the top. In a case, surface the band and its explanation early. Provide section links to Timeline, Alert groups and Raw alerts. Keep detailed evidence available. |
| Devices | Give the internal inventory early access and make the map a compact, expandable view. Keep Networks and External sources available with nearby section links. Keep server-side paging for External sources. |
| AI | Keep the selected case, summary and generation actions first. Let the result grow with its content. Put prompt and evidence details behind their existing disclosures, with saved explanations easy to jump to. |
| Information | Keep the current tabs. Let System and Usage fit their content. Keep paging for activity and process logs. |
| Settings | Keep the existing closed-by-default sections and full-width forms. Break up long forms with headings where needed, and keep save controls close to the settings they affect. |
| Sign-in and setup | Let the form fit its content. Allow page scroll on short screens and keep the fields and submit action reachable with the keyboard open. |

## Narrow screens and acceptance

- Use one card per row when adjacent content cannot fit at its readable width. Compact the sidebar before it consumes table space, and keep the analysis selector visible. Let page controls wrap without global horizontal overflow.
- Use keyboard-focusable, named scroll regions where a table or chart scrolls independently. Keep focus visible, allow keyboard scrolling, and preserve row actions with Enter or Space where supported. Keep controls at least 44 px tall in touch layouts.
- Check desktop at 1366 × 768 and mobile at 390 × 844 in both themes. At desktop size, the page's main action and first relevant row should be reachable in the first viewport with a populated analysis. On mobile, prioritize useful reading width and access to the primary action.
- Test empty, short, and long lists. Use long names and live progress messages. Verify sorting, paging, row pop-ups, chart controls, keyboard focus, and dark-theme header contrast. During live updates, preserve the current scroll position and focus wherever the updated row remains present.

Start with the shared card and grid rules and the Network preview. Then prioritize the Alerts table and Devices inventory. Validate each page before extending the pattern. Adoption changes the dashboard rules in CONCEPTS A10 and the page details in Prototype Brief §9. Update the page tour, screenshots and RAD build record after verification.
