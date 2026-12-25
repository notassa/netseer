# NetSeer supervisor demo and expert session

## Before the session

1. Open the prepared NetSeer instance on the mini PC. Confirm the demo analysis, the local Ollama model and the login. Read a saved explanation in advance and have it available in case generation takes longer than the session allows.
2. Open [Expert worksheet.md](Expert%20worksheet.md) separately from this guide. Hand the worksheet to the expert first and keep NetSeer’s cases and conclusions out of view while they complete the evidence assessment.
3. Keep the local capture and EVE evidence available on the server. Use an administrator login you control during the demo. Record the software revision, reviewer role and any environment difference that affects the check.

## Show the product

| Step | Action | What to verify |
|---|---|---|
| 1 | In Network, open the previously imported session. To show ingestion, upload an approved small capture that has never been imported on this instance. | The session reaches a usable state. For `Awaiting attribution`, show Devices and explain that unconfirmed types remain unknown. |
| 2 | In Cases, open the SSDP discovery case. Open a raw alert from the case detail. | The title describes the observation. The details preserve the original sensor signature and show the source and destination. |
| 3 | In AI, choose **What should I do now?** and generate locally. Open the evidence package. | Ask the expert to trace one claim to its cited record and locate the suggested first check. Record flags, a failed run or any time spent waiting. |
| 4 | Open the saved historical SSDP explanation if you want to show a verifier flag. | The current verifier flags the example’s unsupported overload claim and blocking advice. Show this as a saved regression example. |
| 5 | Return to Home and select **Generate PDF Report**. | Confirm the report opens and identifies the selected analysis. |
| 6 | Open the AIT case and the scoped HTTP evidence for worksheet B. | Ask the expert whether the four related checksum alerts justify the full case relationship. Record a verdict of unknown if the rest of the case cannot be assessed from this sample. |

## Evidence locators for the facilitator

- **A. Local discovery.** In the stored analysis, open case `1908` and use the Raw alerts table. The original capture and the five EVE offsets are recorded in the private trace at `~/netseer-data/evidence/report-first/b0/disputed-case-trace.json`. The saved regression explanation is interpretation `4`. If you import the capture into a clean instance, select the matching title and time window because case IDs can differ.
- **B. AIT webserver.** Select `RUSSEL` and open case `2208`. The case detail shows the first 200 raw alerts. Open the four records directly at `/api/alerts/827077`, `/api/alerts/827083`, `/api/alerts/828491` and `/api/alerts/828499` while signed in. The Apache and original EVE files are under `~/netseer-data/ait-webserver/logs/`. The pinned replay and the association list are in the private run folders recorded in [Readiness and scope.md](Readiness%20and%20scope.md).

## Record the outcome

- Record what the expert saw and what they concluded. Keep their observation separate from the system’s badge.
- For each issue, capture the affected screen, evidence locator, expected behaviour and actual behaviour. Treat a broken core workflow or an unsafe recommendation presented as supported as a priority before the supervisor demo.
- Summarise expert feedback as a scoped review of these examples. Population accuracy, full-case membership accuracy and participant comprehension require their own evaluation.
