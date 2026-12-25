# NetSeer pre-expert readiness

The browser rehearsal ran against a cleaned database copy on the mini PC. The uploaded capture followed the normal browser upload path and ran through Suricata and ACP. This rehearsal used the working tree, including the owner’s existing AI template edit.

| Check | Result |
|---|---|
| Offline upload and processing | Reached Awaiting attribution in 26.12 seconds. NetSeer recorded 5,153 events and 349 alerts for this capture. |
| Evidence drill-down | Opened the SSDP case from the new import. The Medium band, observation title and raw sensor signature were visible. |
| Fresh local explanation | `llama3.2:3b` returned a result in 95.69 seconds. The verifier reported zero flags. This is one run. |
| Historical verifier example | The saved explanation displayed flags for the unsupported overload claim and blocking advice. |
| AI Stop | The browser accepted Stop. The job saved no explanation and recorded one stop audit event. |
| PDF export | Downloaded a one-page report with the selected analysis name. |
| Browser errors | Zero in the upload, case, AI and export flow. |
| AIT evidence | Opened the RUSSEL case and the four original sensor records for the worksheet flow on the browser copy. |
| Final test suite | 369 passed after the Stop audit-ordering fix. |

The fresh explanation described discovery and suggested checking the destination’s UPnP support. It also framed monitoring around whether an attempt succeeded and gave a vague security recommendation despite the verifier’s zero flags. Ask the expert to assess these lines against the evidence. Treat the badge as the result of automated checks. Keep the raw case evidence available when interpreting any AI output.

The test suite exposed a race in cancellation. A stopped AI job could report completion before its audit event was written. The Stop handler now keeps the job visible until the audit write finishes. A separate check delayed the write and confirmed the corrected ordering.

## What the AIT sample supports

Six HTTP transactions matched uniquely to Apache logs at UTC-second precision and to the original and pinned replay EVE records. The join used the virtual host, client, HTTP method, request target and response status, then checked the original and replay EVE timestamps and endpoint ports. All six recorded `GET /` with HTTP 302 and had checksum alerts associated with their replay flow in the stored analysis. All six led to the same broad NetSeer case. The worksheet uses one transaction as a scoped prompt for expert review. It gives the expert evidence about that flow and alerts. Cross-host clock bounds, independently reviewed episode memberships and a frozen holdout are still open.

The private checks and source locators are in `~/netseer-data/evidence/expert-demo.vyzs3K/`. The pinned replay is in `~/netseer-data/evidence/report-first/b0/eve.json`. Keep captures, raw logs and the local model output on the authorised machine.

## Before presenting on the serving instance

- The serving instance returned HTTP 200 for the sign-in page. Load the updated Python code at the next approved restart, then repeat the signed-in case, AI Stop and PDF checks. The rehearsal used an isolated server and a database copy.
- Pre-generate the current example with the local model and inspect the content. Leave enough time for generation during the walkthrough or show a reviewed saved example.
- Keep the live capture demonstration optional until the mirror connection and live session have been checked on approved hardware.
- Use **Awaiting attribution** to explain device uncertainty. Tell the supervisor that the six HTTP associations are a case-review sample. Report any held-out accuracy, live timing or administrator comprehension only after its own test.
