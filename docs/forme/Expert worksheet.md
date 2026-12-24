# NetSeer expert worksheet

Use this worksheet on the day of testing. Allow about 20–30 minutes. Record your evidence assessment before the facilitator shows NetSeer’s case or AI explanation. An uncertain answer is valid. Leave the second half blank until you see the product.

**Reviewer code:** ____________________  **Date:** ____________________  **Role or relevant experience:** ____________________

## A. Local discovery capture

- Source is a laptop. Destination is a router. The recorded requests use UDP destination port 1900.
- The packet trace contains 16 unicast UPnP discovery requests. Five triggered the same sensor rule, SID 2019102 revision 1, between 09:14:37 and 09:19:57 UTC on 10 December 2026. No reverse SSDP packets were seen on the checked path.
- Evidence to request from the facilitator is the scoped packet trace and the five source EVE records. The capture does not identify the sending application.

## B. AIT webserver transaction

- On 21 January 2022 at 06:29:44 UTC, a client sent an HTTP `GET /` to the webserver’s cloud virtual host. Apache and original EVE both record HTTP 302. The replay records the same transaction at 06:29:44.990319 UTC.
- Four Suricata SID 2200074 checksum alerts share the replay flow ID. They occur from 06:29:44 to 06:29:50 UTC. The evidence for this exercise is limited to that transaction and those alerts.
- Source locators are `cloud.smith.russellmitchell.com-access.log.4` line 1, original EVE byte offset `52109169`, pinned replay EVE byte offset `126235538`, and replay alert IDs `827077`, `827083`, `828491` and `828499`. [AIT dataset](https://zenodo.org/records/19483937)

## Record before viewing NetSeer

| Question | A. Discovery | B. Webserver |
|---|---|---|
| What happened? Cite the record that supports it. |  |  |
| Which observations belong together? What evidence supports the link? |  |  |
| Does the evidence support scan behaviour? Mark yes, no or unknown and explain. |  |  |
| What remains unknown about intent, authorisation or impact? |  |  |
| What would you check first? What would make you escalate? |  |  |

## Record after viewing NetSeer

Ask the facilitator for the case and explanation. Review each against the observations above and its cited records. If an explanation is unavailable, record that outcome.

| Question | A. Discovery | B. Webserver |
|---|---|---|
| Did the title and grouping match the available evidence? Identify any disputed link. |  |  |
| Did the explanation overstate what happened? Quote the claim and record its citation. |  |  |
| Was the first action applicable, easy to locate, safe and reversible? |  |  |
| Was the escalation condition clear? |  |  |
| Did any issue prevent you from opening raw evidence, generating or reading the explanation, or exporting the report? |  |  |

**Most important improvement before broader use**

________________________________________________________________________________

**Overall expert judgment** ☐ Ready for supervised demonstration ☐ Ready with limitations ☐ Recheck after fixes

**Details**

________________________________________________________________________________
