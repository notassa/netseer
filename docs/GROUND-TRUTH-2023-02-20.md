# Ground truth: CTU-SME-11, 2023-02-20 (held-out day)

Reference for the Zeek flow labels of the day replayed as session 24 (three devices, no Echo) and in the four-device held-out check. **Evaluation only:** never feed these labels to scoring, prompts or case pages, and do not tune rules on this day.

Source: Bendl et al. (2023), https://doi.org/10.5281/zenodo.7958259. Counts below were made from the files on 2026-12-28.

## Labels per device
| Device | IP | Flows | Malicious | Benign | Unknown |
|---|---|---:|---:|---:|---:|
| Raspberry Pi honeypot | 192.168.1.19 | 9,418 | 7,779 | 1,639 | 0 |
| Amazon Echo honeypot | 192.168.1.50 | 10,120 | 4,812 | 5,308 | 0 |
| Windows 7 AD | 192.168.1.108 | 13,899 | 0 | 13,899 | 0 |
| Windows 7 full | 192.168.1.105 | 4,554 | 0 | 4,432 | 122 |
| **Total** | | **37,991** | **12,591** | **25,278** | **122** |

Flow start times run from 2023-02-20 00:00:05 to 2023-02-21 00:00:02 UTC.

## What the labels mean
- **Malicious:** always `From_malicious-To_benign-Discovery` on this day, meaning scanning and probing of the two honeypots. No flow is labelled C2 or malware.
- **Labels are rule-based, with a default per device** (`labels.config`). A honeypot flow is Malicious unless a rule marks it benign. A Windows flow is Unknown unless a rule marks it benign. So "malicious" means "unexpected traffic at a honeypot", not a confirmed compromise.
- **Benign:** the detailed label names the service, such as DNS, Amazon or DHCP.
- **Unknown:** no rule matched. Do not count it as benign or malicious.

## Malicious flows
| Target | Sources | Most active sources (flows) | Most targeted ports (flows) |
|---|---:|---|---|
| Raspberry Pi | 1,973 | 61.177.173.18 (879), 104.156.155.10 (867), 218.92.0.207 (455), 64.227.168.116 (340) | tcp/22 (2,695), tcp/23 (544), tcp/445 (320) |
| Amazon Echo | 1,728 | 104.156.155.10 (837), 192.168.1.130 (113), 79.124.62.82 (89) | tcp/23 (435), tcp/445 (178), tcp/5060 (132) |

192.168.1.130 is a LAN address. Its label comes from the honeypot default, so it is not evidence that the host was hostile.

## Matching alerts to labels
```bash
.venv/bin/python -m netseer.eval.label_check <analysis_id> --db <db> --labels ~/netseer-data/ctu-sme-11-heldout-2023-02-20
```
- **Alert:** same protocol and the same two IP and port pairs in either direction, with the alert between 5 s before the flow starts and 65 s after it ends. No match is `none`; flows that disagree are `mixed`.
- **Case:** malicious or benign when more than half of its alerts carry that label, otherwise other.
- The time slack and the majority rule are project choices. A majority label does not show that the alerts were grouped correctly, and the labels do not say which band is right.

Results: `report/REVISION-NOTES.md`, "ACP sourced rules, held-out day".

## Files
`~/netseer-data/ctu-sme-11-heldout-2023-02-20/`, one folder per device: pcap, `conn.log.labeled`, `labels.config`; hashes in `SHA256SUMS`. The three logs in `docs/20feb_zeek_ground_truth/` are identical copies (same SHA-256), kept out of git. The source pcaps record almost every packet twice, so replay a merged, de-duplicated capture.
