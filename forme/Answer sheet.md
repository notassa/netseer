# NetSeer answer sheet

For the lecturer. Fill this in before you get the rating form. Name: ____________________  Date: ____________

This sheet has 30 security cases. For each one, read the facts and write what a correct explanation should say. One short sentence per line is enough. Use only the facts and your own knowledge. The risk band in the facts is NetSeer's own result, so you may disagree with it. If something can't be known from the facts, say so.

Please don't open the NetSeer app or the rating form until this sheet is finished. Your answers will be used to check the AI explanations.

---

## Case 1

**Facts**

- Case "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394): 185.117.74.19 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 18:06:34 to 2023-02-22 18:06:34 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2044008 "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394)", Suricata priority 1.
- Source 185.117.74.19 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2044008 "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394)" (attempted-admin), 185.117.74.19 -> 192.168.1.19 port 9034/UDP, 1 alerts from 2023-02-22 18:06:34 to 2023-02-22 18:06:34 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 185.117.74.19 is 0%.
- Threat intelligence: 6 of 92 VirusTotal engines rate 185.117.74.19 malicious.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 2

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 7: 45.125.66.18 → 192.168.1.50": 4 alerts in 1 alert group from 2023-02-22 15:43:41 to 2023-02-22 20:14:31 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7", Suricata priority 2.
- Source 45.125.66.18 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7" (misc-attack), 45.125.66.18 -> 192.168.1.50 port 23/TCP, 4 alerts from 2023-02-22 15:43:41 to 2023-02-22 20:14:31 UTC.
- Network record: TCP flow between alert source 45.125.66.18 port 50479 and alert destination 192.168.1.50 port 23, 2023-02-22 15:43:41 to 2023-02-22 15:43:41 UTC, 1 packets from the alert source and 0 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 3

**Facts**

- Case "SURICATA HTTP Unexpected Request body: 192.168.1.50 → 3.216.114.180": 4 alerts in 1 alert group from 2023-02-22 05:46:32 to 2023-02-22 09:51:53 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221045 "SURICATA HTTP Unexpected Request body", Suricata priority 3.
- Source 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Destination 3.216.114.180 is outside the LAN (name acsechocaptiveportal.com)
- Alert group: SID 2221045 "SURICATA HTTP Unexpected Request body" (protocol-command-decode), 192.168.1.50 -> 3.216.114.180 port 80/TCP, 4 alerts from 2023-02-22 05:46:32 to 2023-02-22 09:51:53 UTC.
- Network record: HTTP status 204 on the alert's connection between 192.168.1.50 port 42085 and 3.216.114.180 port 80 at 2023-02-22 05:46:32 UTC.
- Network record: TCP flow between alert source 192.168.1.50 port 42085 and alert destination 3.216.114.180 port 80, 2023-02-22 05:46:32 to 2023-02-22 05:46:32 UTC, 5 packets from the alert source and 5 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 4

**Facts**

- Case "ET INFO PE EXE or DLL Windows file download HTTP: 193.233.20.19 → 192.168.1.108": 4 alerts in 4 alert groups from 2023-02-22 15:15:51 to 2023-02-22 18:14:46 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2018959 "ET INFO PE EXE or DLL Windows file download HTTP", Suricata priority 1.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 193.233.20.19 is outside the LAN (name 193.233.20.19)
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2018959 "ET INFO PE EXE or DLL Windows file download HTTP" (policy-violation), 193.233.20.19 -> 192.168.1.108 port 62533/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Alert group: SID 2021076 "ET HUNTING SUSPICIOUS Dotted Quad Host MZ Response" (bad-unknown), 193.233.20.19 -> 192.168.1.108 port 62533/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Alert group: SID 2014819 "ET INFO Packed Executable Download" (misc-activity), 193.233.20.19 -> 192.168.1.108 port 62533/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 193.233.20.19 -> 192.168.1.108 port 62533/TCP, 1 alerts from 2023-02-22 18:14:46 to 2023-02-22 18:14:46 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 193.233.20.19 is 0%.
- Threat intelligence: 7 of 92 VirusTotal engines rate 193.233.20.19 malicious.
- Network record: HTTP status 200 on the alert's connection between 192.168.1.108 port 62533 and 193.233.20.19 port 80 at 2023-02-22 18:14:46 UTC.
- Network record: TCP flow between alert source 193.233.20.19 port 80 and alert destination 192.168.1.108 port 62533, 2023-02-22 15:15:51 to 2023-02-22 15:16:27 UTC, 628 packets from the alert source and 499 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 5

**Facts**

- Case "ET INFO PE EXE or DLL Windows file download HTTP: 91.215.85.147 → 192.168.1.108": 3 alerts in 3 alert groups from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2018959 "ET INFO PE EXE or DLL Windows file download HTTP", Suricata priority 1.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 91.215.85.147 is outside the LAN (name hugersi.com)
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2018959 "ET INFO PE EXE or DLL Windows file download HTTP" (policy-violation), 91.215.85.147 -> 192.168.1.108 port 62543/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Alert group: SID 2014819 "ET INFO Packed Executable Download" (misc-activity), 91.215.85.147 -> 192.168.1.108 port 62543/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Alert group: SID 2015744 "ET INFO EXE IsDebuggerPresent (Used in Malware Anti-Debugging)" (misc-activity), 91.215.85.147 -> 192.168.1.108 port 62543/TCP, 1 alerts from 2023-02-22 15:15:51 to 2023-02-22 15:15:51 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 91.215.85.147 is 0%.
- Threat intelligence: 8 of 92 VirusTotal engines rate 91.215.85.147 malicious.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 6

**Facts**

- Case "SURICATA Applayer Detect protocol only one direction: 192.168.1.19 → 61.177.173.49": 2 alerts in 2 alert groups from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2260002 "SURICATA Applayer Detect protocol only one direction", Suricata priority 3.
- Source 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Destination 61.177.173.49 is outside the LAN
- Alert group: SID 2260002 "SURICATA Applayer Detect protocol only one direction" (protocol-command-decode), 192.168.1.19 -> 61.177.173.49 port 24923/TCP, 1 alerts from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.
- Alert group: SID 2228000 "SURICATA SSH invalid banner" (protocol-command-decode), 192.168.1.19 -> 61.177.173.49 port 24923/TCP, 1 alerts from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 7

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 7: 45.125.66.18 → 192.168.1.19": 3 alerts in 1 alert group from 2023-02-22 02:39:04 to 2023-02-22 06:53:19 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7", Suricata priority 2.
- Source 45.125.66.18 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7" (misc-attack), 45.125.66.18 -> 192.168.1.19 port 23/TCP, 3 alerts from 2023-02-22 02:39:04 to 2023-02-22 06:53:19 UTC.
- Network record: TCP flow between alert source 45.125.66.18 port 41909 and alert destination 192.168.1.19 port 23, 2023-02-22 02:39:04 to 2023-02-22 02:39:04 UTC, 1 packets from the alert source and 1 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 8

**Facts**

- Case "ET CINS Active Threat Intelligence Poor Reputation IP group 135: 71.6.232.24 → 192.168.1.50": 1 alerts in 1 alert group from 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
- Source 71.6.232.24 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135" (misc-attack), 71.6.232.24 -> 192.168.1.50 port 25/TCP, 1 alerts from 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC.
- Network record: TCP flow between alert source 71.6.232.24 port 57553 and alert destination 192.168.1.50 port 25, 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC, 1 packets from the alert source and 0 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 9

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.173.39 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 15:00:51 to 2023-02-22 15:00:51 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.173.39 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.173.39 -> 192.168.1.19 port 22/TCP, 1 alerts from 2023-02-22 15:00:51 to 2023-02-22 15:00:51 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 10

**Facts**

- Case "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394): 167.172.175.228 → 192.168.1.50": 1 alerts in 1 alert group from 2023-02-22 23:13:47 to 2023-02-22 23:13:47 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2044008 "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394)", Suricata priority 1.
- Source 167.172.175.228 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2044008 "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394)" (attempted-admin), 167.172.175.228 -> 192.168.1.50 port 9034/UDP, 1 alerts from 2023-02-22 23:13:47 to 2023-02-22 23:13:47 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 167.172.175.228 is 0%.
- Threat intelligence: 1 of 92 VirusTotal engines rate 167.172.175.228 malicious.
- Network record: UDP flow between alert source 167.172.175.228 port 45669 and alert destination 192.168.1.50 port 9034, 2023-02-22 23:13:47 to 2023-02-22 23:13:47 UTC, 1 packets from the alert source and 0 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 11

**Facts**

- Case "ET CINS Active Threat Intelligence Poor Reputation IP group 135: 71.6.147.254 → 192.168.1.50": 1 alerts in 1 alert group from 2023-02-22 22:20:09 to 2023-02-22 22:20:09 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
- Source 71.6.147.254 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135" (misc-attack), 71.6.147.254 -> 192.168.1.50 port 6004/TCP, 1 alerts from 2023-02-22 22:20:09 to 2023-02-22 22:20:09 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 71.6.147.254 is 100%.
- Threat intelligence: 10 of 92 VirusTotal engines rate 71.6.147.254 malicious.
- Network record: TCP flow between alert source 71.6.147.254 port 26200 and alert destination 192.168.1.50 port 6004, 2023-02-22 22:20:09 to 2023-02-22 22:20:09 UTC, 1 packets from the alert source and 0 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 12

**Facts**

- Case "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check: 192.168.1.19 → 142.250.179.206": 13 alerts in 2 alert groups from 2023-02-22 05:21:53 to 2023-02-22 07:26:15 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2036303 "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check", Suricata priority 1.
- Source 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Destination 142.250.179.206 is outside the LAN (name google.com)
- Alert group: SID 2036303 "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check" (trojan-activity), 192.168.1.19 -> 142.250.179.206 port 80/TCP, 11 alerts from 2023-02-22 05:21:53 to 2023-02-22 07:26:15 UTC.
- Alert group: SID 2018430 "ET HUNTING SUSPICIOUS Possible automated connectivity check (www.google.com)" (bad-unknown), 192.168.1.19 -> 142.250.179.206 port 80/TCP, 2 alerts from 2023-02-22 05:33:57 to 2023-02-22 07:26:15 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 142.250.179.206 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 142.250.179.206 malicious.
- Network record: HTTP status 301 on the alert's connection between 192.168.1.19 port 55574 and 142.250.179.206 port 80 at 2023-02-22 05:21:53 UTC.
- Network record: HTTP status 301 on the alert's connection between 192.168.1.19 port 49834 and 142.250.179.206 port 80 at 2023-02-22 05:33:57 UTC.
- Network record: TCP flow between alert source 192.168.1.19 port 49834 and alert destination 142.250.179.206 port 80, 2023-02-22 05:33:56 to 2023-02-22 05:33:58 UTC, 8 packets from the alert source and 7 from the alert destination.
- Network record: TCP flow between alert source 192.168.1.19 port 55574 and alert destination 142.250.179.206 port 80, 2023-02-22 05:21:51 to 2023-02-22 05:21:55 UTC, 8 packets from the alert source and 6 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 13

**Facts**

- Case "SURICATA HTTP Unexpected Request body: 192.168.1.50 → 52.44.233.191": 5 alerts in 2 alert groups from 2023-02-22 01:11:08 to 2023-02-22 02:06:13 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221045 "SURICATA HTTP Unexpected Request body", Suricata priority 3.
- Source 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Destination 52.44.233.191 is outside the LAN (name acsechocaptiveportal.com)
- Alert group: SID 2221045 "SURICATA HTTP Unexpected Request body" (protocol-command-decode), 192.168.1.50 -> 52.44.233.191 port 80/TCP, 3 alerts from 2023-02-22 01:11:08 to 2023-02-22 02:06:13 UTC.
- Alert group: SID 2210044 "SURICATA STREAM Packet with invalid timestamp" (protocol-command-decode), 192.168.1.50 -> 52.44.233.191 port 80/TCP, 2 alerts from 2023-02-22 01:11:08 to 2023-02-22 01:56:12 UTC.
- Network record: HTTP status 204 on the alert's connection between 192.168.1.50 port 60274 and 52.44.233.191 port 80 at 2023-02-22 01:11:08 UTC.
- Network record: TCP flow between alert source 192.168.1.50 port 60274 and alert destination 52.44.233.191 port 80, 2023-02-22 01:11:08 to 2023-02-22 01:11:08 UTC, 5 packets from the alert source and 4 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 14

**Facts**

- Case "SURICATA STREAM CLOSEWAIT FIN out of window: 45.66.159.142 → 192.168.1.108": 1 alerts in 1 alert group from 2023-02-22 15:43:57 to 2023-02-22 15:43:57 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2210016 "SURICATA STREAM CLOSEWAIT FIN out of window", Suricata priority 3.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 45.66.159.142 is outside the LAN (name siaoheg.aappatey.com)
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2210016 "SURICATA STREAM CLOSEWAIT FIN out of window" (protocol-command-decode), 45.66.159.142 -> 192.168.1.108 port 64890/TCP, 1 alerts from 2023-02-22 15:43:57 to 2023-02-22 15:43:57 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 45.66.159.142 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 45.66.159.142 malicious.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 15

**Facts**

- Case "ET DROP Dshield Block Listed Source group 1: 205.210.31.48 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 00:48:52 to 2023-02-22 00:48:52 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2402000 "ET DROP Dshield Block Listed Source group 1", Suricata priority 2.
- Source 205.210.31.48 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2402000 "ET DROP Dshield Block Listed Source group 1" (misc-attack), 205.210.31.48 -> 192.168.1.19 port 8088/TCP, 1 alerts from 2023-02-22 00:48:52 to 2023-02-22 00:48:52 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 16

**Facts**

- Case "ET SCAN Suspicious inbound to MSSQL port 1433: 211.73.7.58 → 192.168.1.50": 1 alerts in 1 alert group from 2023-02-22 00:02:31 to 2023-02-22 00:02:31 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2010935 "ET SCAN Suspicious inbound to MSSQL port 1433", Suricata priority 2.
- Source 211.73.7.58 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2010935 "ET SCAN Suspicious inbound to MSSQL port 1433" (attempted-recon), 211.73.7.58 -> 192.168.1.50 port 1433/TCP, 1 alerts from 2023-02-22 00:02:31 to 2023-02-22 00:02:31 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 211.73.7.58 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 211.73.7.58 malicious.
- Network record: TCP flow between alert source 211.73.7.58 port 49484 and alert destination 192.168.1.50 port 1433, 2023-02-22 00:02:31 to 2023-02-22 00:02:31 UTC, 1 packets from the alert source and 0 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 17

**Facts**

- Case "SURICATA HTTP unable to match response to request: 13.32.11.73 → 192.168.1.108": 1 alerts in 1 alert group from 2023-02-22 18:13:31 to 2023-02-22 18:13:31 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221010 "SURICATA HTTP unable to match response to request", Suricata priority 3.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 13.32.11.73 is outside the LAN (name ocsp.sca1b.amazontrust.com)
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 13.32.11.73 -> 192.168.1.108 port 62591/TCP, 1 alerts from 2023-02-22 18:13:31 to 2023-02-22 18:13:31 UTC.
- Network record: HTTP status 200 on the alert's connection between 192.168.1.108 port 62591 and 13.32.11.73 port 80 at 2023-02-22 15:15:53 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 18

**Facts**

- Case "ET MALWARE Redline Stealer/MetaStealer Family TCP CnC Activity - MSValue (Outbound): 192.168.1.108 → 185.244.181.112": 4 alerts in 3 alert groups from 2023-02-22 15:16:36 to 2023-02-22 15:16:37 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2046045 "ET MALWARE [ANY.RUN] RedLine Stealer/MetaStealer Family Related (MC-NMF Authorization)", Suricata priority 1.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Destination 185.244.181.112 is outside the LAN
- Alert group: SID 2046105 "ET MALWARE Redline Stealer/MetaStealer Family TCP CnC Activity - MSValue (Outbound)" (trojan-activity), 192.168.1.108 -> 185.244.181.112 port 24159/TCP, 2 alerts from 2023-02-22 15:16:37 to 2023-02-22 15:16:37 UTC.
- Alert group: SID 2043233 "ET INFO Microsoft net.tcp Connection Initialization Activity" (bad-unknown), 192.168.1.108 -> 185.244.181.112 port 24159/TCP, 1 alerts from 2023-02-22 15:16:36 to 2023-02-22 15:16:36 UTC.
- Alert group: SID 2046045 "ET MALWARE [ANY.RUN] RedLine Stealer/MetaStealer Family Related (MC-NMF Authorization)" (trojan-activity), 192.168.1.108 -> 185.244.181.112 port 24159/TCP, 1 alerts from 2023-02-22 15:16:37 to 2023-02-22 15:16:37 UTC.
- ATT&CK tactics named by the rules: TA0009 Collection; techniques: T1005.
- Threat intelligence: AbuseIPDB's abuse confidence for 185.244.181.112 is 0%.
- Threat intelligence: 13 of 92 VirusTotal engines rate 185.244.181.112 malicious.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 19

**Facts**

- Case "SURICATA SSH invalid banner: 89.38.98.75 → 192.168.1.19": 20 alerts in 3 alert groups from 2023-02-22 20:39:28 to 2023-02-22 23:39:13 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack", Suricata priority 1.
- Source 89.38.98.75 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2228000 "SURICATA SSH invalid banner" (protocol-command-decode), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 10 alerts from 2023-02-22 20:39:28 to 2023-02-22 21:12:52 UTC.
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 9 alerts from 2023-02-22 20:46:12 to 2023-02-22 23:39:13 UTC.
- Alert group: SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack" (attempted-recon), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 1 alerts from 2023-02-22 20:39:28 to 2023-02-22 20:39:28 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 89.38.98.75 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 89.38.98.75 malicious.
- Network record: TCP flow between alert source 89.38.98.75 port 42416 and alert destination 192.168.1.19 port 22, 2023-02-22 20:46:09 to 2023-02-22 20:46:23 UTC, 14 packets from the alert source and 15 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 20

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.172.98 → 192.168.1.19": 2 alerts in 1 alert group from 2023-02-22 13:20:15 to 2023-02-22 13:21:19 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.172.98 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.172.98 -> 192.168.1.19 port 22/TCP, 2 alerts from 2023-02-22 13:20:15 to 2023-02-22 13:21:19 UTC.
- Network record: TCP flow between alert source 61.177.172.98 port 61594 and alert destination 192.168.1.19 port 22, 2023-02-22 13:20:15 to 2023-02-22 13:20:44 UTC, 16 packets from the alert source and 18 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 21

**Facts**

- Case "SURICATA STREAM FIN out of window: 54.154.68.79 → 192.168.1.105": 1 alerts in 1 alert group from 2023-02-22 15:31:30 to 2023-02-22 15:31:30 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2210038 "SURICATA STREAM FIN out of window", Suricata priority 3.
- Source 54.154.68.79 is outside the LAN (name w.usabilla.com)
- Destination 192.168.1.105 is an internal device of type unknown (hostname NWin1, vendor PCS Systemtechnik GmbH)
- Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (protocol-command-decode), 54.154.68.79 -> 192.168.1.105 port 52650/TCP, 1 alerts from 2023-02-22 15:31:30 to 2023-02-22 15:31:30 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 22

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 44: 193.32.162.159 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44", Suricata priority 2.
- Source 193.32.162.159 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44" (misc-attack), 193.32.162.159 -> 192.168.1.19 port 80/TCP, 1 alerts from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 23

**Facts**

- Case "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check: 192.168.1.19 → 172.217.23.110": 84 alerts in 2 alert groups from 2023-02-22 00:04:13 to 2023-02-22 04:40:13 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2036303 "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check", Suricata priority 1.
- Source 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Destination 172.217.23.110 is outside the LAN (name google.com)
- Alert group: SID 2036303 "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check" (trojan-activity), 192.168.1.19 -> 172.217.23.110 port 80/TCP, 69 alerts from 2023-02-22 00:04:13 to 2023-02-22 04:40:13 UTC.
- Alert group: SID 2018430 "ET HUNTING SUSPICIOUS Possible automated connectivity check (www.google.com)" (bad-unknown), 192.168.1.19 -> 172.217.23.110 port 80/TCP, 15 alerts from 2023-02-22 00:09:39 to 2023-02-22 04:26:33 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 172.217.23.110 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 172.217.23.110 malicious.
- Network record: HTTP status 301 on the alert's connection between 192.168.1.19 port 42082 and 172.217.23.110 port 80 at 2023-02-22 00:04:13 UTC.
- Network record: HTTP status 301 on the alert's connection between 192.168.1.19 port 50134 and 172.217.23.110 port 80 at 2023-02-22 00:09:39 UTC.
- Network record: TCP flow between alert source 192.168.1.19 port 42082 and alert destination 172.217.23.110 port 80, 2023-02-22 00:04:08 to 2023-02-22 00:04:21 UTC, 10 packets from the alert source and 6 from the alert destination.
- Network record: TCP flow between alert source 192.168.1.19 port 50134 and alert destination 172.217.23.110 port 80, 2023-02-22 00:09:33 to 2023-02-22 00:09:40 UTC, 8 packets from the alert source and 6 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 24

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.172.98 → 192.168.1.19": 2 alerts in 1 alert group from 2023-02-22 22:28:30 to 2023-02-22 23:18:28 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.172.98 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.172.98 -> 192.168.1.19 port 22/TCP, 2 alerts from 2023-02-22 22:28:30 to 2023-02-22 23:18:28 UTC.
- Network record: TCP flow between alert source 61.177.172.98 port 41232 and alert destination 192.168.1.19 port 22, 2023-02-22 22:28:28 to 2023-02-22 22:28:32 UTC, 3 packets from the alert source and 4 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 25

**Facts**

- Case "ET SCAN Potential SSH Scan: 89.38.98.75 → 192.168.1.19": 22 alerts in 3 alert groups from 2023-02-22 05:04:29 to 2023-02-22 08:07:23 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack", Suricata priority 1.
- Source 89.38.98.75 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 19 alerts from 2023-02-22 05:04:29 to 2023-02-22 08:07:23 UTC.
- Alert group: SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack" (attempted-recon), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 2 alerts from 2023-02-22 08:03:35 to 2023-02-22 08:04:10 UTC.
- Alert group: SID 2228000 "SURICATA SSH invalid banner" (protocol-command-decode), 89.38.98.75 -> 192.168.1.19 port 22/TCP, 1 alerts from 2023-02-22 08:05:24 to 2023-02-22 08:05:24 UTC.
- Threat intelligence: AbuseIPDB's abuse confidence for 89.38.98.75 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 89.38.98.75 malicious.
- Network record: TCP flow between alert source 89.38.98.75 port 19342 and alert destination 192.168.1.19 port 22, 2023-02-22 08:03:33 to 2023-02-22 08:03:46 UTC, 10 packets from the alert source and 11 from the alert destination.
- Network record: TCP flow between alert source 89.38.98.75 port 31865 and alert destination 192.168.1.19 port 22, 2023-02-22 08:05:22 to 2023-02-22 08:05:24 UTC, 4 packets from the alert source and 6 from the alert destination.
- Network record: TCP flow between alert source 89.38.98.75 port 29050 and alert destination 192.168.1.19 port 22, 2023-02-22 05:04:29 to 2023-02-22 05:04:40 UTC, 10 packets from the alert source and 10 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 26

**Facts**

- Case "SURICATA HTTP unable to match response to request: 34.199.245.166 → 192.168.1.50": 2 alerts in 2 alert groups from 2023-02-22 01:46:12 to 2023-02-22 03:41:21 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221010 "SURICATA HTTP unable to match response to request", Suricata priority 3.
- Source 34.199.245.166 is outside the LAN (name acsechocaptiveportal.com)
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 34.199.245.166 -> 192.168.1.50 port 40475/TCP, 1 alerts from 2023-02-22 01:46:12 to 2023-02-22 01:46:12 UTC.
- Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 34.199.245.166 -> 192.168.1.50 port 40639/TCP, 1 alerts from 2023-02-22 03:41:21 to 2023-02-22 03:41:21 UTC.
- Network record: HTTP status 400 on the alert's connection between 192.168.1.50 port 40475 and 34.199.245.166 port 80 at 2023-02-22 01:46:12 UTC.
- Network record: HTTP status 400 on the alert's connection between 192.168.1.50 port 40639 and 34.199.245.166 port 80 at 2023-02-22 03:41:21 UTC.
- Network record: TCP flow between alert source 34.199.245.166 port 80 and alert destination 192.168.1.50 port 40475, 2023-02-22 01:46:11 to 2023-02-22 01:46:12 UTC, 5 packets from the alert source and 5 from the alert destination.
- Network record: TCP flow between alert source 34.199.245.166 port 80 and alert destination 192.168.1.50 port 40639, 2023-02-22 03:41:21 to 2023-02-22 03:41:21 UTC, 5 packets from the alert source and 5 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 27

**Facts**

- Case "SURICATA STREAM FIN out of window: 185.33.86.224 → 192.168.1.108": 2 alerts in 2 alert groups from 2023-02-22 15:33:32 to 2023-02-22 15:38:04 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2210038 "SURICATA STREAM FIN out of window", Suricata priority 3.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 185.33.86.224 is outside the LAN
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (protocol-command-decode), 185.33.86.224 -> 192.168.1.108 port 63765/TCP, 1 alerts from 2023-02-22 15:33:32 to 2023-02-22 15:33:32 UTC.
- Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (protocol-command-decode), 185.33.86.224 -> 192.168.1.108 port 64302/TCP, 1 alerts from 2023-02-22 15:38:04 to 2023-02-22 15:38:04 UTC.
- Network record: TCP flow between alert source 185.33.86.224 port 888 and alert destination 192.168.1.108 port 63765, 2023-02-22 15:33:32 to 2023-02-22 15:33:32 UTC, 4 packets from the alert source and 4 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 28

**Facts**

- Case "SURICATA TLS invalid record type: 162.241.219.38 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 23:02:38 to 2023-02-22 23:02:38 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2230002 "SURICATA TLS invalid record type", Suricata priority 3.
- Source 162.241.219.38 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2230002 "SURICATA TLS invalid record type" (protocol-command-decode), 162.241.219.38 -> 192.168.1.19 port 53000/TCP, 1 alerts from 2023-02-22 23:02:38 to 2023-02-22 23:02:38 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 29

**Facts**

- Case "SURICATA TLS invalid record type: 188.93.227.139 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 21:07:56 to 2023-02-22 21:07:56 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2230002 "SURICATA TLS invalid record type", Suricata priority 3.
- Source 188.93.227.139 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2230002 "SURICATA TLS invalid record type" (protocol-command-decode), 188.93.227.139 -> 192.168.1.19 port 33290/TCP, 1 alerts from 2023-02-22 21:07:56 to 2023-02-22 21:07:56 UTC.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:

## Case 30

**Facts**

- Case "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net: 192.168.1.108 → 1.1.1.1": 38 alerts in 14 alert groups from 2023-02-22 15:05:10 to 2023-02-22 19:56:05 UTC.
- NetSeer's band for this case is High: its highest alert severity (score 73 of 100), from alert SID 2035948 "ET INFO IP Check Domain (iplogger .org in DNS Lookup)", Suricata priority 1.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Destination 1.1.1.1 is outside the LAN
- Alert group: SID 2028675 "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net" (bad-unknown), 192.168.1.108 -> 1.1.1.1 port 53/UDP, 18 alerts from 2023-02-22 15:05:10 to 2023-02-22 19:56:05 UTC.
- Alert group: SID 2035466 "ET INFO Observed Discord Domain in DNS Lookup (discordapp .com)" (misc-activity), 192.168.1.108 -> 1.1.1.1 port 53/UDP, 3 alerts from 2023-02-22 15:18:13 to 2023-02-22 15:38:31 UTC.
- Alert group: SID 2027758 "ET DNS Query for .cc TLD" (bad-unknown), 192.168.1.108 -> 1.1.1.1 port 53/UDP, 3 alerts from 2023-02-22 15:30:29 to 2023-02-22 15:47:55 UTC.
- Alert group: SID 2050132 "ET INFO URL Shortening Service Domain in DNS Lookup (shorturl .at)" (misc-activity), 192.168.1.108 -> 1.1.1.1 port 53/UDP, 2 alerts from 2023-02-22 15:10:55 to 2023-02-22 15:11:07 UTC.
- Alert group: SID 2071569 "ET INFO Observed Telegram Domain in DNS Lookup (t .me)" (misc-activity), 192.168.1.108 -> 1.1.1.1 port 53/UDP, 2 alerts from 2023-02-22 15:13:09 to 2023-02-22 15:16:27 UTC.
- ATT&CK tactics named by the rules: TA0007 Discovery, TA0011 Command and Control; techniques: T1568, T1614.
- Threat intelligence: AbuseIPDB's abuse confidence for 1.1.1.1 is 0%.
- Threat intelligence: 0 of 92 VirusTotal engines rate 1.1.1.1 malicious.
- Network record: UDP flow between alert source 192.168.1.108 port 50785 and alert destination 1.1.1.1 port 53, 2023-02-22 15:05:10 to 2023-02-22 15:05:10 UTC, 1 packets from the alert source and 1 from the alert destination.
- Network record: UDP flow between alert source 192.168.1.108 port 52747 and alert destination 1.1.1.1 port 53, 2023-02-22 15:30:29 to 2023-02-22 15:30:33 UTC, 2 packets from the alert source and 1 from the alert destination.
- Network record: UDP flow between alert source 192.168.1.108 port 51738 and alert destination 1.1.1.1 port 53, 2023-02-22 15:18:13 to 2023-02-22 15:18:13 UTC, 1 packets from the alert source and 1 from the alert destination.
- Network record: UDP flow between alert source 192.168.1.108 port 52398 and alert destination 1.1.1.1 port 53, 2023-02-22 15:10:55 to 2023-02-22 15:10:55 UTC, 1 packets from the alert source and 0 from the alert destination.
- Network record: UDP flow between alert source 192.168.1.108 port 52268 and alert destination 1.1.1.1 port 53, 2023-02-22 15:13:09 to 2023-02-22 15:13:09 UTC, 1 packets from the alert source and 1 from the alert destination.

**Your answer** (short points, from the facts only)

- What happened:
- How serious it is, and why:
- What to do first:
- What the facts cannot tell you:
