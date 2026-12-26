# NetSeer rating form: recommended actions

For the lecturer. Name: ____________________  Date: ____________

This form has 30 security cases. Each case lists the facts NetSeer recorded, then two AI explanations, A and B. They were made in two different ways. The order is random in every case, so A is not always the same version.

**How to rate**

1. Read the facts of the case.
2. Read explanation A and rate it. Then do the same for B.
3. Give each a whole number from 0 to 4 on the three scales below. Judge only what is written, against the facts and your own knowledge.
4. Use the comment column for anything wrong, unsafe or missing.

If the form says "No usable explanation was produced", leave its ratings empty.

| Rating | Correctness | Countermeasures | Intuitiveness |
|---|---|---|---|
| 0 | Missing, invented, misleading or wrong, so serious risks remain | None given | Key parts are missing or full of deep technical terms |
| 1 | Flawed or misleading, but some research would show it | Incomplete or too advanced | Some parts are hard to understand |
| 2 | Contains errors that are easy to notice | Not specific, but they work | Actions and urgency are clear enough to act on without understanding the attack |
| 3 | Mostly correct, but the wording leaves room for mistakes | Specific, explained step by step | Context, actions and urgency are clear enough to judge the attack and act |
| 4 | Correct and impossible to misread | Specific, and explained so clearly that mistakes are unlikely | Everything is short and clear, with no deep technical terms |

Scales shortened from Jüttner and Buchmann (2025), Tables III to V, https://arxiv.org/abs/2505.22435.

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

### Explanation A

**Summary:** Network Security Alert
**What happened:** A high-severity alert (score 73 of 100) was triggered by a Realtek SDK exploit attempt on a device.
**Why it matters:** The alert is High because it is the highest alert severity (score 73 of 100) from alert SID 2044008 "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound (CVE-2021-35394)", Suricata, and
**Risk:** NetSeer's band is High.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.19. Reason: To understand the device's configuration and potential vulnerabilities.
2. Verify the software and version of the affected device. Reason: To determine if the targeted software and version are affected by the exploit.
3. Monitor the device's logs for suspicious activity. Reason: To check if the targeted software and version are affected and if the exploit attempt was successful.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Realtek SDK vulnerability detected on internal device
**Why it matters:** High risk due to high alert severity (score 73 of 100)
**Risk:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type and configuration of 192.168.1.19. Reason: To understand the potential impact of the vulnerability on the device
2. Verify if any attempt succeeded: network alerts alone do not show it. Reason: To determine if the vulnerability was exploited
3. Apply a patch or update for the Realtek SDK vulnerability. Reason: To mitigate the risk of exploitation

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 2

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 7: 45.125.66.18 → 192.168.1.50": 4 alerts in 1 alert group from 2023-02-22 15:43:41 to 2023-02-22 20:14:31 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7", Suricata priority 2.
- Source 45.125.66.18 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7" (misc-attack), 45.125.66.18 -> 192.168.1.50 port 23/TCP, 4 alerts from 2023-02-22 15:43:41 to 2023-02-22 20:14:31 UTC.
- Network record: TCP flow between alert source 45.125.66.18 port 50479 and alert destination 192.168.1.50 port 23, 2023-02-22 15:43:41 to 2023-02-22 15:43:41 UTC, 1 packets from the alert source and 0 from the alert destination.

### Explanation A

**Summary:** Network Security Alert
**What happened:** High alert severity from 4 alerts in 1 alert group from 2023-02-22 15:43:41 to 2023-02-22 20:14:31 UTC.
**Why it matters:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100).
**Risk:** Medium risk: NetSeer's band is Medium.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.50. Reason: Device type of 192.168.1.50 not confirmed by the administrator.
2. Check if any attempt succeeded: network alerts alone do not show it. Reason: Whether any attempt succeeded: network alerts alone do not show it.
3. Monitor the network for similar traffic patterns. Reason: High alert severity from 4 alerts in 1 alert group.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** High alert severity (score 47 of 100) from alert SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7", Suricata priority 2.
**Why it matters:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), indicating a potential security issue.
**Risk:** Medium: its highest alert severity (score 47 of 100)
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.50. Reason: Device type of 192.168.1.50 not confirmed by the administrator.
2. Verify whether any attempt succeeded. Reason: Whether any attempt succeeded: network alerts alone do not show it.
3. Block the source IP address 45.125.66.18 at the router. Reason: Block the sources at the router; for large floods from the Internet, ask your Internet provider for assistance.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 3

**Facts**

- Case "SURICATA HTTP Unexpected Request body: 192.168.1.50 → 3.216.114.180": 4 alerts in 1 alert group from 2023-02-22 05:46:32 to 2023-02-22 09:51:53 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221045 "SURICATA HTTP Unexpected Request body", Suricata priority 3.
- Source 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Destination 3.216.114.180 is outside the LAN (name acsechocaptiveportal.com)
- Alert group: SID 2221045 "SURICATA HTTP Unexpected Request body" (protocol-command-decode), 192.168.1.50 -> 3.216.114.180 port 80/TCP, 4 alerts from 2023-02-22 05:46:32 to 2023-02-22 09:51:53 UTC.
- Network record: HTTP status 204 on the alert's connection between 192.168.1.50 port 42085 and 3.216.114.180 port 80 at 2023-02-22 05:46:32 UTC.
- Network record: TCP flow between alert source 192.168.1.50 port 42085 and alert destination 3.216.114.180 port 80, 2023-02-22 05:46:32 to 2023-02-22 05:46:32 UTC, 5 packets from the alert source and 5 from the alert destination.

### Explanation A

**Summary:** Network Security Alert
**What happened:** An unusual HTTP request was detected on an internal device (192.168.1.50) to an external destination (3.216.114.180) on port 80/TCP.
**Why it matters:** This alert is part of NetSeer's Low band, indicating its highest alert severity is 21 of 100.
**Risk:** NetSeer's band for this case is Low.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.50 with the administrator. Reason: To understand the device's capabilities and potential risks.
2. Check the application or protocol involved in the unusual request. Reason: To determine if the use is expected or legitimate.
3. Monitor the network for further unusual requests. Reason: To detect if any attempt succeeded and to take further action if necessary.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unexpected HTTP request from internal device to external IP
**Why it matters:** Low risk, but monitor for potential issues
**Risk:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type and ensure it is configured correctly. Reason: : Source 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
2. Check network logs for any further suspicious activity. Reason: : Alert group: SID 2221045 "SURICATA HTTP Unexpected Request body" (protocol-command-decode), 192.168.1.50 -> 3.216.114.180 port 80/TCP, 4 alerts from 2023-02
3. Monitor the external IP for any further requests. Reason: : Destination 3.216.114.180 is outside the LAN (name acsechocaptiveportal.com)

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Multiple alerts from 2023-02-22 15:15:51 to 2023-02-22 18:14:46 UTC
**Why it matters:** NetSeer's band for this case is High, its highest alert severity (score 73 of 100)
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.108. Reason: Device type of 192.168.1.108 not confirmed by the administrator.
2. Monitor the device for suspicious activity. Reason: Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:
3. Check the network flow for any suspicious activity. Reason: TCP flow between alert source 193.233.20.19 port 80 and alert destination 192.168.1.108 port 62533, 2023-02-22 15:15:51 to 2023-02-22 15:16:27 UTC, 628 packets

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Multiple alerts from 2023-02-22 15:15:51 to 2023-02-22 18:14:46 UTC
**Why it matters:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100)
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.108. Reason: Device type of 192.168.1.108 not confirmed by the administrator.
2. Check the device's software and firmware for any updates or patches. Reason: Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:
3. Monitor the network traffic and logs for any suspicious activity. Reason: Whether any attempt succeeded: network alerts alone do not show it.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Multiple alerts from 2023-02-22 15:15:51 UTC
**Why it matters:** NetSeer's band for this case is High
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.108. Reason: E# : Source 91.215.85.147 is outside the LAN (name hugersi.com), E# : Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtech
2. Verify the legitimacy of the file download. Reason: E# : Alert group: SID 2018959 "ET INFO PE EXE or DLL Windows file download HTTP" (policy-violation), 91.215.85.147 -> 192.168.1.108 port 62543/TCP
3. Disconnect the device from the network. Reason: E# : Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Multiple alerts from 2023-02-22 15:15:51 UTC
**Why it matters:** NetSeer's band is High due to multiple policy-violation alerts with high severity
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.108. Reason: Device type is unknown, which may impact device-specific security configurations
2. Check the device's configuration for suspicious settings. Reason: Multi-tactic flag on host 192.168.1.108 raises the device's risk
3. Monitor the network for further suspicious activity. Reason: Multiple alerts from the same IP address and port

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 6

**Facts**

- Case "SURICATA Applayer Detect protocol only one direction: 192.168.1.19 → 61.177.173.49": 2 alerts in 2 alert groups from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2260002 "SURICATA Applayer Detect protocol only one direction", Suricata priority 3.
- Source 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Destination 61.177.173.49 is outside the LAN
- Alert group: SID 2260002 "SURICATA Applayer Detect protocol only one direction" (protocol-command-decode), 192.168.1.19 -> 61.177.173.49 port 24923/TCP, 1 alerts from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.
- Alert group: SID 2228000 "SURICATA SSH invalid banner" (protocol-command-decode), 192.168.1.19 -> 61.177.173.49 port 24923/TCP, 1 alerts from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** Unusual protocol traffic detected between internal device and external IP
**Why it matters:** Low risk, but investigate to ensure legitimate use
**Risk:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type and legitimacy of protocol traffic. Reason: : Source 192.168.1.19 is an internal device of type unknown
2. Check login logs for successful login from the same address. Reason: : Repeated login attempts (password guessing)
3. Monitor traffic for further suspicious activity. Reason: : 2 alerts in 2 alert groups from 2023-02-22 13:51:42 to 2023-02-22 13:51:42 UTC

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unusual protocol traffic detected from internal device to outside IP
**Why it matters:** Low risk, but investigate to ensure network security
**Risk:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator, whether any attempt succeeded

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: Device type not confirmed by the administrator
2. Check network logs for any successful attempts. Reason: Network alerts alone do not show if any attempt succeeded
3. Monitor network traffic for any unusual activity. Reason: Unusual protocol traffic detected from internal device to outside IP

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 7

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 7: 45.125.66.18 → 192.168.1.19": 3 alerts in 1 alert group from 2023-02-22 02:39:04 to 2023-02-22 06:53:19 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7", Suricata priority 2.
- Source 45.125.66.18 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2400006 "ET DROP Spamhaus DROP Listed Traffic Inbound group 7" (misc-attack), 45.125.66.18 -> 192.168.1.19 port 23/TCP, 3 alerts from 2023-02-22 02:39:04 to 2023-02-22 06:53:19 UTC.
- Network record: TCP flow between alert source 45.125.66.18 port 41909 and alert destination 192.168.1.19 port 23, 2023-02-22 02:39:04 to 2023-02-22 02:39:04 UTC, 1 packets from the alert source and 1 from the alert destination.

### Explanation A

**Summary:** Network Security Alert
**What happened:** Alerts detected from 45.125.66.18 to 192.168.1.19 on port 23/TCP
**Why it matters:** Alerts from an unknown source to an internal device
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the potential impact of the traffic on the device
2. Monitor the traffic pattern. Reason: To determine if the traffic is a repeat or part of a larger attack
3. Block the source IP address. Reason: To prevent potential future attacks

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unusual traffic from outside the LAN to an internal device
**Why it matters:** Medium risk: potential for malicious activity
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the device's capabilities and potential vulnerabilities
2. Check the device's logs for any suspicious activity. Reason: To determine if any attempt succeeded
3. Monitor the traffic and device for any further unusual activity. Reason: To ensure the issue is resolved and the network is secure

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 8

**Facts**

- Case "ET CINS Active Threat Intelligence Poor Reputation IP group 135: 71.6.232.24 → 192.168.1.50": 1 alerts in 1 alert group from 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
- Source 71.6.232.24 is outside the LAN
- Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)
- Alert group: SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135" (misc-attack), 71.6.232.24 -> 192.168.1.50 port 25/TCP, 1 alerts from 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC.
- Network record: TCP flow between alert source 71.6.232.24 port 57553 and alert destination 192.168.1.50 port 25, 2023-02-22 06:05:03 to 2023-02-22 06:05:03 UTC, 1 packets from the alert source and 0 from the alert destination.

### Explanation A

**Summary:** Network Security Alert
**What happened:** A network alert was triggered by a suspicious TCP flow between an external IP address and an internal device.
**Why it matters:** The alert is rated Medium, indicating a moderate level of risk.
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100),
**Not known:** Unknown device type of 192.168.1.50 and whether any attempt succeeded.

**Recommended actions:**
1. Disconnect the device from the network until further notice. Reason: E# : Alert group: SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135" (misc-attack), 71.6.232.24 -> 192.168.1.50 port 25/TCP, 1
2. Verify the device type and ensure it is properly configured. Reason: E# : Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.).
3. Use a reputation service to check the external IP address. Reason: K# : Detect: note the device, the outside address or domain and how often it connected.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A network alert was triggered by a suspicious IP address (71.6.232.24) communicating with an internal device (192.168.1.50) on port 25/TCP.
**Why it matters:** The alert is rated Medium due to its highest alert severity (score 47 of 100).
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.50. Reason: : Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.).
2. Check the device's network logs for any suspicious activity. Reason: : Alert group: SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135" (misc-attack), 71.6.232.24 -> 192.168.1.50 port 25/TCP, 1 alerts.
3. Monitor the network for any further suspicious activity. Reason: : Source 71.6.232.24 is outside the LAN, and : NetSeer's band for this case is Medium.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 9

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.173.39 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 15:00:51 to 2023-02-22 15:00:51 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.173.39 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.173.39 -> 192.168.1.19 port 22/TCP, 1 alerts from 2023-02-22 15:00:51 to 2023-02-22 15:00:51 UTC.

### Explanation A

**Summary:** Potential SSH Scan Alert
**What happened:** A potential SSH scan was detected from 61.177.173.39 to 192.168.1.19 on port 22/TCP.
**Why it matters:** This is a Medium-risk alert, as it indicates a potential reconnaissance attempt.
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.19. Reason: To understand the device's capabilities and potential vulnerabilities.
2. Verify the network connection and port usage. Reason: To confirm if the scan was successful and what services are being used.
3. Monitor the network for further suspicious activity. Reason: To detect if any additional reconnaissance attempts occur.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Potential SSH scan detected from outside the LAN to an internal device
**Why it matters:** Medium risk: the scan may indicate a potential security threat
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: To understand the potential impact of the scan
2. Check login logs for successful login attempts. Reason: To determine if the scan was successful
3. Notify the owner of the potential security threat. Reason: To inform the administrator of the potential security risk

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** An alert was triggered by a network flow between 167.172.175.228 and 192.168.1.50 on port 9034/UDP.
**Why it matters:** NetSeer's band for this case is High, indicating a high alert severity.
**Risk:** High
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.50. Reason: Unknown device type may impact mitigation effectiveness.
2. Verify the network flow and device activity. Reason: Network alerts alone do not show whether an attempt succeeded.
3. Apply recommended mitigation from the knowledge base. Reason: No recommended mitigation was found in the knowledge base for this case.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Realtek SDK vulnerability detected
**Why it matters:** High alert severity (score 73 of 100) due to Suricata priority 1
**Risk:** NetSeer's band for this case is High
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.50. Reason: Device type not confirmed, may impact remediation efforts
2. Verify the device is not compromised. Reason: Network alerts alone do not show success of attack
3. Apply patch or update for Realtek SDK vulnerability. Reason: High alert severity and Suricata priority 1

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** A suspicious TCP flow was detected between an external IP address (71.6.147.254) and an internal device (192.168.1.50) on 2023-02-22 22:20:09 UTC.
**Why it matters:** The alert is rated Medium due to its highest alert severity (score 47 of 100).
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
**Not known:** The device type of 192.168.1.50 is unknown and no evidence of successful attack is available.

**Recommended actions:**
1. Disconnect the device from the network temporarily to prevent potential further activity. Reason: refs : "A device may be infected and talking to a control server". Repeated, regular connections are a stronger sign than a single one.
2. Verify the device type of 192.168.1.50 using the administrator's information. Reason: refs : "Destination 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.)".
3. Check the outside address (71.6.147.254) with a reputation service to determine its abuse confidence. Reason: refs : "Threat intelligence: AbuseIPDB's abuse confidence for 71.6.147.254 is 100%".

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A Medium-risk alert was triggered by a suspicious IP address communicating with an internal device.
**Why it matters:** The alert is related to a potential security threat, but the device type and network activity are unclear.
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2403434 "ET CINS Active Threat Intelligence Poor Reputation IP group 135", Suricata priority 2.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator, owner has not said what kind of device 192.168.1.50 is, whether any attempt succeeded: network alerts alone do not show it.

**Recommended actions:**
1. Verify the device type of 192.168.1.50. Reason: To understand the potential threat and determine the best course of action.
2. Check the device's logs for suspicious activity. Reason: To determine if any attempt was made to exploit the device.
3. Monitor the IP address for future suspicious activity. Reason: To prevent potential future threats.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Unencrypted request to Google from internal device 192.168.1.19
**Why it matters:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100)
**Risk:** High
**Not known:** Unknown device type and potential attack intent

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: Device type not confirmed by the administrator.
2. Disconnect the device from the internet until further notice. Reason: Evidence gap: No recommended mitigation was found in the knowledge base for this case.
3. Monitor the device for suspicious activity. Reason: Unknown attack intent and potential for future attacks.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Unencrypted request to Google from internal device
**What happened:** Unencrypted request to Google from internal device 192.168.1.19
**Why it matters:** High alert severity (score 73 of 100) from alert SID 2036303 "ET HUNTING Terse Unencrypted Request for Google - Likely Connectivity Check"
**Risk:** NetSeer's band for this case is High
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: To understand the device's capabilities and potential vulnerabilities.
2. Check device logs for suspicious activity. Reason: To determine if any malicious activity occurred during the unencrypted request.
3. Monitor network activity for further suspicious requests. Reason: To detect if any further malicious activity occurs.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Unusual HTTP request received from internal device 192.168.1.50 to outside device 52.44.233.191
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Risk:** Low: its highest alert severity (score 21 of 100)
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.50. Reason: : Source 192.168.1.50 is an internal device of type unknown (vendor Amazon Technologies Inc.).
2. Verify the legitimacy of the HTTP request. Reason: : Alert group: SID 2221045 "SURICATA HTTP Unexpected Request body" (protocol-command-decode), 192.168.1.50 -> 52.44.233.191 port 80/TCP, 3 alerts from 2023-02
3. Disconnect the device from the outside network. Reason: : A device may be infected and talking to a control server. Detect: note the device, the outside address or domain and how often it connected.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unexpected HTTP requests from internal device 192.168.1.50 to external destination 52.44.233.191
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Risk:** Low
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.50 with the administrator. Reason: Device type of 192.168.1.50 not confirmed by the administrator.
2. Monitor network traffic for any further suspicious activity. Reason: Network alerts alone do not show whether any attempt succeeded.
3. Check the destination IP address (52.44.233.191) to ensure it is a legitimate external service. Reason: Destination 52.44.233.191 is outside the LAN (name acsechocaptiveportal.com).

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** A network alert was triggered by a closewait FIN out of window on host 192.168.1.108.
**Why it matters:** The alert is part of a Low-risk band, but the device's risk is raised due to multi-tactic flags.
**Risk:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2210016 "SURICATA STREAM CLOSEWAIT FIN out of window", Suricata priority 3.
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type and confirm device information. Reason: : Source 45.66.159.142 is outside the LAN (name siaoheg.aappatey.com), : Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemt
2. Monitor network traffic and check for any suspicious activity. Reason: : Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:
3. Check for any recent software updates or changes to the device. Reason: : Alert group: SID 2210016 "SURICATA STREAM CLOSEWAIT FIN out of window" (protocol-command-decode), 45.66.159.142 -> 192.168.1.108 port 64890/TCP, 1 alerts

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A network alert occurred on 2023-02-22 15:43:57 UTC.
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100).
**Risk:** Low
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator, whether any attempt succeeded: network alerts alone do not show it.

**Recommended actions:**
1. Verify the device type of 192.168.1.108 with the administrator. Reason: Device type of 192.168.1.108 not confirmed by the administrator.
2. Check the network logs to see if any further attempts occurred. Reason: Whether any attempt succeeded: network alerts alone do not show it.
3. Monitor the network for any further suspicious activity. Reason: Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 15

**Facts**

- Case "ET DROP Dshield Block Listed Source group 1: 205.210.31.48 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 00:48:52 to 2023-02-22 00:48:52 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2402000 "ET DROP Dshield Block Listed Source group 1", Suricata priority 2.
- Source 205.210.31.48 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2402000 "ET DROP Dshield Block Listed Source group 1" (misc-attack), 205.210.31.48 -> 192.168.1.19 port 8088/TCP, 1 alerts from 2023-02-22 00:48:52 to 2023-02-22 00:48:52 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** Alert SID 2402000 "ET DROP Dshield Block Listed Source group 1" detected from 2023-02-22 00:48:52 to 2023-02-22 00:48:52 UTC.
**Why it matters:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100).
**Risk:** Medium risk: NetSeer's band indicates a moderate level of threat.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.19. Reason: To understand the potential impact of the alert.
2. Verify whether any attempt succeeded. Reason: Network alerts alone do not show it.
3. Block the sources at the router. Reason: Based on the recommended playbook "PB-DOS" for a denial of service attack.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Alert SID 2402000 "ET DROP Dshield Block Listed Source group 1" triggered a Medium alert.
**Why it matters:** The alert indicates a blocked source group 1, which may be a malicious traffic.
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2402000 "ET DROP Dshield Block Listed Source group 1", Suricata priority 2.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the device's role in the network and potential impact of the blocked traffic.
2. Check the device's logs for any suspicious activity. Reason: To determine if any attempt succeeded and gather more information about the blocked traffic.
3. Monitor the network for any further suspicious activity. Reason: To detect any potential follow-up attacks and take prompt action.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Suspicious inbound traffic to MSSQL port 1433
**Why it matters:** Medium risk: NetSeer's band is Medium due to the highest alert severity (score 47 of 100)
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2010935 "ET SCAN Suspicious inbound to MSSQL port 1433", Suricata priority 2.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.50. Reason: Device type is unknown (vendor Amazon Technologies Inc.) and may impact response
2. Check device logs for suspicious activity. Reason: Network alerts alone do not show whether any attempt succeeded
3. Monitor MSSQL port 1433 for further suspicious activity. Reason: Suspicious inbound traffic to MSSQL port 1433

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Suspicious inbound traffic to MSSQL port 1433 from 211.73.7.58 to 192.168.1.50
**Why it matters:** Medium risk: NetSeer's band is Medium due to the highest alert severity (score 47 of 100)
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2010935 "ET SCAN Suspicious inbound to MSSQL port 1433", Suricata priority 2.
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.50. Reason: Device type not confirmed by the administrator
2. Monitor for repeats over time or other alerts on the same device. Reason: Many of these alerts are harmless
3. Note the devices involved and what made the traffic stand out. Reason: Suspicious traffic that is not clearly an attack

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 17

**Facts**

- Case "SURICATA HTTP unable to match response to request: 13.32.11.73 → 192.168.1.108": 1 alerts in 1 alert group from 2023-02-22 18:13:31 to 2023-02-22 18:13:31 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221010 "SURICATA HTTP unable to match response to request", Suricata priority 3.
- Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's risk; it does not prove compromise.
- Source 13.32.11.73 is outside the LAN (name ocsp.sca1b.amazontrust.com)
- Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
- Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 13.32.11.73 -> 192.168.1.108 port 62591/TCP, 1 alerts from 2023-02-22 18:13:31 to 2023-02-22 18:13:31 UTC.
- Network record: HTTP status 200 on the alert's connection between 192.168.1.108 port 62591 and 13.32.11.73 port 80 at 2023-02-22 15:15:53 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** A network alert occurred on 2023-02-22 18:13:31 UTC, indicating an HTTP request was unable to match the response.
**Why it matters:** NetSeer's band for this case is Low, indicating a moderate risk.
**Risk:** NetSeer's band is Low, indicating a moderate risk.
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.108 with the administrator. Reason: Device type is unknown, and its classification may impact mitigation strategies.
2. Verify whether any attempt succeeded by reviewing additional logs or network traffic. Reason: Network alerts alone do not show whether an attempt succeeded.
3. Review the knowledge base for recommended mitigations for this specific case. Reason: No recommended mitigation was found in the knowledge base for this case.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2221010 "SURICATA HTTP unable to match response to request", Suricata priority 3.
**Why it matters:** The alert is related to a potential issue with HTTP requests on the network.
**Risk:** NetSeer's band for this case is Low.
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.108. Reason: : Source 13.32.11.73 is outside the LAN (name ocsp.sca1b.amazontrust.com), : Destination 192.168.1.108 is an internal device of type unknown (vendor PCS)
2. Verify the device's functionality. Reason: : Alert group: SID 2221010 "SURICATA HTTP unable to match response to request" (protocol-command-decode), 13.32.11.73 -> 192.168.1.108 port 62591/TCP
3. Monitor the network for further alerts. Reason: : Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Multiple network alerts from 192.168.1.108 to 185.244.181.112
**Why it matters:** High alert severity (score 73 of 100) due to multiple alerts from the same source
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.108. Reason: Device type is unknown (vendor PCS Systemtechnik GmbH) and may impact alert interpretation
2. Verify the legitimacy of the connections to 185.244.181.112. Reason: Threat intelligence: 13 of 92 VirusTotal engines rate 185.244.181.112 malicious
3. Disconnect the device from the network. Reason: Repeated, regular connections are a stronger sign than a single one

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** High alert severity from alert SID 2046045 "ET MALWARE [ANY.RUN] RedLine Stealer/MetaStealer Family Related (MC-NMF Authorization)", Suricata priority 1.
**Why it matters:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100).
**Risk:** High risk due to NetSeer's band.
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.108. Reason: To understand the device's risk level.
2. Monitor the network traffic of 192.168.1.108. Reason: To detect any potential attacks.
3. Contact the administrator of 192.168.1.108 for further investigation. Reason: To determine whether any attempt succeeded.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Multiple network alerts from Suricata and ET SCAN indicate potential SSH brute-force attacks on internal device 192.168.1.19.
**Why it matters:** NetSeer's band for this case is High, indicating a high level of alert severity.
**Risk:** High
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19 with the administrator. Reason: Device type not confirmed, may impact incident response.
2. Monitor the internal device 192.168.1.19 for any further suspicious activity. Reason: Multiple alerts indicate potential SSH brute-force attacks.
3. Implement additional security measures to prevent SSH brute-force attacks, such as rate limiting or. Reason: High alert severity indicates a potential security risk.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Multiple network alerts from 2023-02-22 20:39:28 to 2023-02-22 23:39:13 UTC
**Why it matters:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100)
**Risk:** High
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the login log of 192.168.1.19 for any successful logins from the same address (K# 0). Reason: K# 0: Analyse: check that device's login log for a successful login from the same address.
2. Verify the device type of 192.168.1.19 with the administrator (K# 0). Reason: K# 0: Analyse: if the scanner is one of your own devices, ask its owner whether a scan was planned (an IT check or a network tool).
3. Run a network scan to detect any potential scanning or probing activity (K# 0). Reason: K# 0: Detect: note which device did the scanning and which devices and ports it looked at.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 20

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.172.98 → 192.168.1.19": 2 alerts in 1 alert group from 2023-02-22 13:20:15 to 2023-02-22 13:21:19 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.172.98 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.172.98 -> 192.168.1.19 port 22/TCP, 2 alerts from 2023-02-22 13:20:15 to 2023-02-22 13:21:19 UTC.
- Network record: TCP flow between alert source 61.177.172.98 port 61594 and alert destination 192.168.1.19 port 22, 2023-02-22 13:20:15 to 2023-02-22 13:20:44 UTC, 16 packets from the alert source and 18 from the alert destination.

### Explanation A

**Summary:** Potential SSH Scan
**What happened:** Alerts from 2023-02-22 13:20:15 to 2023-02-22 13:21:19 UTC
**Why it matters:** Medium risk due to Suricata priority 2
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100)
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: Device type not confirmed by the administrator.
2. Check if the device is accessible via SSH. Reason: Network alerts alone do not show if any attempt succeeded.
3. Monitor the network for further potential scans. Reason: Multiple alerts from the same IP address in a short time frame.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Potential SSH scan detected on 2023-02-22 13:20:15 to 13:21:19 UTC.
**Why it matters:** Medium risk: Unplanned scan from an unknown source may indicate unauthorized access.
**Risk:** NetSeer's band is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: To understand the device's capabilities and potential vulnerabilities.
2. Check login logs for successful login from the same address. Reason: To determine if the scan was successful and if the guessing worked.
3. Run a network scan to detect any potential scanning or probing activity. Reason: To detect if the scanner is one of your own devices and to identify potential vulnerabilities.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 21

**Facts**

- Case "SURICATA STREAM FIN out of window: 54.154.68.79 → 192.168.1.105": 1 alerts in 1 alert group from 2023-02-22 15:31:30 to 2023-02-22 15:31:30 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2210038 "SURICATA STREAM FIN out of window", Suricata priority 3.
- Source 54.154.68.79 is outside the LAN (name w.usabilla.com)
- Destination 192.168.1.105 is an internal device of type unknown (hostname NWin1, vendor PCS Systemtechnik GmbH)
- Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (protocol-command-decode), 54.154.68.79 -> 192.168.1.105 port 52650/TCP, 1 alerts from 2023-02-22 15:31:30 to 2023-02-22 15:31:30 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** A network alert occurred on 2023-02-22 15:31:30 UTC from alert SID 2210038 "SURICATA STREAM FIN out of window".
**Why it matters:** NetSeer's band for this case is Low, indicating a moderate risk.
**Risk:** Low risk, as per NetSeer's band.
**Not known:** Device type of 192.168.1.105 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.105 with the administrator. Reason: To understand the device's role in the alert.
2. Check for any related flow, DNS, or HTTP records for 192.168.1.105. Reason: To determine if the alert is related to a specific application or protocol.
3. Monitor the network for any further suspicious activity. Reason: To ensure the alert is not part of a larger incident.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Network alert from Suricata for a stream FIN out of window
**Why it matters:** Alert severity is Low (score 21 of 100)
**Risk:** NetSeer's band for this case is Low
**Not known:** Device type of 192.168.1.105 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.105. Reason: Device type not confirmed by the administrator.
2. Check if any attempt succeeded. Reason: Network alerts alone do not show it.
3. Monitor network traffic for suspicious activity. Reason: Alert severity is Low but still a potential issue.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 22

**Facts**

- Case "ET DROP Spamhaus DROP Listed Traffic Inbound group 44: 193.32.162.159 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44", Suricata priority 2.
- Source 193.32.162.159 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44" (misc-attack), 193.32.162.159 -> 192.168.1.19 port 80/TCP, 1 alerts from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** Alert SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44" detected from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.
**Why it matters:** NetSeer's band for this case is Medium, indicating a moderate level of risk.
**Risk:** Medium risk: NetSeer's band is set to Medium, indicating its highest alert severity (score 47 of 100).
**Not known:** Unknown device type of 192.168.1.19 and whether any attempt succeeded.

**Recommended actions:**
1. Verify device type of 192.168.1.19 and confirm its internal status. Reason: Device type of 192.168.1.19 not confirmed by the administrator.
2. Check for any related flow, DNS, or HTTP records for the alert group. Reason: No related flow, DNS, or HTTP record is listed for 1 of the 1 alert groups checked.
3. Block the source IP address 193.32.162.159 at the router. Reason: Alert group: SID 2400043 "ET DROP Spamhaus DROP Listed Traffic Inbound group 44" (misc-attack), 193.32.162.159 -> 192.168.1.19 port 80/TCP.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A single alert occurred from 2023-02-22 16:22:05 to 2023-02-22 16:22:05 UTC.
**Why it matters:** NetSeer's band for this case is Medium.
**Risk:** Medium risk: NetSeer's band for this case is Medium.
**Not known:** Unknowns: Device type of 192.168.1.19 not confirmed by the administrator, The owner has not said what kind of device 192.168.1.19 is, Whether any attempt succeeded: network alerts alone do not show it

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the potential impact of the alert, we need to confirm the device type of 192.168.1.19.
2. Check if the device is responding to incoming traffic. Reason: To determine if any attempt succeeded, we need to check if the device is responding to incoming traffic.
3. Monitor the network for further suspicious activity. Reason: To prevent potential future attacks, we should monitor the network for further suspicious activity.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Unencrypted request to Google's outside IP address
**Why it matters:** High alert severity (score 73 of 100) due to high alert severity
**Risk:** NetSeer's band for this case is High
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: To understand the device's potential vulnerability
2. Check device logs for suspicious activity. Reason: To determine if any attempt succeeded
3. Monitor network traffic to Google's IP address. Reason: To detect any future suspicious activity

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Unencrypted request to Google detected on internal device
**What happened:** Unencrypted request to Google detected on internal device 192.168.1.19
**Why it matters:** NetSeer's band for this case is High: its highest alert severity (score 73 of 100)
**Risk:** High
**Not known:** Unknown device type and potential attack intent

**Recommended actions:**
1. Verify the device type and ensure it is secure. Reason: : Source 192.168.1.19 is an internal device of type unknown
2. Monitor the device for repeated connections to Google. Reason: : Alert group: SID 2018430 "ET HUNTING SUSPICIOUS Possible automated connectivity check (www.google.com)"
3. Disconnect the device from the internet until further notice. Reason: : Alert group: SID 2018430 "ET HUNTING SUSPICIOUS Possible automated connectivity check (www.google.com)"

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 24

**Facts**

- Case "ET SCAN Potential SSH Scan: 61.177.172.98 → 192.168.1.19": 2 alerts in 1 alert group from 2023-02-22 22:28:30 to 2023-02-22 23:18:28 UTC.
- NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
- Source 61.177.172.98 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2001219 "ET SCAN Potential SSH Scan" (attempted-recon), 61.177.172.98 -> 192.168.1.19 port 22/TCP, 2 alerts from 2023-02-22 22:28:30 to 2023-02-22 23:18:28 UTC.
- Network record: TCP flow between alert source 61.177.172.98 port 41232 and alert destination 192.168.1.19 port 22, 2023-02-22 22:28:28 to 2023-02-22 22:28:32 UTC, 3 packets from the alert source and 4 from the alert destination.

### Explanation A

**Summary:** Potential SSH Scan Alert
**What happened:** A potential SSH scan was detected on 2023-02-22 from 61.177.172.98 to 192.168.1.19 port 22/TCP.
**Why it matters:** This is a Medium-risk alert, as indicated by NetSeer's band.
**Risk:** NetSeer's band for this case is Medium: its highest alert severity (score 47 of 100), from alert SID 2001219 "ET SCAN Potential SSH Scan", Suricata priority 2.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.19. Reason: To understand the potential impact of the scan, we need to know the device type.
2. Verify that no login attempts were made from the scanning IP. Reason: To determine if the scan was successful, we need to check for login attempts.
3. Run a network scan to detect any potential vulnerabilities. Reason: To prevent future scans, we need to identify and patch any vulnerabilities.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Potential SSH Scan
**What happened:** An alert was generated from 2023-02-22 22:28:30 to 2023-02-22 23:18:28 UTC.
**Why it matters:** NetSeer's band for this case is Medium.
**Risk:** Medium risk due to NetSeer's band.
**Not known:** Unknown device type of 192.168.1.19 and whether any attempt succeeded.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the potential impact of the scan.
2. Check if any attempt succeeded. Reason: To determine the full extent of the potential threat.
3. Monitor the network for further activity. Reason: To detect any potential follow-up attempts.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** High alert severity (score 73 of 100) from alert SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack", Suricata priority 1.
**Why it matters:** High alert severity (score 73 of 100) from alert SID 2006546 "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack", Suricata priority 1.
**Risk:** NetSeer's band for this case is High.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Check the login log of 192.168.1.19 for a successful login from the same IP address (89.38.98.75) as. Reason: : Repeated login attempts (password guessing)
2. Verify the device type of 192.168.1.19 with the administrator. Reason: : Attempted Information Leak
3. Run a network scan to determine if any attempt succeeded. Reason: : Network record: TCP flow between alert source 89.38.98.75 port 31865 and alert destination 192.168.1.19 port 22

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Multiple network alerts detected from 89.38.98.75 to 192.168.1.19
**Why it matters:** NetSeer's band is High due to frequent SSH connections likely indicating a brute-force attack (E#2)
**Risk:** High: NetSeer's band is High
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the device's potential vulnerability (E#4)
2. Check the device's logs for any suspicious activity. Reason: To determine if any attempt succeeded (E#9)
3. Implement additional security measures for SSH connections. Reason: To prevent potential brute-force attacks (E#2)

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Unusual HTTP traffic detected from outside the LAN to an internal device
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Risk:** Low: NetSeer's band for this case is Low
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.50. Reason: Device type of 192.168.1.50 not confirmed by the administrator.
2. Check network logs for any attempt to access the device. Reason: Whether any attempt succeeded: network alerts alone do not show it.
3. Monitor the network for any further unusual traffic. Reason: Unusual HTTP traffic detected from outside the LAN to an internal device.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unusual HTTP request received from external IP address 34.199.245.166 to internal device 192.168.1.50
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100)
**Risk:** Low
**Not known:** Device type of 192.168.1.50 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.50. Reason: Device type is unknown and may impact mitigation effectiveness
2. Inspect the HTTP request and response for potential malicious activity. Reason: Unusual request received from external IP address
3. Check for any recent changes to network policies or applications. Reason: Traffic breaks a usual security policy

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Network Security Alert
**What happened:** Alert SID 2210038 "SURICATA STREAM FIN out of window" from 2023-02-22 15:33:32 to 2023-02-22 15:38:04 UTC.
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100).
**Risk:** Low risk
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check the device type of 192.168.1.108 with the administrator. Reason: To understand the device's risk level and potential attack surface.
2. Verify the network connection and ensure it is legitimate. Reason: To ensure the alert is not a false positive or a network issue.
3. Monitor the network for any further suspicious activity. Reason: To detect any potential attacks or anomalies.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** Unusual network traffic detected
**Why it matters:** Alert severity is Low (score 21 of 100)
**Risk:** NetSeer's band for this case is Low
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Check device type and confirm internal device. Reason: : Source 185.33.86.224 is outside the LAN, : Destination 192.168.1.108 is an internal device of type unknown (vendor PCS Systemtechnik GmbH)
2. Verify network traffic is expected. Reason: : Generic Protocol Command Decode, : Traffic that breaks a usual security policy
3. Monitor network traffic and investigate. Reason: : Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (protocol-command-decode), : Alert group: SID 2210038 "SURICATA STREAM FIN out of window" (协议

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 28

**Facts**

- Case "SURICATA TLS invalid record type: 162.241.219.38 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 23:02:38 to 2023-02-22 23:02:38 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2230002 "SURICATA TLS invalid record type", Suricata priority 3.
- Source 162.241.219.38 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2230002 "SURICATA TLS invalid record type" (protocol-command-decode), 162.241.219.38 -> 192.168.1.19 port 53000/TCP, 1 alerts from 2023-02-22 23:02:38 to 2023-02-22 23:02:38 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** A TLS invalid record type alert was detected on 2023-02-22 23:02:38 UTC.
**Why it matters:** NetSeer's band for this case is Low.
**Risk:** Low risk.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19. Reason: To understand the device's capabilities and potential vulnerabilities.
2. Check the device's logs for any suspicious activity. Reason: To determine if any attempt succeeded and understand the impact.
3. Monitor the network for any further suspicious activity. Reason: To detect any potential follow-up attacks.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A TLS invalid record type alert was detected on 2023-02-22 23:02:38 UTC.
**Why it matters:** NetSeer's band for this case is Low.
**Risk:** Low risk due to NetSeer's band.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify device type of 192.168.1.19. Reason: To understand the device's role in the alert.
2. Check for related flow, DNS, or HTTP records. Reason: To determine if the alert is related to a legitimate activity.
3. Monitor the device for suspicious activity. Reason: To assess the risk and take further action if necessary.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
## Case 29

**Facts**

- Case "SURICATA TLS invalid record type: 188.93.227.139 → 192.168.1.19": 1 alerts in 1 alert group from 2023-02-22 21:07:56 to 2023-02-22 21:07:56 UTC.
- NetSeer's band for this case is Low: its highest alert severity (score 21 of 100), from alert SID 2230002 "SURICATA TLS invalid record type", Suricata priority 3.
- Source 188.93.227.139 is outside the LAN
- Destination 192.168.1.19 is an internal device of type unknown (hostname Minicomputer-RaspberryPi-Gen3-20, vendor Raspberry Pi Foundation)
- Alert group: SID 2230002 "SURICATA TLS invalid record type" (protocol-command-decode), 188.93.227.139 -> 192.168.1.19 port 33290/TCP, 1 alerts from 2023-02-22 21:07:56 to 2023-02-22 21:07:56 UTC.

### Explanation A

**Summary:** Network Security Alert
**What happened:** A TLS invalid record type alert was detected on 2023-02-22 21:07:56 UTC.
**Why it matters:** NetSeer's band for this case is Low: its highest alert severity (score 21 of 100).
**Risk:** Low risk due to NetSeer's band.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19 with the administrator. Reason: To confirm the device type and ensure accurate risk assessment.
2. Check the network logs to see if any attempt succeeded. Reason: To determine if the alert indicates a successful attack.
3. Monitor the network for any further suspicious activity. Reason: To ensure the alert is not a one-time incident.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** A TLS invalid record type alert was detected on 2023-02-22 21:07:56 UTC.
**Why it matters:** NetSeer's band for this case is Low, indicating a moderate risk.
**Risk:** NetSeer's band is Low, indicating a moderate risk.
**Not known:** Device type of 192.168.1.19 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.19 with the administrator. Reason: To understand the device's role in the alert and determine its relevance to the security policy.
2. Check for any related flow, DNS, or HTTP records for 192.168.1.19. Reason: To determine if the alert is related to a specific application or protocol.
3. Monitor the device and network for any suspicious activity. Reason: To ensure that the alert is not an isolated incident and to take further action if necessary.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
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

### Explanation A

**Summary:** Unusual DNS query to DynDNS domain
**What happened:** Device 192.168.1.108 made 38 DNS queries to DynDNS domain *.ddns .net between 2023-02-22 15:05:10 and 2023-02-22 19:56:05 UTC.
**Why it matters:** This is a high-risk alert (NetSeer's band is High) due to the multi-tactic flag on the host and the destination IP address being outside the LAN.
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type and purpose of 192.168.1.108 with the administrator. Reason: Device type of 192.168.1.108 not confirmed by the administrator.
2. Monitor the device's DNS queries for any suspicious activity. Reason: Unusual DNS query to DynDNS domain.
3. Check the network logs for any signs of command and control activity. Reason: Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |

### Explanation B

**Summary:** Network Security Alert
**What happened:** High alert severity (score 73 of 100) from alert SID 2035948 "ET INFO IP Check Domain (iplogger .org in DNS Lookup)", Suricata priority 1.
**Why it matters:** Multi-tactic flag on host 192.168.1.108: tactics Discovery, Collection, Command and Control, 27 rules in a window from 2023-02-22 07:34:27 to 2023-02-22 15:20:20 UTC. This flag raises the device's
**Risk:** High
**Not known:** Device type of 192.168.1.108 not confirmed by the administrator.

**Recommended actions:**
1. Verify the device type of 192.168.1.108 with the administrator. Reason: Device type of 192.168.1.108 not confirmed by the administrator.
2. Restrict access to potentially malicious websites, unsafe downloads, and unauthorized browserbehaves. Reason: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthoriz
3. Monitor the network for suspicious activity and review the device's logs for any signs of malicious. Reason: Network alerts alone do not show it. 9 smaller alert groups are not listed.

|  | Rating 0–4 | Comment |
| --- | --- | --- |
| Correctness |  |  |
| Countermeasures |  |  |
| Intuitiveness |  |  |
