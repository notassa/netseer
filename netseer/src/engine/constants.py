"""Presentation labels and the MITRE tactic names. Scoring numbers live in `rules.py`."""

from __future__ import annotations

DEVICE_TYPE_LABEL = {
    "server": "Server/NAS",
    "network": "Network device (router/switch/AP)",
    "workstation": "Workstation/Laptop",
    "phone": "Phone/Tablet",
    "iot": "IoT (printer/CCTV/smart device)",
    "guest": "Guest device",
    "unknown": "Unknown",
}

BANDS = ("Critical", "High", "Medium", "Low", "Note")      # sort order, worst first

# MITRE ATT&CK enterprise tactics (id → title), for tactic names in evidence.
MITRE_TACTICS = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
    "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion", "TA0006": "Credential Access", "TA0007": "Discovery",
    "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
    "TA0010": "Exfiltration", "TA0040": "Impact",
}
