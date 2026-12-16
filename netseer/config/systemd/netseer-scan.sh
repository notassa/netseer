#!/bin/sh
# CONCEPTS A13 discovery scan: arp-scan then nmap on one LAN NIC, run with only CAP_NET_RAW/CAP_NET_ADMIN.
set -u
date +%s > "$OUT_DIR/scan.start"
trap 'date +%s > "$OUT_DIR/scan.done"' EXIT
trap 'exit 1' TERM INT
arp-scan --interface="$1" --localnet --plain --quiet > "$OUT_DIR/arp-scan.txt" || exit 1
hosts=$(awk '{print $1}' "$OUT_DIR/arp-scan.txt" | sort -u)
[ -n "$hosts" ] || exit 0
nmap --privileged -n -sS --top-ports 100 -oX "$OUT_DIR/scan.xml" $hosts > /dev/null
