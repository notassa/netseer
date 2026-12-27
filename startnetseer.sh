#!/usr/bin/env bash
# Stop NetSeer started by ./startnetseer.sh, and everything it started (needs no root).
# 1. SIGTERM the app: its shutdown hook stops open live sessions (unit stop, final eve.json read).
# 2. SIGKILL after 30 s if it hangs.
# 3. Clean up leftovers: offline Suricata/mergecap/tcpdump runs and still-active netseer-live@/netseer-scan@ units.
set -u
cd ~/FYP2_netseer || exit 1
APP='bin/uvicorn netseer\.src\.api\.main:app --host 0\.0\.0\.0 --port 8000'

pids=$(pgrep -u "$USER" -f "python[0-9.]* .*$APP")
if [ -n "$pids" ]; then
  echo "Stopping NetSeer (pid $pids)..."
  kill -TERM $pids
  for _ in $(seq 30); do
    pgrep -u "$USER" -f "python[0-9.]* .*$APP" >/dev/null || break
    sleep 1
  done
  if pgrep -u "$USER" -f "python[0-9.]* .*$APP" >/dev/null; then
    echo "Still running after 30 s: killing."
    pkill -KILL -u "$USER" -f "python[0-9.]* .*$APP"
  fi
else
  echo "NetSeer app is not running."
fi

# Offline jobs: Suricata reading a capture (-r), mergecap/tcpdump on stored captures.
for pat in "suricata -c .*netseer/config/suricata/netseer\.yaml -r " "mergecap .*netseer/src/database" "tcpdump .*netseer/src/database"; do
  if pkill -TERM -u "$USER" -f "$pat"; then echo "Stopped leftover: ${pat%% *}"; fi
done

# Live capture units (sudoers allows only systemctl start/stop of these units).
for unit in $(systemctl list-units --plain --no-legend --state=active 'netseer-live@*' 'netseer-scan@*' | awk '{print $1}'); do
  if sudo -n systemctl stop "$unit"; then echo "Stopped $unit"; else echo "Could not stop $unit (sudoers rule missing?)"; fi
done
echo "Done."

## border

#!/usr/bin/env bash
# Start NetSeer from the repo venv with the 'suricata' group (needed to read the Suricata rules).
cd ~/FYP2_netseer || exit 1

# Keep the output in netseer.log too, with local times, so a traceback survives the terminal.
# Over 20 MB at start: moved to netseer.log.1. INT is ignored so Ctrl+C still logs the shutdown.
LOG=netseer.log
find "$LOG" -size +20M -exec mv -f {} "$LOG.1" \; 2>/dev/null
exec > >(trap '' INT; while IFS= read -r line; do printf '%(%F %T)T %s\n' -1 "$line"; done | tee -a "$LOG") 2>&1
exec sg suricata -c ".venv/bin/uvicorn netseer.src.api.main:app --host 0.0.0.0 --port 8000"
