#!/usr/bin/env bash
# NetSeer control: netseer <start|stop|restart|status|log>.
# stop: 1. SIGTERM the app: its shutdown hook stops open live sessions (unit stop, final eve.json read).
#       2. SIGKILL after 30 s if it hangs.
#       3. Clean up leftovers: offline Suricata/mergecap/tcpdump runs and still-active netseer-live@/netseer-scan@ units.
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1  # called through a symlink ~/.local/bin/netseer
APP='bin/uvicorn netseer\.src\.api\.main:app --host 0\.0\.0\.0 --port 8000'
LOG=netseer.log
URL=http://127.0.0.1:8000

app_pids() { pgrep -u "$USER" -f "python[0-9.]* .*$APP"; }
answers() { curl -s -o /dev/null --max-time 2 "$URL/login"; }
units() { systemctl list-units --plain --no-legend --state=active 'netseer-live@*' 'netseer-scan@*' | awk '{print $1}'; }

stop_app() {
  local pids killed=0
  pids=$(app_pids)
  if [ -n "$pids" ]; then
    echo "Stopping NetSeer (pid $pids)..."
    kill -TERM $pids
    for _ in $(seq 30); do
      app_pids >/dev/null || break
      sleep 1
    done
    if app_pids >/dev/null; then
      echo "Still running after 30 s: killing."
      pkill -KILL -u "$USER" -f "python[0-9.]* .*$APP"
      killed=1
    fi
  else
    echo "NetSeer app is not running."
  fi
  if [ "$killed" = 1 ]; then sleep 1; fi  # let the port free up
  return 0
}

clean_leftovers() {
  local pat unit
  # Offline jobs: Suricata reading a capture (-r), mergecap/tcpdump on stored captures.
  for pat in "suricata -c .*netseer/config/suricata/netseer\.yaml -r " "mergecap .*netseer/src/database" "tcpdump .*netseer/src/database"; do
    if pkill -TERM -u "$USER" -f "$pat"; then echo "Stopped leftover: ${pat%% *}"; fi
  done
  # Live capture units (sudoers allows only systemctl start/stop of these units).
  for unit in $(units); do
    if sudo -n systemctl stop "$unit"; then echo "Stopped $unit"; else echo "Could not stop $unit (sudoers rule missing?)"; fi
  done
}

do_stop() { stop_app; clean_leftovers; echo "Done."; }

do_start() {
  local pid bg
  pid=$(app_pids | head -1)
  if [ -n "$pid" ]; then
    echo "NetSeer is already running (pid $pid). Use restart to reload it."
    return 0
  fi
  clean_leftovers
  if [ -n "$(ss -ltnH 'sport = :8000')" ]; then
    echo "Port 8000 is used by another program; not starting." >&2
    return 1
  fi
  # Keep the output in netseer.log with local times, so a traceback survives the terminal.
  # Over 20 MB at start: moved to netseer.log.1.
  find "$LOG" -size +20M -exec mv -f {} "$LOG.1" \; 2>/dev/null
  # The pipeline ends when the app ends, so the background pid shows if it is alive.
  LOG="$LOG" setsid bash -c '
    sg suricata -c "exec .venv/bin/uvicorn netseer.src.api.main:app --host 0.0.0.0 --port 8000" 2>&1 |
      while IFS= read -r line; do printf "%(%F %T)T %s\n" -1 "$line" >> "$LOG"; done
  ' </dev/null >/dev/null 2>&1 &
  bg=$!
  for _ in $(seq 60); do
    sleep 1
    if ! kill -0 "$bg" 2>/dev/null; then
      echo "NetSeer failed to start:"
      tail -n 20 "$LOG" 2>/dev/null
      return 1
    fi
    if answers; then
      echo "NetSeer is running (pid $(app_pids | head -1)): $URL"
      return 0
    fi
  done
  echo "NetSeer is still starting after 60 s (left running). Last log lines:"
  tail -n 20 "$LOG" 2>/dev/null
  return 1
}

do_status() {
  local pid u
  u=$(units)
  pid=$(app_pids | head -1)
  if [ -n "$pid" ]; then
    echo "NetSeer is running (pid $pid), up $(ps -o etime= -p "$pid" | tr -d ' ')."
    if answers; then echo "Web: answers at $URL"; else echo "Web: not answering at $URL"; fi
    echo "Live/scan units: ${u:-none}"
    return 0
  fi
  echo "NetSeer is stopped."
  if [ -n "$u" ]; then echo "Active units: $u"; fi
  return 3
}

if [ $# -ne 1 ]; then set -- ""; fi
case "$1" in
  start) do_start ;;
  stop) do_stop ;;
  restart) do_stop; do_start ;;
  status) do_status ;;
  log) exec tail -n 50 -F "$LOG" ;;
  *) echo "Usage: netseer <start|stop|restart|status|log>" >&2; exit 2 ;;
esac
