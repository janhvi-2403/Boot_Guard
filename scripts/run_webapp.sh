#!/usr/bin/env bash
# Start (or restart) the BootGuard web application inside BOSS Linux.
# Runs from the VirtualBox shared folder so code edits on the host are live.
#   bash scripts/run_webapp.sh          # restart in background
#   bash scripts/run_webapp.sh stop     # stop
set -u
PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${BOOTGUARD_WEB_STATE:-$HOME/.bootguard-web}"
PORT="${PORT:-8085}"
mkdir -p "$STATE"

# "[s]rc" keeps pkill from matching this script's own command line
pkill -f "[s]rc.webapp.server" 2>/dev/null && sleep 1
[ "${1:-start}" = "stop" ] && { echo "[+] BootGuard web app stopped"; exit 0; }

cd "$PROJECT" || exit 1
nohup python3 -m src.webapp.server --host 0.0.0.0 --port "$PORT" > "$STATE/server.log" 2>&1 &
for _ in $(seq 1 40); do
    if python3 - "$PORT" <<'EOF' 2>/dev/null
import sys, urllib.request
urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/api/status", timeout=1)
EOF
    then
        echo "[+] BootGuard web app running on port $PORT (log: $STATE/server.log)"
        exit 0
    fi
    sleep 0.5
done
echo "[!] Server did not start - last log lines:"; tail -20 "$STATE/server.log"; exit 1
