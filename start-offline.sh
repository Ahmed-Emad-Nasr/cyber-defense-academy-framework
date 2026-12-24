#!/bin/sh
# Starts the academy on this computer (Linux and macOS) and opens the browser. No internet needed.
#   sh start-offline.sh          port 8765
#   sh start-offline.sh 9000     another port
#   sh start-offline.sh --check  checks that no file is missing or damaged (needs Node.js)
cd "$(dirname "$0")" || exit 1
if [ ! -f dist/index.html ]; then echo "dist/index.html was not found. Extract the whole package, or run: npm ci && npm run build"; exit 1; fi
if [ "$1" = "--check" ]; then exec node offline-server.cjs --check; fi
PORT="${1:-8765}"
case "$PORT" in *[!0-9]*) echo "The port must contain digits only."; exit 1;; esac
URL="http://127.0.0.1:$PORT/"
if command -v node >/dev/null 2>&1; then node offline-server.cjs --port="$PORT" &
elif command -v python3 >/dev/null 2>&1; then python3 -m http.server "$PORT" --bind 127.0.0.1 --directory dist &
else URL="$PWD/dist/index.html"; fi
PID=$!
sleep 1
if command -v open >/dev/null 2>&1; then open "$URL"; elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1; else echo "Open $URL in your browser."; fi
[ -n "$PID" ] && { echo "The academy is running on $URL  (Ctrl+C stops it)"; trap 'kill $PID 2>/dev/null' INT TERM; wait "$PID"; }
