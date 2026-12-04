#!/usr/bin/env bash
# Stop a running PLEXUS backend + frontend, even if the launcher died.
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PIDS=$(lsof -tiTCP:8000 -sTCP:LISTEN 2>/dev/null)
[ -n "$PIDS" ] && kill $PIDS 2>/dev/null; sleep 2
PIDS=$(lsof -tiTCP:8000 -sTCP:LISTEN 2>/dev/null)
[ -n "$PIDS" ] && kill -9 $PIDS 2>/dev/null
pkill -f "npm run dev --prefix frontend" 2>/dev/null || true
echo "PLEXUS stopped."
