#!/usr/bin/env bash
# Stop a running PLEXUS backend + frontend, even if the launcher died.
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

backend_pids() {
  # Port lookup alone misses a wedged backend whose listener is already
  # gone while its capture threads keep the process alive (found
  # 2026-12-07: orphan held no :8000 socket, and this script reported
  # success while the backend kept running). Match the process too.
  { lsof -tiTCP:8000 -sTCP:LISTEN 2>/dev/null; pgrep -f "uvicorn backend.main:app" 2>/dev/null; } | sort -u
}

PIDS=$(backend_pids)
if [ -n "$PIDS" ]; then
  kill $PIDS 2>/dev/null
  sleep 2
fi
PIDS=$(backend_pids)
if [ -n "$PIDS" ]; then
  kill -9 $PIDS 2>/dev/null
  sleep 1
fi
pkill -f "npm run dev --prefix frontend" 2>/dev/null || true

REMAINING=$(backend_pids)
if [ -n "$REMAINING" ]; then
  echo "PLEXUS backend still running (PID $REMAINING) — stop FAILED."
  exit 1
fi
echo "PLEXUS stopped."
