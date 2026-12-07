#!/usr/bin/env bash
# PLEXUS launcher — starts backend and frontend together.
# Usage: ./PLEXUS.sh
# Stop everything with Ctrl+C.

set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# ── Colours ────────────────────────────────────────────────────────────
BOLD='\033[1m'
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
RESET='\033[0m'

echo ""
echo -e "${CYAN}${BOLD}  ◈  PLEXUS v3.1.0${RESET}"
echo -e "${CYAN}     Network Traffic Monitor${RESET}"
echo ""

# ── Python venv ────────────────────────────────────────────────────────
if [ ! -d ".venv" ]; then
  echo -e "${YELLOW}[setup]${RESET} Creating Python virtual environment…"
  python3 -m venv .venv
fi

echo -e "${YELLOW}[setup]${RESET} Installing / verifying Python dependencies…"
.venv/bin/pip install -q -r backend/requirements.txt

# ── Node modules ───────────────────────────────────────────────────────
if [ ! -d "frontend/node_modules" ]; then
  echo -e "${YELLOW}[setup]${RESET} Installing npm dependencies…"
  npm install --prefix frontend --silent
fi

# ── Cleanup on exit ────────────────────────────────────────────────────
BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  [ -n "$CLEANED_UP" ] && return 0
  CLEANED_UP=1
  echo ""
  echo -e "${YELLOW}[stop]${RESET} Shutting down…"
  [ -n "$FRONTEND_PID" ] && kill "$FRONTEND_PID" 2>/dev/null
  [ -n "$BACKEND_PID"  ] && kill "$BACKEND_PID"  2>/dev/null
  # If backend was launched with sudo, also clean up any lingering uvicorn
  sudo kill "$BACKEND_PID" 2>/dev/null || true
  echo -e "${GREEN}[done]${RESET} PLEXUS stopped."
  exit 0
}
trap cleanup EXIT INT TERM

# ── Kill any stale backend from a previous run ────────────────────────
# A PLEXUS.sh exit that skips the cleanup trap leaves uvicorn orphaned;
# without this check every restart stacks another backend on port 8000
# (found 2026-12-04: three live backends, ~41h runaway capture).
stale_pids() {
  # Port lookup alone misses a wedged backend whose listener is already
  # gone while its capture threads keep the process alive (found
  # 2026-12-07: orphan held no :8000 socket). Match the process too.
  { lsof -tiTCP:8000 -sTCP:LISTEN 2>/dev/null; pgrep -f "uvicorn backend.main:app" 2>/dev/null; } | sort -u
}

if stale=$(stale_pids) && [ -n "$stale" ]; then
  echo -e "${YELLOW}[setup]${RESET}  Stale backend on :8000 (PID $stale) — stopping it first…"
  kill $stale 2>/dev/null || true
  for _ in $(seq 1 10); do
    sleep 0.5
    stale_pids >/dev/null 2>&1 || break
  done
  if stale=$(stale_pids) && [ -n "$stale" ]; then
    echo -e "${YELLOW}[setup]${RESET}  Still holding :8000 — force-killing PID $stale"
    kill -9 $stale 2>/dev/null || true
    sleep 1
  fi
fi

# ── Start backend ──────────────────────────────────────────────────────
echo -e "${GREEN}[backend]${RESET} Starting API server on ${BOLD}http://127.0.0.1:8000${RESET}…"

# v3.0.0: the backend is never launched as root. Live packet capture needs
# CAP_NET_RAW instead — one-time setup:
#     sudo setcap cap_net_raw+ep "$ROOT/.venv/bin/python3"
# (On macOS there is no setcap; run with sudo there only if you need live capture.)
if [ "$(id -u)" -eq 0 ]; then
  echo -e "${YELLOW}[warn]${RESET}  Running as root is not recommended. Prefer:"
  echo -e "         sudo setcap cap_net_raw+ep \"$ROOT/.venv/bin/python3\"   (one-time, Linux)"
fi
"$ROOT/.venv/bin/uvicorn" backend.main:app \
  --host 127.0.0.1 --port 8000 \
  --log-level warning &
BACKEND_PID=$!

# Wait until the backend is actually accepting connections (max 15s)
echo -n -e "${YELLOW}[wait]${RESET}  Waiting for backend"
for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:8000/api/auth/status > /dev/null 2>&1; then
    echo -e " ${GREEN}ready${RESET}"
    break
  fi
  echo -n "."
  sleep 0.5
done

# ── Start frontend ─────────────────────────────────────────────────────
echo -e "${GREEN}[frontend]${RESET} Starting React dev server on ${BOLD}http://localhost:5173${RESET}…"
npm run dev --prefix frontend &
FRONTEND_PID=$!

echo ""
echo -e "${BOLD}  PLEXUS is running.${RESET}"
echo -e "  ${CYAN}→ Open http://localhost:5173 in your browser${RESET}"
echo -e "  Press ${BOLD}Ctrl+C${RESET} to stop both servers."
echo ""

# Keep the script alive until Ctrl+C
wait
