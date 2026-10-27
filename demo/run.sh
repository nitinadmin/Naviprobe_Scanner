#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$SCRIPT_DIR/vulnerable_app"

echo "╔══════════════════════════════════════════════╗"
echo "║  NAVIPROBE Demo — Intentionally Vulnerable App  ║"
echo "║  WARNING: Contains real security vulnerabilities ║"
echo "║  Run locally only. Never expose to a network.    ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

cd "$APP_DIR"

if ! command -v uvicorn &>/dev/null; then
    echo "Installing dependencies..."
    pip install -r requirements.txt --quiet
fi

echo "Starting demo app on http://localhost:3001"
echo "Press Ctrl+C to stop"
echo ""

exec uvicorn app:app --host 127.0.0.1 --port 3001 --log-level warning
