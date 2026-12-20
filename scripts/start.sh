#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8787}"

echo "Starting OSINT Hub Unified Dashboard at http://${HOST}:${PORT}"
cd "$ROOT_DIR/backend"
exec python3 -m uvicorn server:app --host "$HOST" --port "$PORT" --reload
