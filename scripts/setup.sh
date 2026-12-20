#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== GHunt Dossier Setup ==="
echo "[1/3] Checking Python 3..."
python3 --version

echo "[2/3] Installing web backend dependencies..."
python3 -m pip install -r backend/requirements.txt --break-system-packages 2>/dev/null || python3 -m pip install -r backend/requirements.txt

echo "[3/3] Checking GHunt CLI..."
if command -v ghunt >/dev/null 2>&1; then
  echo "Found existing GHunt CLI: $(command -v ghunt)"
elif [ -x ".venv-ghunt/bin/ghunt" ]; then
  echo "Found existing repo venv GHunt CLI: .venv-ghunt/bin/ghunt"
else
  python3 -m venv .venv-ghunt
  .venv-ghunt/bin/pip install --upgrade pip
  .venv-ghunt/bin/pip install \
    geopy httpx[http2] imagehash pillow python-dateutil rich beautifultable \
    beautifulsoup4 alive-progress protobuf autoslot humanize inflection \
    jsonpickle packaging rich-argparse dnspython
  .venv-ghunt/bin/pip install --no-deps -e repos/GHunt
fi

echo ""
echo "Setup complete!"
echo "Start dashboard: ./scripts/start.sh"
echo "Login (if needed): ghunt login"
