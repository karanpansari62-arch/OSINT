#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== OSINT Hub Setup ==="
echo "[1/3] Checking Python 3..."
python3 --version

echo "[2/3] Ensuring backend dependencies..."
python3 -m pip install -r backend/requirements.txt --break-system-packages 2>/dev/null || python3 -m pip install -r backend/requirements.txt

echo "[3/3] Setting up isolated venv for GHunt (.venv-ghunt)..."
if [ ! -d ".venv-ghunt" ]; then
  python3 -m venv .venv-ghunt
fi
.venv-ghunt/bin/pip install --upgrade pip
.venv-ghunt/bin/pip install \
  geopy httpx[http2] imagehash pillow python-dateutil rich beautifultable \
  beautifulsoup4 alive-progress protobuf autoslot humanize inflection \
  jsonpickle packaging rich-argparse dnspython
.venv-ghunt/bin/pip install --no-deps -e repos/GHunt

echo ""
echo "Setup complete!"
echo "1) Start dashboard:  ./scripts/start.sh"
echo "2) Optional GHunt Google login (for email/gaia/drive/geolocate):"
echo "   ./.venv-ghunt/bin/ghunt login"
