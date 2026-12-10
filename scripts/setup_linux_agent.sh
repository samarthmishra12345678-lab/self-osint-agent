#!/usr/bin/env bash
set -e

echo "[1/4] Installing Python dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

echo "[2/4] Installing safe Linux OSINT & defensive security tools..."
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  whois \
  dnsutils \
  libimage-exiftool-perl \
  curl || true

echo "[3/4] Installing Semgrep, pip-audit, Sherlock & Holehe..."
pip install semgrep pip-audit sherlock-project holehe || true

echo "[4/4] Setup complete!"
echo "-> Web Chat chalane ke liye run karein: uvicorn app.main:app --host 0.0.0.0 --port 8000"
echo "-> OpenClaw Personal Linux Agent lagane ke liye run karein: curl -fsSL https://openclaw.ai/install.sh | bash"
