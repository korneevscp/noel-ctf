#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

: "${ORGA_PASSWORD:?Exporte ORGA_PASSWORD avant de lancer}"

export CTF_SECRETS_FILE="${CTF_SECRETS_FILE:-$PWD/orga/secrets.json}"

export COOKIE_SECURE=1

export TRUST_PROXY=1

[ -d .venv ] || python3 -m venv .venv

. .venv/bin/activate

pip install -q -r requirements.txt

gunicorn -w 2 --threads 4 -b 127.0.0.1:8000 app:app &

GUNI=$!

trap 'kill $GUNI' EXIT

sleep 1

while true; do
    ssh -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -R 80:localhost:8000 nokey@localhost.run || true

    echo "[!] Tunnel coupé, reconnexion dans 5 s..."

    sleep 5
done
