#!/bin/bash
set -e
cd "$(dirname "$0")"

if [ ! -f "main.py" ] || [ ! -f "static/index.html" ]; then
  echo "ERROR: Open this launcher from the extracted WordHoarder 2 project."
  read -p "Press Return to close..."
  exit 1
fi

if [ -d ".venv" ]; then
  source .venv/bin/activate
else
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install --upgrade pip
  python -m pip install -r requirements.txt
fi

echo "Starting WordHoarder from: $(pwd)"
echo "Open http://127.0.0.1:8001/ in your browser."
exec python -m uvicorn main:app --host 127.0.0.1 --port 8001
