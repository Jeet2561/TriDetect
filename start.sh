#!/usr/bin/env bash
# Render start command: Flask API in the background + Streamlit on $PORT.
set -euo pipefail

PORT="${PORT:-8501}"
API_PORT="${IDS_API_PORT:-5000}"
export IDS_API_PORT="$API_PORT"
export IDS_API_URL="http://127.0.0.1:${API_PORT}"
export PYTHONUNBUFFERED=1

python -m waitress --listen="127.0.0.1:${API_PORT}" backend.app:app &
API_PID=$!
trap 'kill "$API_PID" 2>/dev/null || true' EXIT

python - <<'PY'
import os
import time
import urllib.request

port = os.getenv("IDS_API_PORT", "5000")
url = f"http://127.0.0.1:{port}/"
for _ in range(120):
    try:
        with urllib.request.urlopen(url, timeout=1):
            print("Backend API ready.")
            break
    except Exception:
        time.sleep(0.5)
else:
    print("Backend did not report ready in 60s; starting the UI anyway.")
PY

streamlit run frontend/app.py \
  --server.address 0.0.0.0 \
  --server.port "$PORT" \
  --server.headless true \
  --server.fileWatcherType none \
  --browser.gatherUsageStats false
