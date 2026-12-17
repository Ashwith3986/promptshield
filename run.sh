#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-help}"
PYTHON="${PYTHON:-python}"

case "$CMD" in
  setup)
    "$PYTHON" -m pip install -r requirements.txt
    ;;
  train)
    "$PYTHON" -m ml.train
    ;;
  api)
    "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
    ;;
  dashboard)
    "$PYTHON" -m streamlit run dashboard/app.py --server.port 8501 --server.headless true
    ;;
  eval)
    "$PYTHON" -m redteam.run_eval
    ;;
  test)
    "$PYTHON" -m pytest -v tests/
    ;;
  *)
    echo "Usage: ./run.sh {setup|train|api|dashboard|eval|test}"
    exit 1
    ;;
esac
