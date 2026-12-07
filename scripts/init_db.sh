#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
PY_BIN="${BACKEND_DIR}/.venv/bin/python"

if [[ ! -x "$PY_BIN" ]]; then
  PY_BIN="python3"
fi

(cd "$BACKEND_DIR" && "$PY_BIN" -m alembic upgrade head)
echo "Database migrated to head successfully."
