#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_PATH="${1:-$ROOT_DIR/backend/nexus_dev.db}"
OUT_DIR="${2:-$ROOT_DIR/backups}"

if [[ ! -f "$DB_PATH" ]]; then
  echo "Source database not found: $DB_PATH" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="$OUT_DIR/nexus_dev_${STAMP}.db"

sqlite3 "$DB_PATH" ".backup '$BACKUP_FILE'"
sqlite3 "$BACKUP_FILE" "PRAGMA integrity_check; PRAGMA foreign_key_check;" > /dev/null
echo "Backup verified: $BACKUP_FILE"
