#!/bin/sh
set -eu

: "${PANEL_PASSWORD:?Please set PANEL_PASSWORD in Hostless environment variables}"

PORT="${PORT:-8080}"
PANEL_FILE_ROOT="${PANEL_FILE_ROOT:-/tmp/panel-files}"
PANEL_MAX_UPLOAD_MB="${PANEL_MAX_UPLOAD_MB:-32}"

mkdir -p "$PANEL_FILE_ROOT"

exec python /app/s.py \
  --host 0.0.0.0 \
  --port "$PORT" \
  --password "$PANEL_PASSWORD" \
  --file-root "$PANEL_FILE_ROOT" \
  --max-upload "$PANEL_MAX_UPLOAD_MB" \
  --no-exec
