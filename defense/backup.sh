#!/usr/bin/env bash
# Snapshot / restore service directories. Run this FIRST, before touching anything.
#   backup.sh save                 -> backups/<name>-<timestamp>.tgz for every dir in SERVICE_DIRS
#   backup.sh list
#   backup.sh restore <tgz> <dir>  -> replaces <dir> with the snapshot
set -euo pipefail
OUT="${BACKUP_DIR:-./backups}"
mkdir -p "$OUT"

case "${1:-}" in
  save)
    : "${SERVICE_DIRS:?set SERVICE_DIRS (source config.env)}"
    for d in $SERVICE_DIRS; do
      [ -d "$d" ] || { echo "skip (missing): $d"; continue; }
      f="$OUT/$(basename "$d")-$(date +%H%M%S).tgz"
      tar -czf "$f" -C "$(dirname "$d")" "$(basename "$d")"
      echo "saved $f"
    done ;;
  list) ls -lh "$OUT" ;;
  restore)
    tgz="${2:?tgz}"; dir="${3:?target dir}"
    [ -f "$tgz" ] || { echo "no such backup: $tgz"; exit 1; }
    [ "$(realpath "$dir")" != "/" ] || { echo "refusing /"; exit 1; }
    mv "$dir" "$dir.broken.$(date +%s)"   # keep the broken copy, never delete
    tar -xzf "$tgz" -C "$(dirname "$dir")"
    echo "restored $dir (old copy kept as $dir.broken.*)" ;;
  *) sed -n '2,6p' "$0"; exit 1 ;;
esac
