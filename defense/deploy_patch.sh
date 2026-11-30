#!/usr/bin/env bash
# Apply a patch safely: backup -> apply -> restart -> check port -> roll back if the service died.
#   deploy_patch.sh <service_dir> <patch.diff | dir_with_new_files> <port> "<restart command>"
# e.g. deploy_patch.sh /root/svc1 fix.diff 8080 "docker compose -f /root/svc1/docker-compose.yml up -d --build"
# A port that answers is not a passing checker: watch the scoreboard for one tick after every patch.
set -euo pipefail
dir="${1:?service dir}"; patch="${2:?patch file or dir}"; port="${3:?port}"; restart="${4:?restart command}"
[ -d "$dir" ] && [ "$(realpath "$dir")" != "/" ] || { echo "bad service dir"; exit 1; }
bk="${BACKUP_DIR:-./backups}/$(basename "$dir")-prepatch-$(date +%H%M%S).tgz"
mkdir -p "$(dirname "$bk")"

alive() { for _ in $(seq 1 "${WAIT:-30}"); do (exec 3<>"/dev/tcp/${CHECK_HOST:-127.0.0.1}/$port") 2>/dev/null && return 0; sleep 1; done; return 1; }

tar -czf "$bk" -C "$(dirname "$dir")" "$(basename "$dir")"; echo "backup: $bk"

if [ -d "$patch" ]; then cp -a "$patch"/. "$dir"/
else patch -p1 -d "$dir" --dry-run < "$patch" >/dev/null || { echo "patch does not apply cleanly, nothing changed"; exit 1; }
     patch -p1 -d "$dir" < "$patch"
fi

bash -c "$restart" || true
if alive; then echo "OK: port $port is up after patch"; exit 0; fi

echo "FAILED: port $port down, rolling back"
mv "$dir" "$dir.failed.$(date +%s)"
tar -xzf "$bk" -C "$(dirname "$dir")"
bash -c "$restart" || true
alive && echo "rolled back, service is up" || { echo "STILL DOWN after rollback: fix by hand now"; exit 2; }
exit 1
