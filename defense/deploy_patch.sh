#!/usr/bin/env bash
# Apply a patch safely: backup -> apply -> restart -> check port -> undo the patch if the service died.
#   deploy_patch.sh <service_dir> <patch.diff | dir_with_new_files> <port> "<restart command>"
# e.g. deploy_patch.sh /root/svc1 fix.diff 8080 "docker compose -f /root/svc1/docker-compose.yml up -d"
#
# Flags live in the service's data. Undoing a patch must never roll data back, or every flag stored since the
# backup is lost and the checker marks the service CORRUPT. So the undo touches ONLY the files the patch
# changed: a .diff is reversed with patch -R; a folder of files puts back the previous version of exactly those
# files and removes the ones it added. The full snapshot is kept as a last resort, never restored automatically.
# A port that answers is not a passing checker: watch the scoreboard for one round after every patch.
set -euo pipefail
dir="${1:?service dir}"; patch="${2:?patch file or dir}"; port="${3:?port}"; restart="${4:?restart command}"
[ -d "$dir" ] && [ "$(realpath "$dir")" != "/" ] || { echo "bad service dir"; exit 1; }
bk="${BACKUP_DIR:-./backups}/$(basename "$dir")-prepatch-$(date +%H%M%S).tgz"
mkdir -p "$(dirname "$bk")"

# restart commands that destroy service data: refused, or warned about
case " $restart " in
  *" down "*-v*|*" down "*--volumes*|*"volume rm"*|*"volume prune"*|*"system prune"*)
    echo "refusing: this restart command deletes docker volumes, which hold the flags (CORRUPT for every stored flag)"; exit 1 ;;
esac
case " $restart " in
  *--build*|*--force-recreate*|*" down "*|*" rm "*)
    echo "warning: this restart recreates containers. Data a service keeps INSIDE its container (not in a volume or"
    echo "         a mounted folder) is lost with it: stored flags vanish and the checker reports CORRUPT."
    echo "         Check the compose file has volumes for the data before using it; 'docker compose restart <svc>' keeps it." ;;
esac

alive() { for _ in $(seq 1 "${WAIT:-30}"); do (exec 3<>"/dev/tcp/${CHECK_HOST:-127.0.0.1}/$port") 2>/dev/null && return 0; sleep 1; done; return 1; }

tar -czf "$bk" -C "$(dirname "$dir")" "$(basename "$dir")"; echo "backup (last resort only): $bk"

undo_dir="$(mktemp -d)"; added=()
if [ -d "$patch" ]; then
  # remember the current version of every file the patch will overwrite, and which files it adds
  while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    if [ -e "$dir/$rel" ]; then mkdir -p "$undo_dir/$(dirname "$rel")"; cp -a "$dir/$rel" "$undo_dir/$rel"
    else added+=("$rel"); fi
  done < <(cd "$patch" && find . -type f -print0)
  cp -a "$patch"/. "$dir"/
  undo() { cp -a "$undo_dir"/. "$dir"/; for rel in "${added[@]}"; do rm -f -- "$dir/$rel"; done; }
else
  patch -p1 -d "$dir" --dry-run < "$patch" >/dev/null || { echo "patch does not apply cleanly, nothing changed"; exit 1; }
  patch -p1 -d "$dir" < "$patch"
  undo() { patch -R -p1 -d "$dir" < "$patch" >/dev/null; }
fi
echo "patch applied (files changed only; data untouched)"

bash -c "$restart" || true
if alive; then echo "OK: port $port is up after patch"; rm -rf "$undo_dir"; exit 0; fi

echo "FAILED: port $port down, undoing the patch (only the patched files; data and flags stay)"
undo
rm -rf "$undo_dir"
bash -c "$restart" || true
alive && echo "patch undone, service is up" || { echo "STILL DOWN after undoing the patch: fix by hand now (last-resort snapshot: $bk)"; exit 2; }
exit 1
