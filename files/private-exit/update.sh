#!/bin/sh
set -eu
umask 077
version=$1
panel_port=$2
ws_port=$3
updater=$4
root=/var/backups/private-exit
unit=/etc/systemd/system/x-ui.service
vendor=/usr/local/x-ui
db=/etc/x-ui/x-ui.db

listener() {
  ss -H -ltnp "sport = :$1" | awk -v addr="127.0.0.1:$1" -v owner="$2" '
    $4 == addr && index($0, owner) { found = 1 }
    END { exit !found }'
}

healthy() {
  systemctl is-active --quiet x-ui &&
    listener "$panel_port" '"x-ui"' &&
    listener 443 '"xray-' &&
    { [ "$ws_port" = 0 ] || listener "$ws_port" '"xray-'; }
}

wait_healthy() {
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if healthy; then return 0; fi
    sleep 2
  done
  return 1
}

mkdir -p "$root"
exec 9>"$root/update.lock"
flock -n 9
current=$("$vendor/x-ui" -v)
target=${version#v}
current=${current#v}
if ! printf '%s\n' "$current" "$target" | awk '
  !/^[0-9]+\.[0-9]+\.[0-9]+$/ { invalid = 1 }
  END { exit invalid }'; then
  echo 'Cannot compare installed and requested 3x-ui versions.' >&2
  exit 1
fi
if dpkg --compare-versions "$current" ge "$target"; then
  healthy
  exit
fi
wait_healthy
/usr/local/sbin/private-exit-backup
restore=$(mktemp -d "$root/rollback.XXXXXX")
cp -a "$vendor" "$restore/x-ui"
cp -a "$unit" "$restore/x-ui.service"
cp -a /usr/bin/x-ui "$restore/x-ui-cli"
sqlite3 "$db" ".backup '$restore/x-ui.db'"

rollback() {
  trap '' HUP INT TERM
  echo "Update failed; restoring snapshot $restore" >&2
  systemctl stop x-ui
  if [ -e "$vendor" ]; then
    mv "$vendor" "$restore/failed-release"
  fi
  cp -a "$restore/x-ui" "$vendor"
  cp -a "$restore/x-ui.service" "$unit"
  cp -a "$restore/x-ui-cli" /usr/bin/x-ui
  rm -f "$db-wal" "$db-shm" "$db-journal"
  install -m 0600 "$restore/x-ui.db" "$db"
  systemctl daemon-reload
  systemctl enable x-ui
  systemctl start x-ui
  if ! wait_healthy; then
    echo 'Rollback health check failed.' >&2
  else
    echo 'Previous release restored and listeners verified.' >&2
  fi
  exit 1
}

trap rollback HUP INT TERM
if XUI_UPDATE_TAG="$version" XUI_ENABLE_FAIL2BAN=false timeout --kill-after=10s 10m bash "$updater" &&
   [ "$("$vendor/x-ui" -v | sed 's/^v//')" = "$target" ] && wait_healthy; then
  trap - HUP INT TERM
  rm -rf "$restore"
  exit 0
fi
rollback
