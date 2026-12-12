#!/bin/sh
set -eu

app_name=${1:-Application}
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
marker='/Library/Application Support/private-exit-lulu/updating'
refresh_script=/usr/local/libexec/private-exit-lulu/private-exit-lulu-refresh.py

require_no_update() {
  if [ -e "$marker" ]; then
    printf 'LuLu rules are being updated; refusing to start %s.\n' "$app_name" >&2
    exit 1
  fi
}

require_active_filter() {
  if ! /usr/bin/systemextensionsctl list 2>/dev/null | /usr/bin/grep 'com.objective-see.lulu.extension.*\[activated enabled\]' >/dev/null; then
    printf 'LuLu network extension is not active; refusing to start %s.\n' "$app_name" >&2
    exit 1
  fi
  if [ "$(/usr/bin/defaults read /Library/Objective-See/LuLu/preferences.plist disabled 2>/dev/null || true)" != 0 ]; then
    printf 'LuLu filter is disabled; refusing to start %s.\n' "$app_name" >&2
    exit 1
  fi
}

check_rules() {
  if [ "$app_name" = Chrome ]; then
    set -- --chrome-only
  fi
  if result=$(/usr/bin/python3 "$repo_dir/scripts/private-exit-lulu.py" check --home "$HOME" "$@" 2>&1); then
    return 0
  else
    status=$?
  fi
  if [ "$status" -ne 1 ]; then
    printf 'Cannot verify LuLu rules; refusing to start %s.\n%s\n' "$app_name" "$result" >&2
    exit 1
  fi
  return 1
}

show_refresh_hint() {
  if /bin/launchctl print system/dev.rwrotson.private-exit-lulu-refresh >/dev/null 2>&1; then
    printf 'Close Claude and Chrome; automatic refresh will retry within a minute.\n' >&2
  else
    printf 'Close Claude and Chrome, then run the private-exit-lulu.yml playbook with -K.\n' >&2
  fi
}

require_no_update
require_active_filter
if check_rules; then
  require_no_update
  exit 0
fi

rule_apps='Claude and Chrome'
if [ "$app_name" = Chrome ]; then
  rule_apps=Chrome
fi
printf 'LuLu rules for %s need an update.\n%s\n' "$rule_apps" "$result" >&2
if [ "${2:-}" != --offer-refresh ] || [ ! -t 0 ] || [ ! -t 2 ] || [ ! -f "$refresh_script" ]; then
  show_refresh_hint
  exit 1
fi

printf '%s\n' 'Open Claude Code sessions will end and unsaved work may be lost.' >&2
printf 'Force-close Claude Code and Chrome and refresh LuLu rules? [y/N] ' >&2
if ! IFS= read -r answer; then
  exit 1
fi
case "$answer" in
  y|Y) ;;
  *) exit 1 ;;
esac

if ! /usr/bin/sudo -v; then
  printf 'Administrator authentication failed; refusing to start %s.\n' "$app_name" >&2
  exit 1
fi

require_no_update
require_active_filter
if check_rules; then
  require_no_update
  exit 0
fi

reopen_chrome=false
if [ "$app_name" = Claude ]; then
  chrome_state=$("$repo_dir/scripts/chrome-via-pair.sh" --status)
  if [ "$chrome_state" != absent ]; then
    reopen_chrome=true
  fi
fi
require_no_update
/usr/bin/python3 "$repo_dir/scripts/stop-private-exit-apps.py" --chrome --claude --force
/usr/bin/sudo -n /usr/bin/python3 "$refresh_script" "$HOME"
"$0" "$app_name"

if [ "$reopen_chrome" = true ]; then
  if ! "$repo_dir/scripts/chrome-via-pair.sh" </dev/null; then
    printf 'Chrome could not be reopened after the LuLu refresh.\n' >&2
  fi
fi
