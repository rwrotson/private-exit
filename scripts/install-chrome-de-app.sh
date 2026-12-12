#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  printf 'usage: install-chrome-de-app.sh APPLESCRIPT TARGET_APP\n' >&2
  exit 2
fi

source_script=$1
target_app=$2
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
chrome_icon=/Applications/Google\ Chrome.app/Contents/Resources/app.icns
bundle_id=com.rwrotson.privateexit.chromede

if [ ! -f "$source_script" ] || [ ! -f "$chrome_icon" ]; then
  printf 'Chrome DE source or Google Chrome icon is missing.\n' >&2
  exit 1
fi

build_hash=$(/usr/bin/shasum -a 256 "$source_script" "$repo_dir/scripts/render-chrome-de-icon.swift" "$repo_dir/scripts/install-chrome-de-app.sh" "$chrome_icon" | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}')
if [ -e "$target_app" ]; then
  current_id=$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$target_app/Contents/Info.plist" 2>/dev/null || true)
  if [ "$current_id" != "$bundle_id" ]; then
    printf 'Refusing to replace an unrelated application: %s\n' "$target_app" >&2
    exit 1
  fi
  current_hash=$(/bin/cat "$target_app/Contents/Resources/private-exit-build.sha256" 2>/dev/null || true)
  if [ "$current_hash" = "$build_hash" ] && /usr/bin/codesign --verify --deep --strict "$target_app" >/dev/null 2>&1; then
    printf 'unchanged: %s\n' "$target_app"
    exit 0
  fi
fi

target_dir=$(dirname -- "$target_app")
stage=$(/usr/bin/mktemp -d "$target_dir/.chrome-de-stage.XXXXXX")
trap '/bin/rm -rf "$stage"' EXIT HUP INT TERM
stage_app="$stage/Chrome DE.app"

/usr/bin/osacompile -o "$stage_app" "$source_script"
/usr/bin/swift "$repo_dir/scripts/render-chrome-de-icon.swift" "$chrome_icon" "$stage/ChromeDE.iconset"
/usr/bin/iconutil -c icns "$stage/ChromeDE.iconset" -o "$stage_app/Contents/Resources/applet.icns"
/usr/libexec/PlistBuddy -c "Add CFBundleIdentifier string $bundle_id" "$stage_app/Contents/Info.plist"
printf '%s\n' "$build_hash" > "$stage_app/Contents/Resources/private-exit-build.sha256"
/usr/bin/codesign --force --deep --sign - "$stage_app" >/dev/null
/usr/bin/codesign --verify --deep --strict "$stage_app"

if [ -e "$target_app" ]; then
  /bin/mv "$target_app" "$stage/previous.app"
fi
if ! /bin/mv "$stage_app" "$target_app"; then
  if [ -e "$stage/previous.app" ]; then
    /bin/mv "$stage/previous.app" "$target_app"
  fi
  exit 1
fi
printf 'changed: %s\n' "$target_app"
