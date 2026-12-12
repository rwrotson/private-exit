#!/bin/sh
# DEPRECATED: legacy browser proxy path; use paired Happ profiles instead.
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sudo -n /usr/local/sbin/private-exit-pf-check >/dev/null
"$repo_dir/scripts/check-private-exit.sh" >/dev/null
case "${1:-}" in
  chrome)
    app='Google Chrome'
    profile="$repo_dir/secrets/private-exit/chrome-profile"
    ;;
  brave)
    app='Brave Browser'
    profile="$repo_dir/secrets/private-exit/brave-profile"
    ;;
  *)
    printf 'Usage: %s chrome|brave [URL]\n' "$0" >&2
    exit 2
    ;;
esac
shift
mkdir -p "$profile"
chmod 700 "$profile"
open -na "$app" --args \
  "--user-data-dir=$profile" \
  '--proxy-server=http://127.0.0.1:18080' \
  '--proxy-bypass-list=<-loopback>' \
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1' \
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp' \
  '--disable-quic' \
  "$@"
