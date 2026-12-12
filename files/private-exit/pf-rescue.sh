#!/bin/sh
# Independent recovery path: never import or invoke the Python guard.
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo 'Run with sudo.' >&2
  exit 1
fi
launchctl bootout system/dev.rwrotson.private-exit-pair-guard 2>/dev/null || true
rm -f /etc/private-exit-pair-guard.enabled
if ! install -m 0600 /usr/local/share/private-exit-legacy.pf /etc/pf.anchors/dev.rwrotson.private-exit ||
   ! /sbin/pfctl -a dev.rwrotson.private-exit -f /etc/pf.anchors/dev.rwrotson.private-exit; then
  /sbin/pfctl -d
  echo 'Recovery failed; PF disabled as emergency fallback.' >&2
  exit 1
fi
/sbin/pfctl -F states
if /sbin/pfctl -a dev.rwrotson.private-exit -sr | grep -Eq 'block drop out quick( on ! lo0)? all'; then
  /sbin/pfctl -d
  echo 'PF guard could not be cleared; PF disabled as emergency fallback.' >&2
  exit 1
fi
echo 'PF guard removed. Direct internet is allowed again.'
